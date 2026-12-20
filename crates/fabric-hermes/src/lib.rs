use std::{collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use fabric_core::{FabricError, Result, ToolExecutor, ToolProgressReporter};
use fabric_protocol::{
    McpAnnotations, PROTOCOL_VERSION, RetryClassification, RiskLevel, ToolCall, ToolContent,
    ToolDescriptor, ToolProgressEvent, ToolProvenance, ToolResult,
};
use reqwest::{Method, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

pub const AGENT_DELEGATE: &str = "agent.delegate";
const MAX_RESULT_BYTES: usize = 64 * 1024;

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HermesDelegateConfig {
    pub provider_id: String,
    pub device_id: String,
    pub source_harness_id: String,
    pub target_harness_id: String,
    pub base_url: String,
    pub secret_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct DelegateInput {
    source_harness_id: String,
    target_harness_id: String,
    parent_run_id: String,
    prompt: String,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    delegation_depth: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RunState {
    #[serde(alias = "run_id")]
    run_id: String,
    status: String,
    #[serde(default)]
    output: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[async_trait]
trait HermesRunsTransport: Send + Sync {
    async fn capabilities(&self) -> Result<Value>;
    async fn start(&self, input: &DelegateInput, idempotency_key: &str) -> Result<RunState>;
    async fn status(&self, run_id: &str) -> Result<RunState>;
    async fn stop(&self, run_id: &str) -> Result<()>;
}

struct HttpHermesRunsTransport {
    base_url: Url,
    token: String,
    client: reqwest::Client,
}

impl HttpHermesRunsTransport {
    fn new(base_url: &str, token: String) -> Result<Self> {
        let base_url =
            Url::parse(base_url).map_err(|error| FabricError::Invalid(error.to_string()))?;
        if !matches!(base_url.host_str(), Some("127.0.0.1" | "localhost" | "::1")) {
            return Err(FabricError::Invalid(
                "the local Hermes delegate provider must use a loopback API; remote carriage belongs to OpenRTC".into(),
            ));
        }
        if token.trim().is_empty() {
            return Err(FabricError::SecretStore("Hermes API token is empty".into()));
        }
        Ok(Self {
            base_url,
            token,
            client: reqwest::Client::new(),
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> Result<Value> {
        let url = self
            .base_url
            .join(path)
            .map_err(|error| FabricError::Invalid(error.to_string()))?;
        let mut request = self.client.request(method, url).bearer_auth(&self.token);
        if let Some(value) = idempotency_key {
            request = request.header("Idempotency-Key", value);
        }
        if let Some(value) = body {
            request = request.json(&value);
        }
        let response = request
            .send()
            .await
            .map_err(|error| FabricError::Executor(error.to_string()))?;
        let status = response.status();
        let bytes = response
            .bytes()
            .await
            .map_err(|error| FabricError::Executor(error.to_string()))?;
        if bytes.len() > MAX_RESULT_BYTES {
            return Err(FabricError::Executor(
                "Hermes response exceeded the delegate result bound".into(),
            ));
        }
        if !status.is_success() {
            return Err(FabricError::Executor(format!(
                "Hermes Runs API failed ({status})"
            )));
        }
        serde_json::from_slice(&bytes).map_err(|error| FabricError::Executor(error.to_string()))
    }
}

#[async_trait]
impl HermesRunsTransport for HttpHermesRunsTransport {
    async fn capabilities(&self) -> Result<Value> {
        self.request(Method::GET, "/v1/capabilities", None, None)
            .await
    }
    async fn start(&self, input: &DelegateInput, idempotency_key: &str) -> Result<RunState> {
        let value = self.request(Method::POST, "/v1/runs", Some(json!({
            "input": input.prompt,
            "session_id": input.session_id,
            "instructions": format!("Bounded delegated child of run {}. Do not delegate further.", input.parent_run_id),
        })), Some(idempotency_key)).await?;
        serde_json::from_value(value).map_err(|error| FabricError::Executor(error.to_string()))
    }
    async fn status(&self, run_id: &str) -> Result<RunState> {
        let value = self
            .request(Method::GET, &format!("/v1/runs/{run_id}"), None, None)
            .await?;
        serde_json::from_value(value).map_err(|error| FabricError::Executor(error.to_string()))
    }
    async fn stop(&self, run_id: &str) -> Result<()> {
        self.request(Method::POST, &format!("/v1/runs/{run_id}/stop"), None, None)
            .await
            .map(|_| ())
    }
}

pub struct HermesDelegateExecutor {
    config: HermesDelegateConfig,
    transport: Arc<dyn HermesRunsTransport>,
    inflight: Mutex<HashMap<Uuid, String>>,
}

impl HermesDelegateExecutor {
    pub async fn connect(
        config: HermesDelegateConfig,
        resolve_secret: impl FnOnce(&str) -> Result<String>,
    ) -> Result<Self> {
        validate_config(&config)?;
        let transport = Arc::new(HttpHermesRunsTransport::new(
            &config.base_url,
            resolve_secret(&config.secret_ref)?,
        )?);
        let capabilities = transport.capabilities().await?;
        let features = capabilities.get("features").and_then(Value::as_object);
        for capability in ["run_submission", "run_status", "run_stop"] {
            if features
                .and_then(|value| value.get(capability))
                .and_then(Value::as_bool)
                != Some(true)
            {
                return Err(FabricError::Executor(format!(
                    "Hermes does not advertise required capability {capability}"
                )));
            }
        }
        Ok(Self {
            config,
            transport,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.config.provider_id
    }

    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.config.device_id
    }

    #[must_use]
    pub fn descriptor(&self) -> ToolDescriptor {
        delegate_descriptor(&self.config.target_harness_id)
    }

    #[cfg(test)]
    fn with_transport(
        config: HermesDelegateConfig,
        transport: Arc<dyn HermesRunsTransport>,
    ) -> Self {
        Self {
            config,
            transport,
            inflight: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl ToolExecutor for HermesDelegateExecutor {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
        self.execute_with_progress(call, Arc::new(SilentProgressReporter))
            .await
    }

    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        if call.tool_id != AGENT_DELEGATE {
            return Err(FabricError::Invalid(
                "unsupported Hermes delegate tool".into(),
            ));
        }
        let input: DelegateInput = serde_json::from_value(call.input.clone())
            .map_err(|error| FabricError::Invalid(error.to_string()))?;
        validate_input(&self.config, &input)?;
        let mut run = self.transport.start(&input, &call.idempotency_key).await?;
        let mut sequence = 1;
        reporter
            .report(delegate_progress(
                call,
                &input,
                &run,
                sequence,
                "child_started",
            ))
            .await;
        self.inflight
            .lock()
            .await
            .insert(call.request_id, run.run_id.clone());
        while matches!(
            run.status.as_str(),
            "started" | "queued" | "running" | "stopping"
        ) {
            if chrono::Utc::now() >= call.deadline {
                let _ = self.transport.stop(&run.run_id).await;
                self.inflight.lock().await.remove(&call.request_id);
                return Err(FabricError::DeadlineElapsed);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
            run = match self.transport.status(&run.run_id).await {
                Ok(next) => {
                    sequence += 1;
                    reporter
                        .report(delegate_progress(
                            call,
                            &input,
                            &next,
                            sequence,
                            "child_status",
                        ))
                        .await;
                    next
                }
                Err(error) => {
                    self.inflight.lock().await.remove(&call.request_id);
                    return Err(error);
                }
            };
        }
        self.inflight.lock().await.remove(&call.request_id);
        if run.status != "completed" {
            sequence += 1;
            reporter
                .report(delegate_progress(
                    call,
                    &input,
                    &run,
                    sequence,
                    "child_failed",
                ))
                .await;
            return Err(FabricError::Executor(run.error.unwrap_or_else(|| {
                format!("Hermes child run ended as {}", run.status)
            })));
        }
        sequence += 1;
        reporter
            .report(delegate_progress(
                call,
                &input,
                &run,
                sequence,
                "child_completed",
            ))
            .await;
        completed_delegate_result(call, &input, run)
    }

    async fn cancel(&self, request_id: Uuid) -> Result<()> {
        let run_id = self
            .inflight
            .lock()
            .await
            .get(&request_id)
            .cloned()
            .ok_or_else(|| FabricError::Invalid("delegated run is not in flight".into()))?;
        self.transport.stop(&run_id).await
    }
}

fn completed_delegate_result(
    call: &ToolCall,
    input: &DelegateInput,
    run: RunState,
) -> Result<ToolResult> {
    let summary = run.output.unwrap_or_default();
    if summary.len() > MAX_RESULT_BYTES {
        return Err(FabricError::Executor(
            "Hermes delegate output exceeded the result bound".into(),
        ));
    }
    Ok(ToolResult {
        protocol_version: PROTOCOL_VERSION.into(),
        request_id: call.request_id,
        content: vec![ToolContent::Text {
            text: summary.clone(),
        }],
        structured_content: Some(json!({
            "parentRunId": input.parent_run_id,
            "childRunId": run.run_id,
            "sourceHarnessId": input.source_harness_id,
            "targetHarnessId": input.target_harness_id,
            "status": "completed",
            "summary": summary,
        })),
        error: None,
        retry: RetryClassification::Never,
        audit_reference: format!("hermes-delegate:{}", call.request_id),
    })
}

struct SilentProgressReporter;

#[async_trait]
impl ToolProgressReporter for SilentProgressReporter {
    async fn report(&self, _event: ToolProgressEvent) {}
}

fn delegate_progress(
    call: &ToolCall,
    input: &DelegateInput,
    run: &RunState,
    sequence: u64,
    stage: &str,
) -> ToolProgressEvent {
    let message = match stage {
        "child_started" => "Delegated Hermes task started",
        "child_completed" => "Delegated Hermes task completed",
        "child_failed" => "Delegated Hermes task failed",
        _ => "Delegated Hermes task is running",
    };
    ToolProgressEvent {
        protocol_version: PROTOCOL_VERSION.into(),
        request_id: call.request_id,
        sequence,
        stage: stage.into(),
        message: message.into(),
        progress: (run.status == "completed").then_some(1.0),
        total: Some(1.0),
        structured_content: Some(json!({
            "toolId": AGENT_DELEGATE,
            "parentRunId": input.parent_run_id,
            "childRunId": run.run_id,
            "sourceHarnessId": input.source_harness_id,
            "targetHarnessId": input.target_harness_id,
            "status": run.status,
        })),
    }
}

fn validate_config(config: &HermesDelegateConfig) -> Result<()> {
    for (label, value) in [
        ("providerId", &config.provider_id),
        ("deviceId", &config.device_id),
        ("sourceHarnessId", &config.source_harness_id),
        ("targetHarnessId", &config.target_harness_id),
        ("secretRef", &config.secret_ref),
    ] {
        if value.trim().is_empty() || value.len() > 128 {
            return Err(FabricError::Invalid(format!(
                "Hermes delegate {label} is invalid"
            )));
        }
    }
    if config.source_harness_id == config.target_harness_id {
        return Err(FabricError::Invalid(
            "Hermes delegation requires an explicit different target harness".into(),
        ));
    }
    Ok(())
}

fn validate_input(config: &HermesDelegateConfig, input: &DelegateInput) -> Result<()> {
    if input.source_harness_id != config.source_harness_id
        || input.target_harness_id != config.target_harness_id
    {
        return Err(FabricError::PolicyDenied(
            "Hermes delegate source or target is not the configured exact route".into(),
        ));
    }
    if input.delegation_depth != 0 {
        return Err(FabricError::PolicyDenied(
            "recursive Hermes delegation is denied".into(),
        ));
    }
    if input.parent_run_id.trim().is_empty()
        || input.prompt.trim().is_empty()
        || input.prompt.len() > 32 * 1024
    {
        return Err(FabricError::Invalid(
            "Hermes delegate input is invalid".into(),
        ));
    }
    Ok(())
}

fn delegate_descriptor(target_harness_id: &str) -> ToolDescriptor {
    ToolDescriptor {
        protocol_version: PROTOCOL_VERSION.into(),
        stable_id: AGENT_DELEGATE.into(),
        version: "1.0.0".into(),
        title: "Delegate to another Hermes harness".into(),
        description: "Run one bounded child task on the exact configured Hermes harness. Fabric applies target routing, approval, idempotency, cancellation, and audit.".into(),
        input_schema: json!({
            "type":"object",
            "properties":{
                "sourceHarnessId":{"type":"string","minLength":1,"maxLength":128},
                "targetHarnessId":{"const":target_harness_id},
                "parentRunId":{"type":"string","minLength":1,"maxLength":128},
                "prompt":{"type":"string","minLength":1,"maxLength":32768},
                "sessionId":{"type":"string","minLength":1,"maxLength":128},
                "delegationDepth":{"const":0}
            },
            "required":["sourceHarnessId","targetHarnessId","parentRunId","prompt","delegationDepth"],
            "additionalProperties":false
        }),
        output_schema: Some(json!({"type":"object"})),
        platforms: vec![std::env::consts::OS.into()],
        risk: RiskLevel::High,
        permissions: vec!["agent.delegate".into(), "agent.target.explicit".into()],
        annotations: McpAnnotations {
            read_only_hint: Some(false), destructive_hint: Some(false),
            idempotent_hint: Some(true), open_world_hint: Some(true),
        },
        provenance: ToolProvenance {
            source_kind: "built_in_provider".into(), source_id: "fabric-hermes-delegate-v1".into(),
            publisher: Some("Fabric".into()), source_uri: None, signature_key_id: None,
        },
        descriptor_digest: String::new(),
    }.seal()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use fabric_protocol::ToolRoute;
    use tokio::sync::Mutex as TokioMutex;

    #[derive(Default)]
    struct RecordingProgress(TokioMutex<Vec<ToolProgressEvent>>);

    #[async_trait]
    impl ToolProgressReporter for RecordingProgress {
        async fn report(&self, event: ToolProgressEvent) {
            self.0.lock().await.push(event);
        }
    }

    struct FakeTransport {
        starts: TokioMutex<usize>,
    }
    #[async_trait]
    impl HermesRunsTransport for FakeTransport {
        async fn capabilities(&self) -> Result<Value> {
            Ok(json!({}))
        }
        async fn start(&self, _input: &DelegateInput, _key: &str) -> Result<RunState> {
            *self.starts.lock().await += 1;
            Ok(RunState {
                run_id: "child-1".into(),
                status: "completed".into(),
                output: Some("done".into()),
                error: None,
            })
        }
        async fn status(&self, _run_id: &str) -> Result<RunState> {
            unreachable!()
        }
        async fn stop(&self, _run_id: &str) -> Result<()> {
            Ok(())
        }
    }

    struct FailingStatusTransport;
    #[async_trait]
    impl HermesRunsTransport for FailingStatusTransport {
        async fn capabilities(&self) -> Result<Value> {
            Ok(json!({}))
        }
        async fn start(&self, _input: &DelegateInput, _key: &str) -> Result<RunState> {
            Ok(RunState {
                run_id: "child-failing".into(),
                status: "running".into(),
                output: None,
                error: None,
            })
        }
        async fn status(&self, _run_id: &str) -> Result<RunState> {
            Err(FabricError::Executor("status transport failed".into()))
        }
        async fn stop(&self, _run_id: &str) -> Result<()> {
            Ok(())
        }
    }

    fn config() -> HermesDelegateConfig {
        HermesDelegateConfig {
            provider_id: "hermes.remote".into(),
            device_id: "desktop-b".into(),
            source_harness_id: "hermes:desktop-a:default".into(),
            target_harness_id: "hermes:desktop-b:default".into(),
            base_url: "http://127.0.0.1:8642".into(),
            secret_ref: "hermes.api".into(),
        }
    }

    #[tokio::test]
    async fn delegates_only_to_the_exact_non_recursive_target() {
        let transport = Arc::new(FakeTransport {
            starts: TokioMutex::new(0),
        });
        let executor = HermesDelegateExecutor::with_transport(config(), transport.clone());
        let descriptor = executor.descriptor();
        let call = ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: Uuid::new_v4(),
            tool_id: AGENT_DELEGATE.into(),
            descriptor_digest: descriptor.descriptor_digest,
            input: json!({
                "sourceHarnessId":"hermes:desktop-a:default", "targetHarnessId":"hermes:desktop-b:default",
                "parentRunId":"parent-1", "prompt":"Inspect the build", "delegationDepth":0
            }),
            deadline: Utc::now() + chrono::Duration::seconds(5),
            route: Some(ToolRoute {
                provider_id: "hermes.remote".into(),
                runtime_instance_id: Uuid::new_v4(),
                lease_revision: 1,
            }),
            idempotency_key: "delegate-1".into(),
            caller_identity: "assistant".into(),
            approval_proof: None,
        };
        let progress = Arc::new(RecordingProgress::default());
        let result = executor
            .execute_with_progress(&call, progress.clone())
            .await
            .unwrap();
        assert_eq!(result.structured_content.unwrap()["childRunId"], "child-1");
        assert_eq!(*transport.starts.lock().await, 1);
        let events = progress.0.lock().await;
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].stage, "child_started");
        assert_eq!(events[1].stage, "child_completed");
        assert_eq!(
            events[0].structured_content.as_ref().unwrap()["parentRunId"],
            "parent-1"
        );
        assert_eq!(
            events[0].structured_content.as_ref().unwrap()["targetHarnessId"],
            "hermes:desktop-b:default"
        );
        drop(events);
        let recursive = ToolCall {
            input: json!({
                "sourceHarnessId":"hermes:desktop-a:default", "targetHarnessId":"hermes:desktop-b:default",
                "parentRunId":"parent-1", "prompt":"Recurse", "delegationDepth":1
            }),
            ..call
        };
        assert!(matches!(
            executor.execute(&recursive).await,
            Err(FabricError::PolicyDenied(_))
        ));
    }

    #[tokio::test]
    async fn clears_inflight_state_when_status_transport_fails() {
        let executor =
            HermesDelegateExecutor::with_transport(config(), Arc::new(FailingStatusTransport));
        let descriptor = executor.descriptor();
        let request_id = Uuid::new_v4();
        let call = ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id,
            tool_id: AGENT_DELEGATE.into(),
            descriptor_digest: descriptor.descriptor_digest,
            input: json!({
                "sourceHarnessId":"hermes:desktop-a:default", "targetHarnessId":"hermes:desktop-b:default",
                "parentRunId":"parent-1", "prompt":"Inspect the build", "delegationDepth":0
            }),
            deadline: Utc::now() + chrono::Duration::seconds(5),
            route: None,
            idempotency_key: "delegate-failing".into(),
            caller_identity: "assistant".into(),
            approval_proof: None,
        };
        assert!(matches!(
            executor.execute(&call).await,
            Err(FabricError::Executor(_))
        ));
        assert!(!executor.inflight.lock().await.contains_key(&request_id));
    }

    #[test]
    fn descriptor_is_high_risk_and_target_bound() {
        let descriptor = delegate_descriptor("hermes:desktop-b:default");
        assert_eq!(descriptor.risk, RiskLevel::High);
        assert!(descriptor.digest_is_valid());
        assert_eq!(
            descriptor.input_schema["properties"]["targetHarnessId"]["const"],
            "hermes:desktop-b:default"
        );
    }
}
