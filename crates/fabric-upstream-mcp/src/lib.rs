use std::{
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    process::Stdio,
};

use async_trait::async_trait;
use fabric_core::{FabricError, Result, ToolExecutor};
use fabric_protocol::{
    McpAnnotations, PROTOCOL_VERSION, RetryClassification, RiskLevel, ToolCall, ToolContent,
    ToolDescriptor, ToolError, ToolProvenance, ToolResult,
};
use rmcp::{
    RoleClient, ServiceExt,
    model::{
        CallToolRequest, CallToolRequestParams, CancelledNotificationParam, ClientRequest,
        ContentBlock, ResourceContents, ServerResult, Tool,
    },
    service::{PeerRequestOptions, RequestHandle, RunningService},
    transport::TokioChildProcess,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

const DEFAULT_CALL_TIMEOUT_SECS: u64 = 120;
const MAX_DISCOVERED_TOOLS: usize = 512;
const MAX_RESULT_BYTES: usize = 1024 * 1024;

/// An opt-in local MCP server. The executable is passed directly to
/// `tokio::process::Command`; Fabric never invokes a shell.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpstreamMcpConfig {
    pub provider_id: String,
    pub executable: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    /// Child environment name to OS-credential-store reference.
    #[serde(default)]
    pub env_secret_refs: BTreeMap<String, String>,
    #[serde(default = "default_call_timeout_secs")]
    pub call_timeout_secs: u64,
}

fn default_call_timeout_secs() -> u64 {
    DEFAULT_CALL_TIMEOUT_SECS
}

pub struct UpstreamMcpExecutor {
    config: UpstreamMcpConfig,
    client: RunningService<RoleClient, ()>,
    descriptors: Vec<ToolDescriptor>,
    inflight: Mutex<HashMap<Uuid, CancellationToken>>,
}

impl UpstreamMcpExecutor {
    /// Starts and initializes one configured stdio MCP server.
    ///
    /// `resolve_secret` must return secret bytes for an OS credential-store
    /// reference. Secret values are given only to the child environment and are
    /// never added to descriptors, leases, logs, or `WebView` state.
    pub async fn connect(
        config: UpstreamMcpConfig,
        mut resolve_secret: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        validate_config(&config)?;
        let mut command = tokio::process::Command::new(&config.executable);
        isolate_environment(&mut command);
        command
            .args(&config.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        for (environment_name, secret_ref) in &config.env_secret_refs {
            validate_environment_name(environment_name)?;
            let value = resolve_secret(secret_ref)?;
            let value = String::from_utf8(value).map_err(|_| {
                FabricError::SecretStore("Provider credential is not valid UTF-8".into())
            })?;
            command.env(environment_name, value);
        }
        let (transport, _) = TokioChildProcess::builder(command)
            .stderr(Stdio::null())
            .spawn()
            .map_err(|error| {
                FabricError::Executor(format!(
                    "failed to start upstream MCP provider {}: {error}",
                    config.provider_id
                ))
            })?;
        let client = ().serve(transport).await.map_err(|error| {
            FabricError::Executor(format!(
                "failed to initialize upstream MCP provider {}: {error}",
                config.provider_id
            ))
        })?;
        let tools = client.peer().list_all_tools().await.map_err(|error| {
            FabricError::Executor(format!(
                "failed to discover upstream MCP provider {}: {error}",
                config.provider_id
            ))
        })?;
        if tools.len() > MAX_DISCOVERED_TOOLS {
            return Err(FabricError::Invalid(format!(
                "upstream MCP provider {} advertised more than {MAX_DISCOVERED_TOOLS} tools",
                config.provider_id
            )));
        }
        let descriptors = tools
            .into_iter()
            .map(|tool| descriptor(&config.provider_id, tool))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            config,
            client,
            descriptors,
            inflight: Mutex::new(HashMap::new()),
        })
    }

    #[must_use]
    pub fn provider_id(&self) -> &str {
        &self.config.provider_id
    }

    #[must_use]
    pub fn descriptors(&self) -> &[ToolDescriptor] {
        &self.descriptors
    }

    #[must_use]
    pub fn is_healthy(&self) -> bool {
        !self.client.is_closed() && !self.client.peer().is_transport_closed()
    }
}

#[async_trait]
impl ToolExecutor for UpstreamMcpExecutor {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
        let route = call
            .route
            .as_ref()
            .ok_or_else(|| FabricError::Invalid("upstream MCP call route is missing".into()))?;
        if route.provider_id != self.config.provider_id {
            return Err(FabricError::NoRoute(format!(
                "{} is not provider {}",
                route.provider_id, self.config.provider_id
            )));
        }
        let descriptor = self
            .descriptors
            .iter()
            .find(|descriptor| descriptor.stable_id == call.tool_id)
            .ok_or_else(|| FabricError::NoRoute(call.tool_id.clone()))?;
        if descriptor.descriptor_digest != call.descriptor_digest {
            return Err(FabricError::NoRoute(format!(
                "{} descriptor generation changed",
                call.tool_id
            )));
        }
        let arguments = match &call.input {
            Value::Object(arguments) => arguments.clone(),
            _ => {
                return Err(FabricError::Invalid(
                    "MCP tool input must be a JSON object".into(),
                ));
            }
        };
        let mut params = CallToolRequestParams::new(call.tool_id.clone()).with_arguments(arguments);
        if self.config.provider_id == "avatar-native-presentation" {
            let identity = fabric_core::caller::native_identity(call.request_id)?;
            let mut meta = rmcp::model::Meta::default();
            meta.insert(
                "app.openrtc.fabric/callerIdentity".into(),
                Value::String(identity),
            );
            params.meta = Some(meta);
        }
        let request = ClientRequest::CallToolRequest(CallToolRequest::new(params));
        let options = PeerRequestOptions::with_timeout(std::time::Duration::from_secs(
            self.config.call_timeout_secs,
        ));
        let handle = self
            .client
            .peer()
            .send_cancellable_request(request, options)
            .await
            .map_err(|error| FabricError::Executor(error.to_string()))?;
        let cancellation = CancellationToken::new();
        self.inflight
            .lock()
            .await
            .insert(call.request_id, cancellation.clone());
        let response = await_call(handle, cancellation).await;
        self.inflight.lock().await.remove(&call.request_id);
        let ServerResult::CallToolResult(result) =
            response.map_err(|error| FabricError::Executor(error.to_string()))?
        else {
            return Err(FabricError::Executor(
                "upstream MCP returned a response for another method".into(),
            ));
        };
        let serialized = serde_json::to_vec(&result)
            .map_err(|error| FabricError::Executor(error.to_string()))?;
        if serialized.len() > MAX_RESULT_BYTES {
            return Err(FabricError::Executor(format!(
                "upstream MCP result exceeded {MAX_RESULT_BYTES} bytes"
            )));
        }
        let is_error = result.is_error.unwrap_or(false);
        Ok(ToolResult {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: call.request_id,
            content: result.content.into_iter().map(content).collect::<Vec<_>>(),
            structured_content: result.structured_content,
            error: is_error.then(|| ToolError {
                code: "upstream_tool_error".into(),
                message: "The upstream MCP tool reported an error".into(),
                details: None,
            }),
            retry: if is_error {
                RetryClassification::Never
            } else {
                RetryClassification::Safe
            },
            audit_reference: format!(
                "upstream-mcp:{}:{}",
                self.config.provider_id, call.request_id
            ),
        })
    }

    async fn cancel(&self, request_id: Uuid) -> Result<()> {
        let cancellation = self
            .inflight
            .lock()
            .await
            .get(&request_id)
            .cloned()
            .ok_or_else(|| FabricError::Invalid("request is not in flight".into()))?;
        cancellation.cancel();
        Ok(())
    }
}

async fn await_call(
    handle: RequestHandle<RoleClient>,
    cancellation: CancellationToken,
) -> std::result::Result<ServerResult, rmcp::service::ServiceError> {
    let request_id = handle.id.clone();
    let peer = handle.peer.clone();
    tokio::select! {
        response = handle.await_response() => response,
        () = cancellation.cancelled() => {
            peer.notify_cancelled(CancelledNotificationParam::new(
                Some(request_id),
                Some("cancelled by Fabric".into()),
            )).await?;
            Err(rmcp::service::ServiceError::Cancelled {
                reason: Some("cancelled by Fabric".into()),
            })
        }
    }
}

fn descriptor(provider_id: &str, tool: Tool) -> Result<ToolDescriptor> {
    let annotations = tool.annotations.unwrap_or_default();
    let input_schema = Value::Object((*tool.input_schema).clone());
    let output_schema = tool
        .output_schema
        .map(|schema| Value::Object((*schema).clone()));
    let name = tool.name.into_owned();
    if name.trim().is_empty() || name.len() > 256 {
        return Err(FabricError::Invalid(
            "upstream MCP tool name is invalid".into(),
        ));
    }
    let read_only = annotations.read_only_hint;
    let destructive = annotations.destructive_hint;
    let risk = if read_only == Some(true) {
        RiskLevel::ReadOnly
    } else if destructive == Some(true) {
        RiskLevel::High
    } else {
        RiskLevel::Medium
    };
    let mut permissions = vec![format!("mcp.{provider_id}.{name}")];
    if annotations.open_world_hint.unwrap_or(true) {
        permissions.push("network.open_world".into());
    }
    Ok(ToolDescriptor {
        protocol_version: PROTOCOL_VERSION.into(),
        stable_id: name.clone(),
        version: "mcp-discovered-v1".into(),
        title: tool
            .title
            .or(annotations.title.clone())
            .unwrap_or_else(|| name.clone()),
        description: tool
            .description
            .map_or_else(|| "Upstream MCP tool".into(), std::borrow::Cow::into_owned),
        input_schema,
        output_schema,
        platforms: vec![std::env::consts::OS.into()],
        risk,
        permissions,
        annotations: McpAnnotations {
            read_only_hint: read_only,
            destructive_hint: destructive,
            idempotent_hint: annotations.idempotent_hint,
            open_world_hint: annotations.open_world_hint,
        },
        provenance: ToolProvenance {
            source_kind: "upstream_mcp".into(),
            source_id: provider_id.into(),
            publisher: None,
            source_uri: None,
            signature_key_id: None,
        },
        descriptor_digest: String::new(),
    }
    .seal())
}

fn content(block: ContentBlock) -> ToolContent {
    match block {
        ContentBlock::Text(text) => ToolContent::Text { text: text.text },
        ContentBlock::Image(image) => ToolContent::Image {
            data: image.data,
            mime_type: image.mime_type,
        },
        ContentBlock::Audio(audio) => ToolContent::Text {
            text: format!("[audio content omitted: {}]", audio.mime_type),
        },
        ContentBlock::Resource(resource) => match resource.resource {
            ResourceContents::TextResourceContents { uri, text, .. } => ToolContent::Resource {
                uri,
                text: Some(text),
            },
            ResourceContents::BlobResourceContents { uri, .. } => {
                ToolContent::Resource { uri, text: None }
            }
            _ => ToolContent::Text {
                text: "[unsupported MCP resource content]".into(),
            },
        },
        ContentBlock::ResourceLink(resource) => ToolContent::Resource {
            uri: resource.uri,
            text: resource.description,
        },
        _ => ToolContent::Text {
            text: "[unsupported MCP content]".into(),
        },
    }
}

// A configured provider receives only essential platform settings and its
// explicit secret mappings. Never forward the daemon's environment wholesale.
fn isolate_environment(command: &mut tokio::process::Command) {
    command.env_clear();
    for name in [
        "PATH",
        "HOME",
        "USERPROFILE",
        "SYSTEMROOT",
        "WINDIR",
        "APPDATA",
        "LOCALAPPDATA",
        "TEMP",
        "TMP",
        "TMPDIR",
        "LANG",
        "LC_ALL",
        "PATHEXT",
        "COMSPEC",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
}

fn validate_config(config: &UpstreamMcpConfig) -> Result<()> {
    if config.provider_id.trim().is_empty() || config.provider_id.len() > 128 {
        return Err(FabricError::Invalid(
            "upstream MCP provider ID is invalid".into(),
        ));
    }
    if !config.executable.is_absolute() {
        return Err(FabricError::Invalid(
            "upstream MCP executable must be an absolute path".into(),
        ));
    }
    if config.call_timeout_secs == 0 || config.call_timeout_secs > 3600 {
        return Err(FabricError::Invalid(
            "upstream MCP call timeout must be between 1 and 3600 seconds".into(),
        ));
    }
    Ok(())
}

fn validate_environment_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
        && !name.as_bytes()[0].is_ascii_digit();
    if !valid {
        return Err(FabricError::Invalid(format!(
            "invalid child environment name {name}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_relative_executable_and_unknown_fields() {
        let config = UpstreamMcpConfig {
            provider_id: "brave.search".into(),
            executable: PathBuf::from("npx"),
            args: vec![],
            env_secret_refs: BTreeMap::new(),
            call_timeout_secs: 120,
        };
        assert!(validate_config(&config).is_err());
        assert!(
            serde_json::from_value::<UpstreamMcpConfig>(serde_json::json!({
                "providerId": "brave.search",
                "executable": "/usr/bin/true",
                "unexpected": true
            }))
            .is_err()
        );
    }

    #[test]
    fn child_environment_is_isolated() {
        let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
        cmd.env("UNRELATED_TOKEN", "synthetic");
        isolate_environment(&mut cmd);
        cmd.env("EXPLICIT_TEST_SETTING", "present");
        let result = cmd.args(["--exact", "tests::inspect_child_env"]).output();
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(result)
            .unwrap();
        assert!(result.status.success());
        assert!(String::from_utf8_lossy(&result.stdout).contains("1 passed"));
    }

    #[test]
    fn inspect_child_env() {
        if std::env::var_os("EXPLICIT_TEST_SETTING").is_some() {
            assert!(std::env::var_os("UNRELATED_TOKEN").is_none());
            assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_none());
        }
    }

    #[test]
    fn environment_names_are_strict() {
        assert!(validate_environment_name("BRAVE_API_KEY").is_ok());
        assert!(validate_environment_name("1_SECRET").is_err());
        assert!(validate_environment_name("BAD-NAME").is_err());
    }
}
