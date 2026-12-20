use std::{borrow::Cow, sync::Arc};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use fabric_core::{
    ArtifactValidator, CatalogEvent, FabricError, FabricService, ProposalFilter,
    ToolProgressReporter,
};
use fabric_protocol::{
    ArtifactProposal, PROTOCOL_VERSION, ProposalKind, ProposalState, ToolCall, ToolDescriptor,
    ToolProgressEvent, ToolProvenance, ToolRoute, digest_json,
};
use rmcp::{
    ErrorData, Peer, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResult, ContentBlock, Implementation, ListResourcesResult,
        ListToolsResult, Meta, PaginatedRequestParams, ProgressNotificationParam, ProgressToken,
        ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents,
        ServerCapabilities, ServerInfo, Tool, ToolAnnotations,
    },
    service::{NotificationContext, RequestContext},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

const SEARCH: &str = "fabric_search_tools";
const GET_TOOL: &str = "fabric_get_tool";
const CALL_TOOL: &str = "fabric_call_tool";
const PROPOSE: &str = "fabric_propose_artifact";
const GET_PROPOSAL: &str = "fabric_get_proposal";

struct McpToolProgressReporter {
    peer: Peer<RoleServer>,
    token: ProgressToken,
}

#[async_trait]
impl ToolProgressReporter for McpToolProgressReporter {
    async fn report(&self, event: ToolProgressEvent) {
        let mut metadata = serde_json::Map::new();
        if let Ok(value) = serde_json::to_value(&event) {
            metadata.insert("app.openrtc.fabric/progress".into(), value);
        }
        let mut notification = ProgressNotificationParam::new(
            self.token.clone(),
            event
                .progress
                .unwrap_or_else(|| f64::from(u32::try_from(event.sequence).unwrap_or(u32::MAX))),
        )
        .with_message(event.message);
        notification.total = event.total;
        notification.meta = (!metadata.is_empty()).then_some(Meta(metadata));
        let _ = self.peer.notify_progress(notification).await;
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProjectionConfig {
    pub direct_tool_allowlist: Vec<String>,
}

#[derive(Clone)]
pub struct FabricMcp {
    service: FabricService,
    validator: ArtifactValidator,
    projection: ProjectionConfig,
    verifier: Option<fabric_core::caller::CallerVerifier>,
}

impl FabricMcp {
    #[must_use]
    pub fn new(
        service: FabricService,
        validator: ArtifactValidator,
        projection: ProjectionConfig,
    ) -> Self {
        Self {
            service,
            validator,
            projection,
            verifier: None,
        }
    }

    #[must_use]
    pub fn with_verifier(mut self, verifier: fabric_core::caller::CallerVerifier) -> Self {
        self.verifier = Some(verifier);
        self
    }

    fn stable_tools() -> Vec<Tool> {
        vec![
            tool(
                SEARCH,
                "Search the Fabric catalog without loading every capability schema.",
                json!({"type":"object","properties":{"query":{"type":"string"},"cursor":{"type":["string","null"]},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["query"],"additionalProperties":false}),
                true,
            ),
            tool(
                GET_TOOL,
                "Inspect one exact Fabric tool descriptor and its provenance.",
                json!({"type":"object","properties":{"toolId":{"type":"string"},"descriptorDigest":{"type":["string","null"]}},"required":["toolId"],"additionalProperties":false}),
                true,
            ),
            tool(
                CALL_TOOL,
                "Route and execute one exact Fabric tool descriptor. High-risk calls require an out-of-band human approval proof.",
                json!({"type":"object","properties":{"toolId":{"type":"string"},"descriptorDigest":{"type":"string"},"input":{},"deadlineMs":{"type":"integer","minimum":1,"maximum":3_600_000},"idempotencyKey":{"type":"string","minLength":1},"providerId":{"type":["string","null"]},"runtimeInstanceId":{"type":["string","null"]},"leaseRevision":{"type":["integer","null"]},"approvalProof":{"type":["string","null"]}},"required":["toolId","descriptorDigest","input","idempotencyKey"],"additionalProperties":false}),
                false,
            ),
            tool(
                PROPOSE,
                "Create a staged Fabric artifact proposal. This never installs, approves, or activates the artifact.",
                json!({"type":"object","properties":{"kind":{"enum":["skill","mcp_connection","declarative_provider","wasi_provider"]},"title":{"type":"string"},"manifest":{"type":"object"},"sourceId":{"type":"string"},"sourceUri":{"type":["string","null"]}},"required":["kind","title","manifest","sourceId"],"additionalProperties":false}),
                false,
            ),
            tool(
                GET_PROPOSAL,
                "Inspect a Fabric artifact proposal and its validation report.",
                json!({"type":"object","properties":{"proposalId":{"type":"string","format":"uuid"}},"required":["proposalId"],"additionalProperties":false}),
                true,
            ),
        ]
    }

    fn projected_tools(&self) -> Vec<Tool> {
        if self.projection.direct_tool_allowlist.is_empty() {
            return vec![];
        }
        self.service.catalog().snapshot().map_or_else(
            |_| vec![],
            |snapshot| {
                snapshot
                    .tools
                    .into_iter()
                    .filter(|descriptor| {
                        self.projection
                            .direct_tool_allowlist
                            .iter()
                            .any(|id| id == &descriptor.stable_id)
                    })
                    .filter_map(descriptor_to_mcp_tool)
                    .collect()
            },
        )
    }

    async fn invoke(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let arguments = Value::Object(request.arguments.unwrap_or_default());
        let proof = request
            .meta
            .as_ref()
            .and_then(|m| m.get("app.openrtc.fabric/caller.v1"))
            .or_else(|| context.meta.get("app.openrtc.fabric/caller.v1"));
        let caller = match (proof, &self.verifier) {
            (Some(proof), Some(verifier)) if request.name.as_ref() == CALL_TOOL => {
                match verifier.verify(proof, CALL_TOOL, &arguments) {
                    Ok(caller) => Some(caller),
                    Err(error) => return result_to_mcp(Err(error)),
                }
            }
            _ => None,
        };
        let progress_token = request
            .meta
            .as_ref()
            .and_then(rmcp::model::Meta::get_progress_token);
        let progress_reporter = progress_token.clone().map(|token| {
            Arc::new(McpToolProgressReporter {
                peer: context.peer.clone(),
                token,
            }) as Arc<dyn ToolProgressReporter>
        });
        if let Some(token) = progress_token.clone() {
            let _ = context
                .peer
                .notify_progress(
                    ProgressNotificationParam::new(token, 0.0)
                        .with_total(1.0)
                        .with_message("Fabric accepted the request"),
                )
                .await;
        }
        let result = match request.name.as_ref() {
            SEARCH => self.search(arguments),
            GET_TOOL => self.get_tool(arguments),
            PROPOSE => self.propose(arguments),
            GET_PROPOSAL => self.get_proposal(arguments),
            CALL_TOOL => {
                self.call_tool(
                    arguments,
                    context.ct.clone(),
                    progress_reporter.clone(),
                    caller,
                )
                .await
            }
            name if self
                .projection
                .direct_tool_allowlist
                .iter()
                .any(|item| item == name) =>
            {
                self.call_projected(
                    name,
                    arguments,
                    context.ct.clone(),
                    progress_reporter.clone(),
                )
                .await
            }
            name => Err(FabricError::Invalid(format!("unknown MCP tool {name}"))),
        };
        if let Some(token) = progress_token {
            let _ = context
                .peer
                .notify_progress(
                    ProgressNotificationParam::new(token, 1.0)
                        .with_total(1.0)
                        .with_message("Fabric request completed"),
                )
                .await;
        }
        result_to_mcp(result)
    }

    fn search(&self, value: Value) -> fabric_core::Result<Value> {
        let input: SearchInput = from_value(value)?;
        serde_json::to_value(self.service.catalog().search_tools(
            &input.query,
            input.cursor.as_deref(),
            input.limit.unwrap_or(20),
        )?)
        .map_err(invalid)
    }

    fn get_tool(&self, value: Value) -> fabric_core::Result<Value> {
        let input: GetToolInput = from_value(value)?;
        serde_json::to_value(
            self.service
                .catalog()
                .get_tool(&input.tool_id, input.descriptor_digest.as_deref())?,
        )
        .map_err(invalid)
    }

    fn propose(&self, value: Value) -> fabric_core::Result<Value> {
        let input: ProposeInput = from_value(value)?;
        let now = Utc::now();
        let proposal = ArtifactProposal {
            protocol_version: PROTOCOL_VERSION.into(),
            proposal_id: Uuid::new_v4(),
            kind: input.kind,
            title: input.title,
            provenance: ToolProvenance {
                source_kind: "mcp_proposal".into(),
                source_id: input.source_id,
                publisher: None,
                source_uri: input.source_uri,
                signature_key_id: None,
            },
            state: ProposalState::Proposed,
            artifact_digest: digest_json(&input.manifest),
            staged_path: None,
            manifest: input.manifest,
            validation: None,
            activation: None,
            created_at: now,
            updated_at: now,
        };
        let proposal = self.service.catalog().create_proposal(proposal)?;
        let proposal = self
            .service
            .catalog()
            .stage_proposal(proposal.proposal_id, None)?;
        let report = self.validator.validate(&proposal);
        serde_json::to_value(
            self.service
                .catalog()
                .record_validation(proposal.proposal_id, report)?,
        )
        .map_err(invalid)
    }

    fn get_proposal(&self, value: Value) -> fabric_core::Result<Value> {
        let input: GetProposalInput = from_value(value)?;
        serde_json::to_value(self.service.catalog().get_proposal(input.proposal_id)?)
            .map_err(invalid)
    }

    async fn call_tool(
        &self,
        value: Value,
        cancellation: tokio_util::sync::CancellationToken,
        progress: Option<Arc<dyn ToolProgressReporter>>,
        caller: Option<fabric_core::caller::VerifiedCaller>,
    ) -> fabric_core::Result<Value> {
        let input: CallInput = from_value(value)?;
        let mut call = input.into_call()?;
        if let Some(host) = &caller {
            call.caller_identity = host.subject();
        }
        let request_id = call.request_id;
        let execution = async {
            tokio::select! {
                result = async {
                    match progress {
                        Some(reporter) => self.service.call_with_progress(call, reporter).await,
                        None => self.service.call(call).await,
                    }
                } => serde_json::to_value(result?).map_err(invalid),
                () = cancellation.cancelled() => {
                    self.service.cancel(request_id).await?;
                    Err(FabricError::Executor("request cancelled by MCP client".into()))
                }
            }
        };
        match caller {
            Some(host) => host.scope(request_id, execution).await,
            None => execution.await,
        }
    }

    async fn call_projected(
        &self,
        name: &str,
        input: Value,
        cancellation: tokio_util::sync::CancellationToken,
        progress: Option<Arc<dyn ToolProgressReporter>>,
    ) -> fabric_core::Result<Value> {
        let descriptor = self
            .service
            .catalog()
            .get_tool(name, None)?
            .ok_or_else(|| FabricError::NoRoute(name.into()))?;
        self.call_tool(
            serde_json::to_value(CallInput {
                tool_id: name.into(),
                descriptor_digest: descriptor.descriptor_digest,
                input,
                deadline_ms: Some(300_000),
                idempotency_key: Uuid::new_v4().to_string(),
                provider_id: None,
                runtime_instance_id: None,
                lease_revision: None,
                approval_proof: None,
            })
            .map_err(invalid)?,
            cancellation,
            progress,
            None,
        )
        .await
    }
}

impl ServerHandler for FabricMcp {
    fn get_info(&self) -> ServerInfo {
        ServerInfo::new(ServerCapabilities::builder().enable_tools().enable_tool_list_changed().enable_resources().enable_resources_list_changed().build())
            .with_server_info(Implementation::new("fabric", env!("CARGO_PKG_VERSION")))
            .with_instructions("Use Fabric's search/get/call flow. Approval and activation are intentionally unavailable to models.")
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let mut tools = Self::stable_tools();
        tools.extend(self.projected_tools());
        let offset = request
            .and_then(|request| request.cursor)
            .and_then(|cursor| cursor.parse::<usize>().ok())
            .unwrap_or(0);
        let end = offset.saturating_add(100).min(tools.len());
        let page = tools.get(offset..end).unwrap_or_default().to_vec();
        Ok(ListToolsResult {
            tools: page,
            next_cursor: (end < tools.len()).then(|| end.to_string()),
            meta: None,
        })
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResult, ErrorData> {
        Ok(self.invoke(request, context).await)
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, ErrorData> {
        Ok(ListResourcesResult {
            resources: vec![
                Resource::new("fabric://catalog/report", "fabric-catalog-report")
                    .with_title("Fabric catalog report")
                    .with_description("Current signed provider leases and tool catalog revision")
                    .with_mime_type("application/json"),
                Resource::new("fabric://proposals/report", "fabric-proposals-report")
                    .with_title("Fabric proposals report")
                    .with_description("Staged artifact proposals and validation reports")
                    .with_mime_type("application/json"),
            ],
            ..Default::default()
        })
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResult, ErrorData> {
        let value = match request.uri.as_str() {
            "fabric://catalog/report" => self
                .service
                .catalog()
                .snapshot()
                .and_then(|snapshot| serde_json::to_value(snapshot).map_err(invalid)),
            "fabric://proposals/report" => self
                .service
                .catalog()
                .list_proposals(&ProposalFilter::default())
                .and_then(|proposals| serde_json::to_value(proposals).map_err(invalid)),
            _ => {
                return Err(ErrorData::resource_not_found(
                    "Fabric resource not found",
                    Some(json!({"uri": request.uri})),
                ));
            }
        }
        .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        Ok(ReadResourceResult::new(vec![
            ResourceContents::text(value.to_string(), request.uri)
                .with_mime_type("application/json"),
        ]))
    }

    async fn on_initialized(&self, context: NotificationContext<RoleServer>) {
        let mut events = self.service.catalog().subscribe();
        let peer = context.peer;
        tokio::spawn(async move {
            while let Ok(event) = events.recv().await {
                match event {
                    CatalogEvent::RevisionChanged { .. } => {
                        let _ = peer.notify_tool_list_changed().await;
                        let _ = peer.notify_resource_list_changed().await;
                    }
                    CatalogEvent::ProposalChanged { .. } => {
                        let _ = peer.notify_resource_list_changed().await;
                    }
                }
            }
        });
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SearchInput {
    query: String,
    cursor: Option<String>,
    limit: Option<usize>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetToolInput {
    tool_id: String,
    descriptor_digest: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct GetProposalInput {
    proposal_id: Uuid,
}
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProposeInput {
    kind: ProposalKind,
    title: String,
    manifest: Value,
    source_id: String,
    source_uri: Option<String>,
}
#[derive(Debug, Clone, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CallInput {
    tool_id: String,
    descriptor_digest: String,
    input: Value,
    deadline_ms: Option<i64>,
    idempotency_key: String,
    provider_id: Option<String>,
    runtime_instance_id: Option<Uuid>,
    lease_revision: Option<u64>,
    approval_proof: Option<String>,
}

impl CallInput {
    fn into_call(self) -> fabric_core::Result<ToolCall> {
        let route = match (
            self.provider_id,
            self.runtime_instance_id,
            self.lease_revision,
        ) {
            (None, None, None) => None,
            (Some(provider_id), Some(runtime_instance_id), Some(lease_revision)) => {
                Some(ToolRoute {
                    provider_id,
                    runtime_instance_id,
                    lease_revision,
                })
            }
            _ => {
                return Err(FabricError::Invalid(
                    "explicit route requires providerId, runtimeInstanceId, and leaseRevision"
                        .into(),
                ));
            }
        };
        Ok(ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: Uuid::new_v4(),
            tool_id: self.tool_id,
            descriptor_digest: self.descriptor_digest,
            input: self.input,
            deadline: Utc::now()
                + Duration::milliseconds(self.deadline_ms.unwrap_or(300_000).clamp(1, 3_600_000)),
            route,
            idempotency_key: self.idempotency_key,
            caller_identity: "mcp".into(),
            approval_proof: self.approval_proof,
        })
    }
}

#[allow(clippy::needless_pass_by_value)]
fn tool(name: &'static str, description: &'static str, schema: Value, read_only: bool) -> Tool {
    let schema = schema.as_object().cloned().unwrap_or_default();
    Tool::new(name, description, schema).with_annotations(ToolAnnotations::from_raw(
        None,
        Some(read_only),
        Some(!read_only),
        Some(read_only),
        Some(false),
    ))
}

fn descriptor_to_mcp_tool(descriptor: ToolDescriptor) -> Option<Tool> {
    let schema = descriptor.input_schema.as_object()?.clone();
    let mut tool = Tool::new(
        Cow::Owned(descriptor.stable_id),
        Cow::Owned(descriptor.description),
        schema,
    )
    .with_title(descriptor.title)
    .with_annotations(ToolAnnotations::from_raw(
        None,
        descriptor.annotations.read_only_hint,
        descriptor.annotations.destructive_hint,
        descriptor.annotations.idempotent_hint,
        descriptor.annotations.open_world_hint,
    ));
    if let Some(output) = descriptor
        .output_schema
        .and_then(|value| value.as_object().cloned())
    {
        tool = tool.with_raw_output_schema(Arc::new(output));
    }
    Some(tool)
}

fn from_value<T: for<'de> Deserialize<'de>>(value: Value) -> fabric_core::Result<T> {
    serde_json::from_value(value).map_err(invalid)
}
#[allow(clippy::needless_pass_by_value)]
fn invalid(error: serde_json::Error) -> FabricError {
    FabricError::Invalid(error.to_string())
}

fn result_to_mcp(result: fabric_core::Result<Value>) -> CallToolResult {
    match result {
        Ok(value) => {
            let mut result = CallToolResult::structured(value);
            result.is_error = Some(false);
            result
        }
        Err(error) => {
            let mut result = CallToolResult::error(vec![ContentBlock::text(error.to_string())]);
            result.structured_content =
                Some(json!({"error":{"code": error_code(&error), "message": error.to_string()}}));
            result
        }
    }
}

fn error_code(error: &FabricError) -> &'static str {
    match error {
        FabricError::Invalid(_) => "invalid_request",
        FabricError::PolicyDenied(_) => "policy_denied",
        FabricError::ApprovalRequired(_) => "approval_required",
        FabricError::NoRoute(_) => "no_route",
        FabricError::DeadlineElapsed => "deadline_elapsed",
        FabricError::IdempotencyConflict => "idempotency_conflict",
        FabricError::Catalog(_) | FabricError::Executor(_) | FabricError::SecretStore(_) => {
            "internal_error"
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use async_trait::async_trait;
    use fabric_core::{
        Catalog, FabricIdentity, PolicyEngine, PolicyProfile, SecretStore, ToolExecutor,
        ValidationPolicy,
    };
    use fabric_protocol::{ToolCall, ToolResult};
    use rmcp::{ServiceExt, model::CallToolRequestParams};

    use super::*;

    #[derive(Default)]
    struct MemorySecrets(Mutex<HashMap<String, Vec<u8>>>);
    impl SecretStore for MemorySecrets {
        fn get(&self, name: &str) -> fabric_core::Result<Option<Vec<u8>>> {
            Ok(self.0.lock().expect("secret lock").get(name).cloned())
        }
        fn set(&self, name: &str, value: &[u8]) -> fabric_core::Result<()> {
            self.0
                .lock()
                .expect("secret lock")
                .insert(name.into(), value.to_vec());
            Ok(())
        }
    }

    struct NoopExecutor;
    #[async_trait]
    impl ToolExecutor for NoopExecutor {
        async fn execute(&self, _call: &ToolCall) -> fabric_core::Result<ToolResult> {
            Err(FabricError::Executor("not called by this test".into()))
        }
        async fn cancel(&self, _request_id: Uuid) -> fabric_core::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn progressive_surface_is_mcp_interoperable() {
        let catalog = Catalog::in_memory().expect("catalog");
        let identity = FabricIdentity::load_or_create(&MemorySecrets::default()).expect("identity");
        let fabric = FabricMcp::new(
            FabricService::new(
                catalog,
                PolicyEngine::new(PolicyProfile::default()),
                identity,
                Arc::new(NoopExecutor),
            ),
            ArtifactValidator::new(ValidationPolicy::default()),
            ProjectionConfig::default(),
        );
        let (server_transport, client_transport) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            fabric
                .serve(server_transport)
                .await
                .expect("serve")
                .waiting()
                .await
                .expect("wait");
        });
        let client = ().serve(client_transport).await.expect("connect client");
        let tools = client.list_all_tools().await.expect("list tools");
        assert_eq!(tools.len(), 5);
        assert!(tools.iter().any(|tool| tool.name == SEARCH));

        let result = client
            .call_tool(
                CallToolRequestParams::new(SEARCH)
                    .with_arguments(json!({"query":"filesystem"}).as_object().unwrap().clone()),
            )
            .await
            .expect("search call");
        assert_eq!(result.is_error, Some(false));
        assert!(result.structured_content.is_some());
        client.cancel().await.expect("cancel client");
        server.await.expect("server task");
    }
}
