use std::{collections::HashMap, sync::Arc};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use fabric_protocol::{ToolCall, ToolProgressEvent, ToolResult, digest_json};

use crate::{Catalog, FabricError, FabricIdentity, PendingApprovalDecision, PolicyEngine, Result};

/// Returns the digest a human approval must authorize for an exact tool call.
///
/// The request ID, deadline, and proof are operational envelope fields, so they
/// are excluded from the approved subject. Every semantic, routing,
/// idempotency, and caller field remains bound into the digest. This lets an
/// MCP client retry a denied call with a human-issued proof without the newly
/// generated request ID or deadline invalidating that proof.
#[must_use]
pub fn approval_subject_digest(call: &ToolCall) -> String {
    let mut subject = call.clone();
    subject.request_id = uuid::Uuid::nil();
    subject.deadline = chrono::DateTime::<Utc>::UNIX_EPOCH;
    subject.approval_proof = None;
    digest_json(&subject)
}

#[async_trait]
pub trait ToolExecutor: Send + Sync {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult>;
    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        let _ = reporter;
        self.execute(call).await
    }
    async fn cancel(&self, request_id: uuid::Uuid) -> Result<()>;
}

#[async_trait]
pub trait ToolProgressReporter: Send + Sync {
    async fn report(&self, event: ToolProgressEvent);
}

struct NoopToolProgressReporter;

#[async_trait]
impl ToolProgressReporter for NoopToolProgressReporter {
    async fn report(&self, _event: ToolProgressEvent) {}
}

/// Routes calls to same-device and remote executors without creating another
/// capability catalog or lifecycle owner. The selected Fabric route's provider
/// id is the only dispatch key; each underlying executor retains its own
/// cancellation and transport semantics.
pub struct CompositeToolExecutor {
    providers: HashMap<String, Arc<dyn ToolExecutor>>,
    fallback: Arc<dyn ToolExecutor>,
    inflight: tokio::sync::Mutex<HashMap<uuid::Uuid, Arc<dyn ToolExecutor>>>,
}

impl CompositeToolExecutor {
    #[must_use]
    pub fn new(fallback: Arc<dyn ToolExecutor>) -> Self {
        Self {
            providers: HashMap::new(),
            fallback,
            inflight: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn with_provider(
        mut self,
        provider_id: impl Into<String>,
        executor: Arc<dyn ToolExecutor>,
    ) -> Self {
        self.providers.insert(provider_id.into(), executor);
        self
    }
}

#[async_trait]
impl ToolExecutor for CompositeToolExecutor {
    async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
        self.execute_with_progress(call, Arc::new(NoopToolProgressReporter))
            .await
    }

    async fn execute_with_progress(
        &self,
        call: &ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        let provider_id = call
            .route
            .as_ref()
            .ok_or_else(|| FabricError::Invalid("call route is missing".into()))?
            .provider_id
            .as_str();
        let executor = self
            .providers
            .get(provider_id)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.fallback));
        self.inflight
            .lock()
            .await
            .insert(call.request_id, Arc::clone(&executor));
        let result = executor.execute_with_progress(call, reporter).await;
        self.inflight.lock().await.remove(&call.request_id);
        result
    }

    async fn cancel(&self, request_id: uuid::Uuid) -> Result<()> {
        let executor = self
            .inflight
            .lock()
            .await
            .get(&request_id)
            .cloned()
            .ok_or_else(|| FabricError::Invalid("request is not in flight".into()))?;
        executor.cancel(request_id).await
    }
}

#[derive(Clone)]
pub struct FabricService {
    catalog: Catalog,
    policy: PolicyEngine,
    identity: FabricIdentity,
    executor: Arc<dyn ToolExecutor>,
    wait_for_owner_approval: bool,
}

impl FabricService {
    #[must_use]
    pub fn new(
        catalog: Catalog,
        policy: PolicyEngine,
        identity: FabricIdentity,
        executor: Arc<dyn ToolExecutor>,
    ) -> Self {
        Self {
            catalog,
            policy,
            identity,
            executor,
            wait_for_owner_approval: false,
        }
    }

    #[must_use]
    pub fn with_owner_approval_wait(mut self, enabled: bool) -> Self {
        self.wait_for_owner_approval = enabled;
        self
    }

    #[must_use]
    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub async fn call(&self, call: ToolCall) -> Result<ToolResult> {
        self.call_with_progress(call, Arc::new(NoopToolProgressReporter))
            .await
    }

    pub async fn call_with_progress(
        &self,
        mut call: ToolCall,
        reporter: Arc<dyn ToolProgressReporter>,
    ) -> Result<ToolResult> {
        if call.deadline <= Utc::now() {
            return Err(FabricError::DeadlineElapsed);
        }
        if call.idempotency_key.trim().is_empty() {
            return Err(FabricError::Invalid("idempotency key is required".into()));
        }
        let request_digest = approval_subject_digest(&call);
        if let Some(result) = self.catalog.get_idempotent_result(
            &call.caller_identity,
            &call.idempotency_key,
            &request_digest,
        )? {
            return Ok(result);
        }

        let mut leases = self.catalog.current_leases()?;
        if let Some(requested_route) = &call.route {
            leases.retain(|lease| {
                lease.provider_id == requested_route.provider_id
                    && lease.runtime_instance_id == requested_route.runtime_instance_id
                    && lease.revision == requested_route.lease_revision
            });
            if leases.is_empty() {
                return Err(FabricError::NoRoute(format!(
                    "{} on the requested provider generation",
                    call.tool_id
                )));
            }
        }
        let explicit_provider = call.route.as_ref().map(|route| route.provider_id.as_str());
        let decision = self.policy.select(
            &call.tool_id,
            &call.descriptor_digest,
            leases,
            explicit_provider,
        )?;

        call.route = Some(decision.route);
        if decision.approval_required {
            let approval_digest = approval_subject_digest(&call);
            let proof = if let Some(proof) = call.approval_proof.clone() {
                proof
            } else if self.wait_for_owner_approval {
                self.catalog.request_approval(
                    &approval_digest,
                    "tool.call",
                    &call.tool_id,
                    &call.caller_identity,
                    &serde_json::to_value(&call)
                        .map_err(|error| FabricError::Invalid(error.to_string()))?,
                    call.deadline,
                )?;
                loop {
                    if Utc::now() >= call.deadline {
                        return Err(FabricError::DeadlineElapsed);
                    }
                    match self
                        .catalog
                        .take_pending_approval_decision(&approval_digest, "tool.call")?
                    {
                        Some(PendingApprovalDecision::Approved(proof)) => break proof,
                        Some(PendingApprovalDecision::Denied) => {
                            return Err(FabricError::PolicyDenied(format!(
                                "{} was denied by the device owner",
                                call.tool_id
                            )));
                        }
                        None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                    }
                }
            } else {
                return Err(FabricError::ApprovalRequired(format!(
                    "{} requires human approval for subject digest {approval_digest}",
                    call.tool_id
                )));
            };
            self.catalog
                .consume_approval(&self.identity, &proof, &approval_digest, "tool.call")?;
        }

        let outbox_id = self.catalog.enqueue_outbox(
            "tool.call",
            &serde_json::to_value(&call)
                .map_err(|error| FabricError::Invalid(error.to_string()))?,
        )?;
        let result = self.executor.execute_with_progress(&call, reporter).await?;
        if result.request_id != call.request_id {
            return Err(FabricError::Executor(
                "executor returned a result for another request".into(),
            ));
        }
        self.catalog.save_idempotent_result(
            &call.caller_identity,
            &call.idempotency_key,
            &request_digest,
            &result,
            Utc::now() + Duration::hours(24),
        )?;
        self.catalog.acknowledge_outbox(outbox_id)?;
        Ok(result)
    }

    pub async fn cancel(&self, request_id: uuid::Uuid) -> Result<()> {
        self.executor.cancel(request_id).await
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, sync::Mutex};

    use chrono::{Duration, Utc};
    use fabric_protocol::{
        ArtifactProposal, McpAnnotations, PROTOCOL_VERSION, ProposalKind, ProposalState,
        ProviderHealth, ProviderLease, RetryClassification, RiskLevel, ToolContent, ToolDescriptor,
        ToolProvenance, ToolResult, digest_json,
    };
    use serde_json::json;

    use super::*;
    use crate::{PolicyProfile, SecretStore, sign_lease};

    #[derive(Default)]
    struct MemorySecrets(Mutex<HashMap<String, Vec<u8>>>);
    impl SecretStore for MemorySecrets {
        fn get(&self, name: &str) -> Result<Option<Vec<u8>>> {
            Ok(self.0.lock().unwrap().get(name).cloned())
        }
        fn set(&self, name: &str, value: &[u8]) -> Result<()> {
            self.0.lock().unwrap().insert(name.into(), value.to_vec());
            Ok(())
        }
    }

    struct EchoExecutor;
    #[async_trait]
    impl ToolExecutor for EchoExecutor {
        async fn execute(&self, call: &ToolCall) -> Result<ToolResult> {
            Ok(ToolResult {
                protocol_version: PROTOCOL_VERSION.into(),
                request_id: call.request_id,
                content: vec![ToolContent::Text {
                    text: call.input.to_string(),
                }],
                structured_content: Some(call.input.clone()),
                error: None,
                retry: RetryClassification::Never,
                audit_reference: "test".into(),
            })
        }
        async fn cancel(&self, _request_id: uuid::Uuid) -> Result<()> {
            Ok(())
        }
    }

    fn descriptor() -> ToolDescriptor {
        ToolDescriptor {
            protocol_version: PROTOCOL_VERSION.into(),
            stable_id: "test.echo".into(),
            version: "1.0.0".into(),
            title: "Echo".into(),
            description: "Echo a JSON value".into(),
            input_schema: json!({"type":"object"}),
            output_schema: Some(json!({"type":"object"})),
            platforms: vec!["any".into()],
            risk: RiskLevel::ReadOnly,
            permissions: vec![],
            annotations: McpAnnotations {
                read_only_hint: Some(true),
                destructive_hint: Some(false),
                idempotent_hint: Some(true),
                open_world_hint: Some(false),
            },
            provenance: ToolProvenance {
                source_kind: "test".into(),
                source_id: "echo".into(),
                publisher: None,
                source_uri: None,
                signature_key_id: None,
            },
            descriptor_digest: String::new(),
        }
        .seal()
    }

    fn test_lease(identity: &FabricIdentity, descriptor: &ToolDescriptor) -> ProviderLease {
        let mut lease = ProviderLease {
            protocol_version: PROTOCOL_VERSION.into(),
            provider_id: "provider".into(),
            device_id: "device".into(),
            runtime_instance_id: uuid::Uuid::new_v4(),
            revision: 1,
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(1),
            health: ProviderHealth::Healthy,
            platforms: vec![std::env::consts::OS.into()],
            locality: "same_device".into(),
            trust: 100,
            estimated_latency_ms: 1,
            estimated_cost_micros: 0,
            tools: vec![descriptor.clone()],
            signing_key_id: String::new(),
            signature: String::new(),
        };
        sign_lease(identity, &mut lease);
        lease
    }

    #[test]
    fn rejects_untrusted_and_repeated_leases_and_expires_routes() {
        let catalog = Catalog::in_memory().unwrap();
        let identity = FabricIdentity::load_or_create(&MemorySecrets::default()).unwrap();
        let lease = test_lease(&identity, &descriptor());
        assert!(matches!(
            catalog.upsert_lease(&lease),
            Err(FabricError::PolicyDenied(_))
        ));
        assert!(catalog.current_leases().unwrap().is_empty());
        catalog
            .trust_provider_key(
                "test",
                "provider",
                &identity.key_id(),
                &identity.public_key(),
            )
            .unwrap();
        catalog.upsert_lease(&lease).unwrap();
        assert!(matches!(
            catalog.upsert_lease(&lease),
            Err(FabricError::Invalid(_))
        ));
        assert_eq!(
            catalog
                .expire_stale_leases(lease.expires_at + Duration::seconds(1))
                .unwrap(),
            1
        );
        assert!(catalog.current_leases().unwrap().is_empty());
    }

    #[tokio::test]
    async fn call_is_routed_and_idempotent() {
        let catalog = Catalog::in_memory().unwrap();
        let identity = FabricIdentity::load_or_create(&MemorySecrets::default()).unwrap();
        catalog
            .trust_provider_key(
                "test",
                "provider",
                &identity.key_id(),
                &identity.public_key(),
            )
            .unwrap();
        let descriptor = descriptor();
        let lease = test_lease(&identity, &descriptor);
        catalog.upsert_lease(&lease).unwrap();
        let report = catalog.doctor().unwrap();
        assert_eq!(report.active_leases, 1);
        assert_eq!(report.active_tools, 1);
        let service = FabricService::new(
            catalog,
            PolicyEngine::new(PolicyProfile::default()),
            identity,
            Arc::new(EchoExecutor),
        );
        let call = ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: uuid::Uuid::new_v4(),
            tool_id: descriptor.stable_id.clone(),
            descriptor_digest: descriptor.descriptor_digest.clone(),
            input: json!({"hello":"world"}),
            deadline: Utc::now() + Duration::minutes(1),
            route: None,
            idempotency_key: "same".into(),
            caller_identity: "test".into(),
            approval_proof: None,
        };
        let first = service.call(call.clone()).await.unwrap();
        let second = service.call(call).await.unwrap();
        assert_eq!(first, second);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn high_risk_call_requires_an_exact_approval_and_replays_idempotently() {
        let catalog = Catalog::in_memory().unwrap();
        let identity = FabricIdentity::load_or_create(&MemorySecrets::default()).unwrap();
        catalog
            .trust_provider_key(
                "test",
                "provider",
                &identity.key_id(),
                &identity.public_key(),
            )
            .unwrap();
        let mut descriptor = descriptor();
        descriptor.risk = RiskLevel::High;
        descriptor = descriptor.seal();
        let mut lease = ProviderLease {
            protocol_version: PROTOCOL_VERSION.into(),
            provider_id: "provider".into(),
            device_id: "device".into(),
            runtime_instance_id: uuid::Uuid::new_v4(),
            revision: 1,
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::minutes(1),
            health: ProviderHealth::Healthy,
            platforms: vec![std::env::consts::OS.into()],
            locality: "same_device".into(),
            trust: 100,
            estimated_latency_ms: 1,
            estimated_cost_micros: 0,
            tools: vec![descriptor.clone()],
            signing_key_id: String::new(),
            signature: String::new(),
        };
        sign_lease(&identity, &mut lease);
        catalog.upsert_lease(&lease).unwrap();
        let service = FabricService::new(
            catalog,
            PolicyEngine::new(PolicyProfile::default()),
            identity.clone(),
            Arc::new(EchoExecutor),
        );
        let mut call = ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: uuid::Uuid::new_v4(),
            tool_id: descriptor.stable_id.clone(),
            descriptor_digest: descriptor.descriptor_digest.clone(),
            input: json!({"hello":"approved"}),
            deadline: Utc::now() + Duration::minutes(1),
            route: None,
            idempotency_key: "approved-call".into(),
            caller_identity: "test".into(),
            approval_proof: None,
        };

        let FabricError::ApprovalRequired(message) = service.call(call.clone()).await.unwrap_err()
        else {
            panic!("high-risk call did not require approval");
        };
        let digest = message
            .split_whitespace()
            .last()
            .expect("approval error must expose its exact subject digest")
            .to_string();
        call.request_id = uuid::Uuid::new_v4();
        call.deadline = Utc::now() + Duration::seconds(30);
        call.approval_proof = Some(
            identity
                .issue_approval(digest.clone(), "tool.call".into())
                .unwrap(),
        );
        let first = service.call(call.clone()).await.unwrap();
        let replay = service.call(call.clone()).await.unwrap();
        assert_eq!(replay, first);

        call.request_id = uuid::Uuid::new_v4();
        call.idempotency_key = "different-call".into();
        call.input = json!({"hello":"different"});
        let error = service.call(call).await.unwrap_err();
        assert!(matches!(error, FabricError::Invalid(_)));

        let waiting_service = service.clone().with_owner_approval_wait(true);
        let waiting_call = ToolCall {
            protocol_version: PROTOCOL_VERSION.into(),
            request_id: uuid::Uuid::new_v4(),
            tool_id: descriptor.stable_id,
            descriptor_digest: descriptor.descriptor_digest,
            input: json!({"hello":"owner-approved"}),
            deadline: Utc::now() + Duration::seconds(5),
            route: None,
            idempotency_key: "owner-approved-call".into(),
            caller_identity: "test".into(),
            approval_proof: None,
        };
        let waiting = tokio::spawn(async move { waiting_service.call(waiting_call).await });
        let pending = loop {
            let pending = service.catalog.pending_approvals().unwrap();
            if let Some(pending) = pending.into_iter().next() {
                break pending;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };
        let proof = identity
            .issue_approval(pending.subject_digest.clone(), pending.action.clone())
            .unwrap();
        service
            .catalog
            .decide_pending_approval(&pending.subject_digest, &pending.action, Some(&proof))
            .unwrap();
        assert!(waiting.await.unwrap().is_ok());
        assert!(service.catalog.pending_approvals().unwrap().is_empty());
    }

    #[test]
    fn proposal_requires_validation_approval_and_signed_activation() {
        let catalog = Catalog::in_memory().unwrap();
        let identity = FabricIdentity::load_or_create(&MemorySecrets::default()).unwrap();
        let now = Utc::now();
        let manifest = json!({"name": "test-skill", "files": ["SKILL.md"]});
        let proposal = catalog
            .create_proposal(ArtifactProposal {
                protocol_version: PROTOCOL_VERSION.into(),
                proposal_id: uuid::Uuid::new_v4(),
                kind: ProposalKind::Skill,
                title: "Test skill".into(),
                provenance: ToolProvenance {
                    source_kind: "test".into(),
                    source_id: "test".into(),
                    publisher: None,
                    source_uri: None,
                    signature_key_id: None,
                },
                state: ProposalState::Proposed,
                artifact_digest: digest_json(&manifest),
                staged_path: None,
                manifest,
                validation: None,
                activation: None,
                created_at: now,
                updated_at: now,
            })
            .unwrap();
        let proposal = catalog.stage_proposal(proposal.proposal_id, None).unwrap();
        let report =
            crate::ArtifactValidator::new(crate::ValidationPolicy::default()).validate(&proposal);
        assert!(report.valid);
        catalog
            .record_validation(proposal.proposal_id, report)
            .unwrap();
        catalog
            .decide_proposal(proposal.proposal_id, true, "human")
            .unwrap();
        let active = catalog
            .activate_proposal(proposal.proposal_id, &identity, "human")
            .unwrap();
        assert_eq!(active.state, ProposalState::Active);
        assert!(active.activation.is_some());
    }
}
