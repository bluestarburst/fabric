use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use fabric_protocol::{
    ArtifactProposal, CatalogPage, ProposalKind, ProposalState, ProviderLease, ToolDescriptor,
    ToolResult, ValidationReport, digest_json,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{AuditRecord, FabricError, FabricIdentity, Result};

const MIGRATION: &str = include_str!("../../../migrations/0001_initial.sql");

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogEvent {
    RevisionChanged {
        revision: u64,
    },
    ProposalChanged {
        proposal_id: Uuid,
        state: ProposalState,
    },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogSnapshot {
    pub revision: u64,
    pub leases: Vec<ProviderLease>,
    pub tools: Vec<ToolDescriptor>,
}

#[derive(Debug, Clone, Default)]
pub struct ProposalFilter {
    pub kind: Option<ProposalKind>,
    pub state: Option<ProposalState>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub database_ok: bool,
    pub schema_version: u64,
    pub catalog_revision: u64,
    pub active_leases: usize,
    pub active_tools: usize,
    pub pending_proposals: usize,
    pub unacknowledged_outbox: usize,
    pub audit_chain_ok: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingApproval {
    pub subject_digest: String,
    pub action: String,
    pub tool_id: String,
    pub caller_identity: String,
    pub requested_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PendingApprovalDecision {
    Approved(String),
    Denied,
}

#[derive(Clone)]
pub struct Catalog {
    connection: Arc<Mutex<Connection>>,
    events: broadcast::Sender<CatalogEvent>,
}

impl Catalog {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let connection = Connection::open(path).map_err(catalog_error)?;
        Self::from_connection(connection)
    }

    pub fn in_memory() -> Result<Self> {
        Self::from_connection(Connection::open_in_memory().map_err(catalog_error)?)
    }

    fn from_connection(connection: Connection) -> Result<Self> {
        connection.execute_batch(MIGRATION).map_err(catalog_error)?;
        let (events, _) = broadcast::channel(128);
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            events,
        })
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<CatalogEvent> {
        self.events.subscribe()
    }

    pub fn revision(&self) -> Result<u64> {
        let connection = self.connection.lock().map_err(poisoned)?;
        read_revision(&connection)
    }

    pub fn trust_provider_key(
        &self,
        actor: &str,
        provider_id: &str,
        key_id: &str,
        public_key: &VerifyingKey,
    ) -> Result<()> {
        let mut connection = self.connection.lock().map_err(poisoned)?;
        let transaction = connection.transaction().map_err(catalog_error)?;
        transaction
            .execute(
                "INSERT INTO provider_keys(provider_id, key_id, public_key_base64, trusted_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(provider_id, key_id) DO UPDATE SET public_key_base64=excluded.public_key_base64, trusted_at=excluded.trusted_at",
                params![provider_id, key_id, STANDARD.encode(public_key.to_bytes()), Utc::now().to_rfc3339()],
            )
            .map_err(catalog_error)?;
        append_audit(
            &transaction,
            actor,
            "provider_key.trust",
            provider_id,
            "accepted",
            json!({"keyId": key_id}),
        )?;
        transaction.commit().map_err(catalog_error)
    }

    pub fn upsert_lease(&self, lease: &ProviderLease) -> Result<u64> {
        validate_lease(lease)?;
        let mut connection = self.connection.lock().map_err(poisoned)?;
        let transaction = connection.transaction().map_err(catalog_error)?;
        verify_lease_signature(&transaction, lease)?;
        let existing_revision = transaction
            .query_row(
                "SELECT revision FROM provider_leases WHERE provider_id=?1 AND runtime_instance_id=?2",
                params![lease.provider_id, lease.runtime_instance_id.to_string()],
                |row| row.get::<_, u64>(0),
            )
            .optional()
            .map_err(catalog_error)?;
        if existing_revision.is_some_and(|revision| lease.revision <= revision) {
            return Err(FabricError::Invalid(
                "lease revision must increase monotonically".into(),
            ));
        }
        transaction
            .execute(
                "INSERT INTO provider_leases(provider_id, runtime_instance_id, device_id, revision, issued_at, expires_at, health, lease_json, signature)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT(provider_id, runtime_instance_id) DO UPDATE SET
                   device_id=excluded.device_id, revision=excluded.revision, issued_at=excluded.issued_at,
                   expires_at=excluded.expires_at, health=excluded.health, lease_json=excluded.lease_json,
                   signature=excluded.signature",
                params![
                    lease.provider_id,
                    lease.runtime_instance_id.to_string(),
                    lease.device_id,
                    lease.revision,
                    lease.issued_at.to_rfc3339(),
                    lease.expires_at.to_rfc3339(),
                    format!("{:?}", lease.health).to_ascii_lowercase(),
                    serde_json::to_string(lease).map_err(invalid_json)?,
                    lease.signature,
                ],
            )
            .map_err(catalog_error)?;
        transaction
            .execute(
                "DELETE FROM catalog_tools WHERE provider_id=?1 AND runtime_instance_id=?2",
                params![lease.provider_id, lease.runtime_instance_id.to_string()],
            )
            .map_err(catalog_error)?;
        for descriptor in &lease.tools {
            transaction
                .execute(
                    "INSERT INTO catalog_tools(provider_id, runtime_instance_id, tool_id, descriptor_digest, descriptor_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![
                        lease.provider_id,
                        lease.runtime_instance_id.to_string(),
                        descriptor.stable_id,
                        descriptor.descriptor_digest,
                        serde_json::to_string(descriptor).map_err(invalid_json)?,
                    ],
                )
                .map_err(catalog_error)?;
        }
        let revision = bump_revision(&transaction)?;
        append_audit(
            &transaction,
            &lease.provider_id,
            "lease.upsert",
            &lease.runtime_instance_id.to_string(),
            "accepted",
            json!({"leaseRevision": lease.revision, "catalogRevision": revision}),
        )?;
        transaction.commit().map_err(catalog_error)?;
        let _ = self.events.send(CatalogEvent::RevisionChanged { revision });
        Ok(revision)
    }

    pub fn expire_stale_leases(&self, now: DateTime<Utc>) -> Result<usize> {
        let mut connection = self.connection.lock().map_err(poisoned)?;
        let transaction = connection.transaction().map_err(catalog_error)?;
        let removed = transaction
            .execute(
                "DELETE FROM provider_leases WHERE expires_at <= ?1",
                params![now.to_rfc3339()],
            )
            .map_err(catalog_error)?;
        if removed == 0 {
            transaction.commit().map_err(catalog_error)?;
            return Ok(0);
        }
        let revision = bump_revision(&transaction)?;
        append_audit(
            &transaction,
            "fabric",
            "lease.expire",
            "catalog",
            "accepted",
            json!({"removed": removed, "catalogRevision": revision}),
        )?;
        transaction.commit().map_err(catalog_error)?;
        let _ = self.events.send(CatalogEvent::RevisionChanged { revision });
        Ok(removed)
    }

    pub fn current_leases(&self) -> Result<Vec<ProviderLease>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let mut statement = connection
            .prepare("SELECT lease_json FROM provider_leases WHERE expires_at > ?1 ORDER BY provider_id, runtime_instance_id")
            .map_err(catalog_error)?;
        let values = statement
            .query_map(params![Utc::now().to_rfc3339()], |row| {
                row.get::<_, String>(0)
            })
            .map_err(catalog_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(catalog_error)?;
        values
            .into_iter()
            .map(|value| serde_json::from_str(&value).map_err(invalid_json))
            .collect()
    }

    pub fn snapshot(&self) -> Result<CatalogSnapshot> {
        let revision = self.revision()?;
        let leases = self.current_leases()?;
        let mut tools = leases
            .iter()
            .flat_map(|lease| lease.tools.clone())
            .collect::<Vec<_>>();
        tools.sort_by(|left, right| {
            (&left.stable_id, &left.descriptor_digest)
                .cmp(&(&right.stable_id, &right.descriptor_digest))
        });
        tools.dedup_by(|left, right| {
            left.stable_id == right.stable_id && left.descriptor_digest == right.descriptor_digest
        });
        Ok(CatalogSnapshot {
            revision,
            leases,
            tools,
        })
    }

    pub fn search_tools(
        &self,
        query: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<CatalogPage<ToolDescriptor>> {
        let snapshot = self.snapshot()?;
        let query = query.to_ascii_lowercase();
        let offset = cursor
            .and_then(|value| value.parse::<usize>().ok())
            .unwrap_or(0);
        let filtered = snapshot
            .tools
            .into_iter()
            .filter(|tool| {
                query.is_empty()
                    || tool.stable_id.to_ascii_lowercase().contains(&query)
                    || tool.title.to_ascii_lowercase().contains(&query)
                    || tool.description.to_ascii_lowercase().contains(&query)
            })
            .collect::<Vec<_>>();
        let end = offset
            .saturating_add(limit.clamp(1, 100))
            .min(filtered.len());
        let items = filtered.get(offset..end).unwrap_or_default().to_vec();
        Ok(CatalogPage {
            revision: snapshot.revision,
            items,
            next_cursor: (end < filtered.len()).then(|| end.to_string()),
        })
    }

    pub fn get_tool(&self, tool_id: &str, digest: Option<&str>) -> Result<Option<ToolDescriptor>> {
        Ok(self.snapshot()?.tools.into_iter().find(|tool| {
            tool.stable_id == tool_id
                && digest.is_none_or(|expected| tool.descriptor_digest == expected)
        }))
    }

    pub fn create_proposal(&self, mut proposal: ArtifactProposal) -> Result<ArtifactProposal> {
        if proposal.artifact_digest != digest_json(&proposal.manifest) {
            return Err(FabricError::Invalid(
                "proposal artifact digest mismatch".into(),
            ));
        }
        proposal.state = ProposalState::Proposed;
        proposal.updated_at = Utc::now();
        let mut connection = self.connection.lock().map_err(poisoned)?;
        let transaction = connection.transaction().map_err(catalog_error)?;
        transaction.execute(
            "INSERT INTO proposals(proposal_id, kind, state, artifact_digest, proposal_json, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![proposal.proposal_id.to_string(), serde_json::to_string(&proposal.kind).map_err(invalid_json)?, serde_json::to_string(&proposal.state).map_err(invalid_json)?, proposal.artifact_digest, serde_json::to_string(&proposal).map_err(invalid_json)?, proposal.created_at.to_rfc3339(), proposal.updated_at.to_rfc3339()],
        ).map_err(catalog_error)?;
        append_audit(
            &transaction,
            "proposal",
            "proposal.create",
            &proposal.proposal_id.to_string(),
            "accepted",
            json!({"kind": proposal.kind}),
        )?;
        transaction.commit().map_err(catalog_error)?;
        let _ = self.events.send(CatalogEvent::ProposalChanged {
            proposal_id: proposal.proposal_id,
            state: proposal.state.clone(),
        });
        Ok(proposal)
    }

    pub fn get_proposal(&self, proposal_id: Uuid) -> Result<Option<ArtifactProposal>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let value = connection
            .query_row(
                "SELECT proposal_json FROM proposals WHERE proposal_id=?1",
                params![proposal_id.to_string()],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map_err(catalog_error)?;
        value
            .map(|value| serde_json::from_str(&value).map_err(invalid_json))
            .transpose()
    }

    pub fn list_proposals(&self, filter: &ProposalFilter) -> Result<Vec<ArtifactProposal>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let mut statement = connection
            .prepare("SELECT proposal_json FROM proposals ORDER BY created_at DESC")
            .map_err(catalog_error)?;
        let values = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(catalog_error)?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(catalog_error)?;
        let mut proposals = values
            .into_iter()
            .map(|value| serde_json::from_str::<ArtifactProposal>(&value).map_err(invalid_json))
            .collect::<Result<Vec<_>>>()?;
        proposals.retain(|proposal| {
            filter
                .kind
                .as_ref()
                .is_none_or(|kind| &proposal.kind == kind)
                && filter
                    .state
                    .as_ref()
                    .is_none_or(|state| &proposal.state == state)
        });
        Ok(proposals)
    }

    pub fn record_validation(
        &self,
        proposal_id: Uuid,
        report: ValidationReport,
    ) -> Result<ArtifactProposal> {
        let state = if report.valid {
            ProposalState::Validated
        } else {
            ProposalState::Staged
        };
        self.update_proposal(
            proposal_id,
            state,
            "proposal.validate",
            "validator",
            |proposal| {
                proposal.validation = Some(report);
            },
        )
    }

    pub fn stage_proposal(
        &self,
        proposal_id: Uuid,
        staged_path: Option<String>,
    ) -> Result<ArtifactProposal> {
        self.update_proposal(
            proposal_id,
            ProposalState::Staged,
            "proposal.stage",
            "fabric",
            |proposal| proposal.staged_path = staged_path,
        )
    }

    pub fn decide_proposal(
        &self,
        proposal_id: Uuid,
        approve: bool,
        actor: &str,
    ) -> Result<ArtifactProposal> {
        let target = if approve {
            ProposalState::Approved
        } else {
            ProposalState::Rejected
        };
        self.update_proposal(
            proposal_id,
            target,
            if approve {
                "proposal.approve"
            } else {
                "proposal.reject"
            },
            actor,
            |_| {},
        )
    }

    pub fn activate_proposal(
        &self,
        proposal_id: Uuid,
        identity: &FabricIdentity,
        actor: &str,
    ) -> Result<ArtifactProposal> {
        self.update_proposal(
            proposal_id,
            ProposalState::Active,
            "proposal.activate",
            actor,
            |proposal| {
                let signature = identity.sign_bytes(proposal.artifact_digest.as_bytes());
                proposal.activation = Some(fabric_protocol::ArtifactActivation {
                    signing_key_id: identity.key_id(),
                    signature,
                    activated_at: Utc::now(),
                    activated_by: actor.into(),
                });
            },
        )
        .and_then(|proposal| {
            let mut connection = self.connection.lock().map_err(poisoned)?;
            let transaction = connection.transaction().map_err(catalog_error)?;
            let revision = bump_revision(&transaction)?;
            append_audit(
                &transaction,
                actor,
                "catalog.activate",
                &proposal_id.to_string(),
                "accepted",
                json!({"catalogRevision": revision, "artifactDigest": proposal.artifact_digest}),
            )?;
            transaction.commit().map_err(catalog_error)?;
            let _ = self.events.send(CatalogEvent::RevisionChanged { revision });
            Ok(proposal)
        })
    }

    fn update_proposal(
        &self,
        proposal_id: Uuid,
        target: ProposalState,
        action: &str,
        actor: &str,
        mutate: impl FnOnce(&mut ArtifactProposal),
    ) -> Result<ArtifactProposal> {
        let mut proposal = self
            .get_proposal(proposal_id)?
            .ok_or_else(|| FabricError::Invalid("proposal not found".into()))?;
        validate_transition(&proposal.state, &target)?;
        mutate(&mut proposal);
        proposal.state = target.clone();
        proposal.updated_at = Utc::now();
        let mut connection = self.connection.lock().map_err(poisoned)?;
        let transaction = connection.transaction().map_err(catalog_error)?;
        transaction.execute("UPDATE proposals SET state=?2, proposal_json=?3, updated_at=?4 WHERE proposal_id=?1", params![proposal_id.to_string(), serde_json::to_string(&target).map_err(invalid_json)?, serde_json::to_string(&proposal).map_err(invalid_json)?, proposal.updated_at.to_rfc3339()]).map_err(catalog_error)?;
        append_audit(
            &transaction,
            actor,
            action,
            &proposal_id.to_string(),
            "accepted",
            json!({"state": target}),
        )?;
        transaction.commit().map_err(catalog_error)?;
        let _ = self.events.send(CatalogEvent::ProposalChanged {
            proposal_id,
            state: target,
        });
        Ok(proposal)
    }

    pub fn get_idempotent_result(
        &self,
        caller: &str,
        key: &str,
        request_digest: &str,
    ) -> Result<Option<ToolResult>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let value = connection.query_row("SELECT request_digest, result_json FROM idempotency_results WHERE caller_identity=?1 AND idempotency_key=?2 AND expires_at>?3", params![caller, key, Utc::now().to_rfc3339()], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))).optional().map_err(catalog_error)?;
        match value {
            Some((stored_digest, _)) if stored_digest != request_digest => {
                Err(FabricError::IdempotencyConflict)
            }
            Some((_, result)) => serde_json::from_str(&result)
                .map(Some)
                .map_err(invalid_json),
            None => Ok(None),
        }
    }

    pub fn save_idempotent_result(
        &self,
        caller: &str,
        key: &str,
        request_digest: &str,
        result: &ToolResult,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let connection = self.connection.lock().map_err(poisoned)?;
        connection.execute("INSERT INTO idempotency_results(caller_identity, idempotency_key, request_digest, result_json, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)", params![caller, key, request_digest, serde_json::to_string(result).map_err(invalid_json)?, expires_at.to_rfc3339()]).map_err(catalog_error)?;
        Ok(())
    }

    pub fn consume_approval(
        &self,
        identity: &FabricIdentity,
        proof: &str,
        digest: &str,
        action: &str,
    ) -> Result<()> {
        let claims = identity.verify_approval(proof, digest, action)?;
        let connection = self.connection.lock().map_err(poisoned)?;
        connection.execute("INSERT INTO used_approval_proofs(proof_id, used_at, subject_digest, action) VALUES (?1, ?2, ?3, ?4)", params![claims.proof_id.to_string(), Utc::now().to_rfc3339(), claims.subject_digest, claims.action]).map_err(|error| {
            if matches!(error, rusqlite::Error::SqliteFailure(ref inner, _) if inner.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY) {
                FabricError::Invalid("approval proof has already been used".into())
            } else { catalog_error(error) }
        })?;
        Ok(())
    }

    pub fn request_approval(
        &self,
        digest: &str,
        action: &str,
        tool_id: &str,
        caller_identity: &str,
        request: &Value,
        expires_at: DateTime<Utc>,
    ) -> Result<()> {
        let encoded = serde_json::to_string(request).map_err(invalid_json)?;
        let connection = self.connection.lock().map_err(poisoned)?;
        connection
            .execute(
                "INSERT INTO pending_approvals(
                   subject_digest, action, tool_id, caller_identity, request_json,
                   requested_at, expires_at, status, approval_proof
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', NULL)
                 ON CONFLICT(subject_digest) DO UPDATE SET
                   expires_at=excluded.expires_at,
                   status=CASE
                     WHEN pending_approvals.status='approved' THEN 'approved'
                     ELSE 'pending'
                   END",
                params![
                    digest,
                    action,
                    tool_id,
                    caller_identity,
                    encoded,
                    Utc::now().to_rfc3339(),
                    expires_at.to_rfc3339()
                ],
            )
            .map_err(catalog_error)?;
        Ok(())
    }

    pub fn pending_approvals(&self) -> Result<Vec<PendingApproval>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let now = Utc::now().to_rfc3339();
        connection
            .execute(
                "DELETE FROM pending_approvals WHERE expires_at <= ?1",
                params![now],
            )
            .map_err(catalog_error)?;
        let mut statement = connection
            .prepare(
                "SELECT subject_digest, action, tool_id, caller_identity, requested_at, expires_at
                 FROM pending_approvals
                 WHERE status='pending' AND expires_at > ?1
                 ORDER BY requested_at ASC",
            )
            .map_err(catalog_error)?;
        statement
            .query_map(params![now], |row| {
                let requested_at = row.get::<_, String>(4)?;
                let expires_at = row.get::<_, String>(5)?;
                Ok(PendingApproval {
                    subject_digest: row.get(0)?,
                    action: row.get(1)?,
                    tool_id: row.get(2)?,
                    caller_identity: row.get(3)?,
                    requested_at: parse_sql_datetime(4, &requested_at)?,
                    expires_at: parse_sql_datetime(5, &expires_at)?,
                })
            })
            .map_err(catalog_error)?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(catalog_error)
    }

    pub fn decide_pending_approval(
        &self,
        digest: &str,
        action: &str,
        proof: Option<&str>,
    ) -> Result<()> {
        let status = if proof.is_some() {
            "approved"
        } else {
            "denied"
        };
        let connection = self.connection.lock().map_err(poisoned)?;
        let updated = connection
            .execute(
                "UPDATE pending_approvals
                 SET status=?3, approval_proof=?4
                 WHERE subject_digest=?1 AND action=?2 AND status='pending' AND expires_at>?5",
                params![digest, action, status, proof, Utc::now().to_rfc3339()],
            )
            .map_err(catalog_error)?;
        if updated != 1 {
            return Err(FabricError::Invalid(
                "pending approval is missing, expired, or already decided".into(),
            ));
        }
        Ok(())
    }

    pub fn take_pending_approval_decision(
        &self,
        digest: &str,
        action: &str,
    ) -> Result<Option<PendingApprovalDecision>> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let decision = connection
            .query_row(
                "SELECT status, approval_proof FROM pending_approvals
                 WHERE subject_digest=?1 AND action=?2 AND expires_at>?3",
                params![digest, action, Utc::now().to_rfc3339()],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
            )
            .optional()
            .map_err(catalog_error)?;
        let decision = match decision {
            Some((status, Some(proof))) if status == "approved" => {
                Some(PendingApprovalDecision::Approved(proof))
            }
            Some((status, _)) if status == "denied" => Some(PendingApprovalDecision::Denied),
            _ => None,
        };
        if decision.is_some() {
            connection
                .execute(
                    "DELETE FROM pending_approvals WHERE subject_digest=?1 AND action=?2",
                    params![digest, action],
                )
                .map_err(catalog_error)?;
        }
        Ok(decision)
    }

    pub fn enqueue_outbox(&self, topic: &str, payload: &Value) -> Result<Uuid> {
        let id = Uuid::new_v4();
        let connection = self.connection.lock().map_err(poisoned)?;
        connection.execute("INSERT INTO outbox(message_id, topic, payload_json, created_at) VALUES (?1, ?2, ?3, ?4)", params![id.to_string(), topic, serde_json::to_string(payload).map_err(invalid_json)?, Utc::now().to_rfc3339()]).map_err(catalog_error)?;
        Ok(id)
    }

    pub fn acknowledge_outbox(&self, message_id: Uuid) -> Result<()> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let updated = connection.execute("UPDATE outbox SET acknowledged_at=?2 WHERE message_id=?1 AND acknowledged_at IS NULL", params![message_id.to_string(), Utc::now().to_rfc3339()]).map_err(catalog_error)?;
        if updated != 1 {
            return Err(FabricError::Invalid(
                "outbox message is missing or already acknowledged".into(),
            ));
        }
        Ok(())
    }

    pub fn doctor(&self) -> Result<DoctorReport> {
        let connection = self.connection.lock().map_err(poisoned)?;
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(catalog_error)?;
        let schema_version = connection
            .query_row(
                "SELECT value FROM fabric_meta WHERE key='schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .map_err(catalog_error)?
            .parse()
            .unwrap_or(0);
        let catalog_revision = read_revision(&connection)?;
        let now = Utc::now().to_rfc3339();
        let active_leases = connection
            .query_row(
                "SELECT COUNT(*) FROM provider_leases WHERE expires_at > ?1",
                params![&now],
                |row| row.get(0),
            )
            .map_err(catalog_error)?;
        let active_tools = connection
            .query_row(
                "SELECT COUNT(*) FROM catalog_tools JOIN provider_leases USING(provider_id, runtime_instance_id) WHERE expires_at > ?1",
                params![&now],
                |row| row.get(0),
            )
            .map_err(catalog_error)?;
        let pending_proposals = count(
            &connection,
            "SELECT COUNT(*) FROM proposals WHERE state NOT LIKE '%rejected%' AND state NOT LIKE '%active%'",
        )?;
        let unacknowledged_outbox = count(
            &connection,
            "SELECT COUNT(*) FROM outbox WHERE acknowledged_at IS NULL",
        )?;
        let audit_chain_ok = verify_audit_chain(&connection)?;
        let mut warnings = vec![];
        if unacknowledged_outbox > 0 {
            warnings.push(format!(
                "{unacknowledged_outbox} outbox messages await acknowledgement"
            ));
        }
        if !audit_chain_ok {
            warnings.push("audit digest chain is invalid".into());
        }
        Ok(DoctorReport {
            database_ok: integrity == "ok",
            schema_version,
            catalog_revision,
            active_leases,
            active_tools,
            pending_proposals,
            unacknowledged_outbox,
            audit_chain_ok,
            warnings,
        })
    }
}

fn validate_lease(lease: &ProviderLease) -> Result<()> {
    if lease.expires_at <= lease.issued_at || lease.expires_at <= Utc::now() {
        return Err(FabricError::Invalid(
            "lease expiry must be in the future".into(),
        ));
    }
    if lease.signature.is_empty() {
        return Err(FabricError::Invalid("lease signature is required".into()));
    }
    if lease
        .tools
        .iter()
        .any(|descriptor| !descriptor.digest_is_valid())
    {
        return Err(FabricError::Invalid(
            "lease contains an invalid descriptor digest".into(),
        ));
    }
    Ok(())
}

fn lease_digest(lease: &ProviderLease) -> String {
    let mut unsigned = lease.clone();
    unsigned.signature.clear();
    digest_json(&unsigned)
}

pub fn sign_lease(identity: &FabricIdentity, lease: &mut ProviderLease) {
    lease.signing_key_id = identity.key_id();
    lease.signature.clear();
    lease.signature = identity.sign_bytes(lease_digest(lease).as_bytes());
}

fn verify_lease_signature(transaction: &Transaction<'_>, lease: &ProviderLease) -> Result<()> {
    let encoded = transaction
        .query_row(
            "SELECT public_key_base64 FROM provider_keys WHERE provider_id=?1 AND key_id=?2",
            params![lease.provider_id, lease.signing_key_id],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(catalog_error)?
        .ok_or_else(|| FabricError::PolicyDenied("provider signing key is not trusted".into()))?;
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|error| FabricError::Invalid(format!("invalid trusted public key: {error}")))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| FabricError::Invalid("trusted public key has invalid length".into()))?;
    let key = VerifyingKey::from_bytes(&bytes)
        .map_err(|error| FabricError::Invalid(format!("invalid trusted public key: {error}")))?;
    FabricIdentity::verify_bytes(&key, lease_digest(lease).as_bytes(), &lease.signature)
}

fn validate_transition(from: &ProposalState, to: &ProposalState) -> Result<()> {
    let valid = matches!(
        (from, to),
        (
            ProposalState::Proposed,
            ProposalState::Staged | ProposalState::Validated | ProposalState::Rejected
        ) | (
            ProposalState::Staged,
            ProposalState::Validated | ProposalState::Rejected
        ) | (
            ProposalState::Validated,
            ProposalState::Approved | ProposalState::Rejected
        ) | (ProposalState::Approved, ProposalState::Active)
    );
    if valid {
        Ok(())
    } else {
        Err(FabricError::Invalid(format!(
            "invalid proposal transition {from:?} -> {to:?}"
        )))
    }
}

fn read_revision(connection: &Connection) -> Result<u64> {
    connection
        .query_row(
            "SELECT value FROM fabric_meta WHERE key='catalog_revision'",
            [],
            |row| row.get::<_, String>(0),
        )
        .map_err(catalog_error)?
        .parse()
        .map_err(|error| FabricError::Catalog(format!("invalid catalog revision: {error}")))
}
fn bump_revision(transaction: &Transaction<'_>) -> Result<u64> {
    let revision = read_revision(transaction)? + 1;
    transaction
        .execute(
            "UPDATE fabric_meta SET value=?1 WHERE key='catalog_revision'",
            params![revision.to_string()],
        )
        .map_err(catalog_error)?;
    Ok(revision)
}
fn count(connection: &Connection, query: &str) -> Result<usize> {
    connection
        .query_row(query, [], |row| row.get(0))
        .map_err(catalog_error)
}

fn append_audit(
    transaction: &Transaction<'_>,
    actor: &str,
    action: &str,
    subject: &str,
    outcome: &str,
    details: Value,
) -> Result<()> {
    let previous = transaction.query_row("SELECT record_digest FROM audit_records ORDER BY occurred_at DESC, audit_id DESC LIMIT 1", [], |row| row.get::<_, String>(0)).optional().map_err(catalog_error)?;
    let record = AuditRecord::new(actor, action, subject, outcome, details, previous);
    transaction.execute("INSERT INTO audit_records(audit_id, occurred_at, actor, action, subject, outcome, details_json, previous_digest, record_digest) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)", params![record.audit_id.to_string(), record.occurred_at.to_rfc3339(), record.actor, record.action, record.subject, record.outcome, serde_json::to_string(&record.details).map_err(invalid_json)?, record.previous_digest, record.record_digest]).map_err(catalog_error)?;
    Ok(())
}

fn verify_audit_chain(connection: &Connection) -> Result<bool> {
    let mut statement = connection.prepare("SELECT audit_id, occurred_at, actor, action, subject, outcome, details_json, previous_digest, record_digest FROM audit_records ORDER BY occurred_at, audit_id").map_err(catalog_error)?;
    let records = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, Option<String>>(7)?,
                row.get::<_, String>(8)?,
            ))
        })
        .map_err(catalog_error)?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(catalog_error)?;
    let mut previous: Option<String> = None;
    for (id, occurred, actor, action, subject, outcome, details, stored_previous, stored_digest) in
        records
    {
        if stored_previous != previous {
            return Ok(false);
        }
        let mut record = AuditRecord {
            audit_id: Uuid::parse_str(&id)
                .map_err(|error| FabricError::Catalog(error.to_string()))?,
            occurred_at: DateTime::parse_from_rfc3339(&occurred)
                .map_err(|error| FabricError::Catalog(error.to_string()))?
                .with_timezone(&Utc),
            actor,
            action,
            subject,
            outcome,
            details: serde_json::from_str(&details).map_err(invalid_json)?,
            previous_digest: stored_previous,
            record_digest: String::new(),
        };
        record.record_digest = digest_json(&record);
        if record.record_digest != stored_digest {
            return Ok(false);
        }
        previous = Some(stored_digest);
    }
    Ok(true)
}

#[allow(clippy::needless_pass_by_value)]
fn catalog_error(error: rusqlite::Error) -> FabricError {
    FabricError::Catalog(error.to_string())
}
#[allow(clippy::needless_pass_by_value)]
fn invalid_json(error: serde_json::Error) -> FabricError {
    FabricError::Invalid(error.to_string())
}
fn parse_sql_datetime(column: usize, value: &str) -> rusqlite::Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                column,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })
}
fn poisoned<T>(_: std::sync::PoisonError<T>) -> FabricError {
    FabricError::Catalog("database lock poisoned".into())
}
