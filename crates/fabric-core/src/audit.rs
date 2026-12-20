use chrono::{DateTime, Utc};
use fabric_protocol::digest_json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    pub audit_id: Uuid,
    pub occurred_at: DateTime<Utc>,
    pub actor: String,
    pub action: String,
    pub subject: String,
    pub outcome: String,
    pub details: Value,
    pub previous_digest: Option<String>,
    pub record_digest: String,
}

impl AuditRecord {
    pub fn new(
        actor: impl Into<String>,
        action: impl Into<String>,
        subject: impl Into<String>,
        outcome: impl Into<String>,
        details: Value,
        previous_digest: Option<String>,
    ) -> Self {
        let mut record = Self {
            audit_id: Uuid::new_v4(),
            occurred_at: Utc::now(),
            actor: actor.into(),
            action: action.into(),
            subject: subject.into(),
            outcome: outcome.into(),
            details,
            previous_digest,
            record_digest: String::new(),
        };
        record.record_digest = digest_json(&record);
        record
    }
}
