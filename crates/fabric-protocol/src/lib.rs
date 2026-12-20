use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use schemars::{JsonSchema, schema_for};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ts_rs::TS;
use uuid::Uuid;

pub const PROTOCOL_VERSION: &str = "2026-07-16";

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RiskLevel {
    ReadOnly,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ProviderHealth {
    Healthy,
    Degraded,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum RetryClassification {
    Never,
    Safe,
    AfterReconnect,
    AfterApproval,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ProposalKind {
    Skill,
    McpConnection,
    DeclarativeProvider,
    WasiProvider,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[ts(export)]
pub enum ProposalState {
    Proposed,
    Staged,
    Validated,
    Approved,
    Rejected,
    Active,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct McpAnnotations {
    pub read_only_hint: Option<bool>,
    pub destructive_hint: Option<bool>,
    pub idempotent_hint: Option<bool>,
    pub open_world_hint: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolProvenance {
    pub source_kind: String,
    pub source_id: String,
    pub publisher: Option<String>,
    pub source_uri: Option<String>,
    pub signature_key_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolDescriptor {
    pub protocol_version: String,
    pub stable_id: String,
    pub version: String,
    pub title: String,
    pub description: String,
    pub input_schema: Value,
    pub output_schema: Option<Value>,
    pub platforms: Vec<String>,
    pub risk: RiskLevel,
    pub permissions: Vec<String>,
    pub annotations: McpAnnotations,
    pub provenance: ToolProvenance,
    pub descriptor_digest: String,
}

impl ToolDescriptor {
    #[must_use]
    pub fn computed_digest(&self) -> String {
        let mut unsigned = self.clone();
        unsigned.descriptor_digest.clear();
        digest_json(&unsigned)
    }

    #[must_use]
    pub fn seal(mut self) -> Self {
        self.descriptor_digest = self.computed_digest();
        self
    }

    #[must_use]
    pub fn digest_is_valid(&self) -> bool {
        !self.descriptor_digest.is_empty() && self.descriptor_digest == self.computed_digest()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ProviderLease {
    pub protocol_version: String,
    pub provider_id: String,
    pub device_id: String,
    pub runtime_instance_id: Uuid,
    pub revision: u64,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub health: ProviderHealth,
    pub platforms: Vec<String>,
    pub locality: String,
    pub trust: u16,
    pub estimated_latency_ms: u32,
    pub estimated_cost_micros: u64,
    pub tools: Vec<ToolDescriptor>,
    pub signing_key_id: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolRoute {
    pub provider_id: String,
    pub runtime_instance_id: Uuid,
    pub lease_revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolCall {
    pub protocol_version: String,
    pub request_id: Uuid,
    pub tool_id: String,
    pub descriptor_digest: String,
    pub input: Value,
    pub deadline: DateTime<Utc>,
    pub route: Option<ToolRoute>,
    pub idempotency_key: String,
    pub caller_identity: String,
    pub approval_proof: Option<String>,
}

/// A bounded, normalized progress observation produced while a Fabric tool is
/// executing. Progress is descriptive only: it cannot approve, reroute, or
/// mutate the call and is safe to project through MCP into the originating
/// conversation.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolProgressEvent {
    pub protocol_version: String,
    pub request_id: Uuid,
    pub sequence: u64,
    pub stage: String,
    pub message: String,
    pub progress: Option<f64>,
    pub total: Option<f64>,
    pub structured_content: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
#[ts(export)]
pub enum ToolContent {
    Text { text: String },
    Image { data: String, mime_type: String },
    Resource { uri: String, text: Option<String> },
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolError {
    pub code: String,
    pub message: String,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ToolResult {
    pub protocol_version: String,
    pub request_id: Uuid,
    pub content: Vec<ToolContent>,
    pub structured_content: Option<Value>,
    pub error: Option<ToolError>,
    pub retry: RetryClassification,
    pub audit_reference: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct SkillDescriptor {
    pub protocol_version: String,
    pub stable_id: String,
    pub name: String,
    pub description: String,
    pub required_tools: Vec<String>,
    pub required_providers: Vec<String>,
    pub files: Vec<String>,
    pub provenance: ToolProvenance,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ValidationFinding {
    pub code: String,
    pub severity: RiskLevel,
    pub message: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ValidationReport {
    pub proposal_id: Uuid,
    pub validator_version: String,
    pub valid: bool,
    pub findings: Vec<ValidationFinding>,
    pub requested_permissions: Vec<String>,
    pub observed_permissions: Vec<String>,
    pub permission_diff: Vec<String>,
    pub sbom_digest: Option<String>,
    pub validated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ArtifactActivation {
    pub signing_key_id: String,
    pub signature: String,
    pub activated_at: DateTime<Utc>,
    pub activated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct ArtifactProposal {
    pub protocol_version: String,
    pub proposal_id: Uuid,
    pub kind: ProposalKind,
    pub title: String,
    pub provenance: ToolProvenance,
    pub state: ProposalState,
    pub artifact_digest: String,
    pub staged_path: Option<String>,
    pub manifest: Value,
    pub validation: Option<ValidationReport>,
    pub activation: Option<ArtifactActivation>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, TS, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[ts(export)]
pub struct CatalogPage<T> {
    pub revision: u64,
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Returns a stable BLAKE3 digest of canonical JSON.
///
/// # Panics
///
/// Panics when `value` claims to implement `Serialize` but cannot be represented as JSON.
#[must_use]
pub fn digest_json<T: Serialize>(value: &T) -> String {
    let value = serde_json::to_value(value).expect("protocol value must serialize");
    let canonical = canonicalize(value);
    blake3::hash(&serde_json::to_vec(&canonical).expect("canonical protocol value must serialize"))
        .to_hex()
        .to_string()
}

fn canonicalize(value: Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted = map
                .into_iter()
                .map(|(key, value)| (key, canonicalize(value)))
                .collect::<BTreeMap<_, _>>();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(values) => Value::Array(values.into_iter().map(canonicalize).collect()),
        other => other,
    }
}

/// Returns the public JSON Schema 2020-12 protocol contracts.
///
/// # Panics
///
/// Panics only if a schema produced by `schemars` cannot be represented as JSON.
#[must_use]
pub fn schemas() -> Vec<(&'static str, Value)> {
    vec![
        (
            "tool-descriptor",
            serde_json::to_value(schema_for!(ToolDescriptor)).unwrap(),
        ),
        (
            "provider-lease",
            serde_json::to_value(schema_for!(ProviderLease)).unwrap(),
        ),
        (
            "tool-call",
            serde_json::to_value(schema_for!(ToolCall)).unwrap(),
        ),
        (
            "tool-result",
            serde_json::to_value(schema_for!(ToolResult)).unwrap(),
        ),
        (
            "tool-progress-event",
            serde_json::to_value(schema_for!(ToolProgressEvent)).unwrap(),
        ),
        (
            "skill-descriptor",
            serde_json::to_value(schema_for!(SkillDescriptor)).unwrap(),
        ),
        (
            "artifact-proposal",
            serde_json::to_value(schema_for!(ArtifactProposal)).unwrap(),
        ),
        (
            "validation-report",
            serde_json::to_value(schema_for!(ValidationReport)).unwrap(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> ToolDescriptor {
        ToolDescriptor {
            protocol_version: PROTOCOL_VERSION.into(),
            stable_id: "example.echo".into(),
            version: "1.0.0".into(),
            title: "Echo".into(),
            description: "Echo input".into(),
            input_schema: serde_json::json!({"type": "object"}),
            output_schema: None,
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
                source_id: "fixture".into(),
                publisher: None,
                source_uri: None,
                signature_key_id: None,
            },
            descriptor_digest: String::new(),
        }
        .seal()
    }

    #[test]
    fn descriptor_digest_is_stable_and_tamper_evident() {
        let descriptor = descriptor();
        assert!(descriptor.digest_is_valid());
        let mut tampered = descriptor;
        tampered.title = "Changed".into();
        assert!(!tampered.digest_is_valid());
    }

    #[test]
    fn schemas_are_json_schema_2020_12() {
        for (_, schema) in schemas() {
            assert_eq!(
                schema.get("$schema").and_then(Value::as_str),
                Some("https://json-schema.org/draft/2020-12/schema")
            );
        }
    }
}
