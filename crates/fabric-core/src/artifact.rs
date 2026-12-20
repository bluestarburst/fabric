use std::path::{Component, Path};

use chrono::Utc;
use fabric_protocol::{
    ArtifactProposal, ProposalKind, RiskLevel, ValidationFinding, ValidationReport,
};
use serde_json::Value;

#[derive(Debug, Clone)]
pub struct ValidationPolicy {
    pub max_manifest_bytes: usize,
    pub allowed_mcp_schemes: Vec<String>,
}

impl Default for ValidationPolicy {
    fn default() -> Self {
        Self {
            max_manifest_bytes: 256 * 1024,
            allowed_mcp_schemes: vec!["https".into(), "http+loopback".into(), "stdio".into()],
        }
    }
}

#[derive(Debug, Clone)]
pub struct ArtifactValidator {
    policy: ValidationPolicy,
}

impl ArtifactValidator {
    #[must_use]
    pub fn new(policy: ValidationPolicy) -> Self {
        Self { policy }
    }

    #[must_use]
    pub fn validate(&self, proposal: &ArtifactProposal) -> ValidationReport {
        let mut findings = Vec::new();
        let bytes = serde_json::to_vec(&proposal.manifest).unwrap_or_default();
        if bytes.len() > self.policy.max_manifest_bytes {
            findings.push(finding(
                "artifact.oversized",
                RiskLevel::High,
                "manifest exceeds configured size limit",
                None,
            ));
        }
        scan_value(&proposal.manifest, "", &mut findings);

        if matches!(proposal.kind, ProposalKind::Skill) {
            validate_skill_paths(&proposal.manifest, &mut findings);
        }
        if matches!(proposal.kind, ProposalKind::McpConnection) {
            validate_mcp(&proposal.manifest, &self.policy, &mut findings);
        }

        let requested_permissions: Vec<String> = proposal
            .manifest
            .get("permissions")
            .and_then(Value::as_array)
            .map(|values| {
                values
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let observed_permissions = observed_permissions(&proposal.manifest);
        let permission_diff = observed_permissions
            .iter()
            .filter(|permission| !requested_permissions.contains(permission))
            .cloned()
            .collect::<Vec<_>>();
        if !permission_diff.is_empty() {
            findings.push(finding(
                "permissions.undeclared",
                RiskLevel::High,
                "validation observed permissions that were not declared",
                None,
            ));
        }

        ValidationReport {
            proposal_id: proposal.proposal_id,
            validator_version: env!("CARGO_PKG_VERSION").into(),
            valid: !findings
                .iter()
                .any(|item| matches!(item.severity, RiskLevel::High | RiskLevel::Critical)),
            findings,
            requested_permissions,
            observed_permissions,
            permission_diff,
            sbom_digest: proposal
                .manifest
                .get("sbomDigest")
                .and_then(Value::as_str)
                .map(str::to_owned),
            validated_at: Utc::now(),
        }
    }
}

fn finding(
    code: &str,
    severity: RiskLevel,
    message: &str,
    path: Option<String>,
) -> ValidationFinding {
    ValidationFinding {
        code: code.into(),
        severity,
        message: message.into(),
        path,
    }
}

fn scan_value(value: &Value, path: &str, findings: &mut Vec<ValidationFinding>) {
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let next = format!("{path}/{key}");
                let key_lower = key.to_ascii_lowercase();
                if [
                    "installcommand",
                    "bootstrapcommand",
                    "postinstall",
                    "preinstall",
                ]
                .contains(&key_lower.as_str())
                {
                    findings.push(finding(
                        "bootstrap.forbidden",
                        RiskLevel::Critical,
                        "proposal generation may not include install or bootstrap commands",
                        Some(next.clone()),
                    ));
                }
                scan_value(value, &next, findings);
            }
        }
        Value::Array(values) => {
            for (index, value) in values.iter().enumerate() {
                scan_value(value, &format!("{path}/{index}"), findings);
            }
        }
        Value::String(text) => {
            let lower = text.to_ascii_lowercase();
            if lower.contains("-----begin private key-----")
                || lower.contains("aws_secret_access_key")
                || lower.contains("ghp_")
            {
                findings.push(finding(
                    "secret.detected",
                    RiskLevel::Critical,
                    "manifest appears to contain secret material",
                    Some(path.into()),
                ));
            }
        }
        _ => {}
    }
}

fn validate_skill_paths(manifest: &Value, findings: &mut Vec<ValidationFinding>) {
    let Some(files) = manifest.get("files").and_then(Value::as_array) else {
        return;
    };
    for file in files.iter().filter_map(Value::as_str) {
        let path = Path::new(file);
        if path.is_absolute()
            || path.components().any(|component| {
                matches!(
                    component,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            findings.push(finding(
                "path.escape",
                RiskLevel::Critical,
                "artifact files must remain under the staging root",
                Some(file.into()),
            ));
        }
    }
}

fn validate_mcp(
    manifest: &Value,
    policy: &ValidationPolicy,
    findings: &mut Vec<ValidationFinding>,
) {
    if let Some(transport) = manifest.get("transport").and_then(Value::as_str)
        && !policy
            .allowed_mcp_schemes
            .iter()
            .any(|item| item == transport)
    {
        findings.push(finding(
            "mcp.transport",
            RiskLevel::High,
            "MCP transport is not allowed",
            Some("/transport".into()),
        ));
    }
    if let Some(command) = manifest.get("command").and_then(Value::as_str)
        && (command.contains(" -c ") || command.contains("&&") || command.contains('|'))
    {
        findings.push(finding(
            "mcp.shell",
            RiskLevel::Critical,
            "shell composition is not accepted in MCP commands",
            Some("/command".into()),
        ));
    }
}

fn observed_permissions(manifest: &Value) -> Vec<String> {
    let serialized = serde_json::to_string(manifest)
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut permissions = Vec::new();
    for (needle, permission) in [
        ("https://", "network.outbound"),
        ("http://", "network.outbound"),
        ("filesystem", "filesystem"),
        ("subprocess", "process.spawn"),
        ("environment", "environment.read"),
    ] {
        if serialized.contains(needle) && !permissions.iter().any(|item| item == permission) {
            permissions.push(permission.into());
        }
    }
    permissions
}
