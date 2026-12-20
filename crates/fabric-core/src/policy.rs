use std::cmp::Reverse;

use chrono::Utc;
use fabric_protocol::{ProviderHealth, ProviderLease, RiskLevel, ToolDescriptor, ToolRoute};

use crate::{FabricError, Result};

#[derive(Debug, Clone)]
pub struct PolicyProfile {
    pub platform: String,
    pub allowed_tools: Vec<String>,
    pub denied_tools: Vec<String>,
    pub preferred_providers: Vec<String>,
    pub minimum_trust: u16,
    pub approval_required_at: RiskLevel,
}

impl Default for PolicyProfile {
    fn default() -> Self {
        Self {
            platform: std::env::consts::OS.into(),
            allowed_tools: vec![],
            denied_tools: vec![],
            preferred_providers: vec![],
            minimum_trust: 1,
            approval_required_at: RiskLevel::High,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RouteCandidate {
    pub lease: ProviderLease,
    pub descriptor: ToolDescriptor,
    pub score: i128,
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub route: ToolRoute,
    pub descriptor: ToolDescriptor,
    pub approval_required: bool,
    pub score: i128,
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    profile: PolicyProfile,
}

impl PolicyEngine {
    #[must_use]
    pub fn new(profile: PolicyProfile) -> Self {
        Self { profile }
    }

    pub fn select(
        &self,
        tool_id: &str,
        expected_digest: &str,
        leases: impl IntoIterator<Item = ProviderLease>,
        explicit_provider: Option<&str>,
    ) -> Result<PolicyDecision> {
        if self.profile.denied_tools.iter().any(|item| item == tool_id) {
            return Err(FabricError::PolicyDenied(format!("{tool_id} is denied")));
        }
        if !self.profile.allowed_tools.is_empty()
            && !self
                .profile
                .allowed_tools
                .iter()
                .any(|item| item == tool_id)
        {
            return Err(FabricError::PolicyDenied(format!(
                "{tool_id} is not allowlisted"
            )));
        }

        let mut candidates = leases
            .into_iter()
            .filter(|lease| lease.expires_at > Utc::now())
            .filter(|lease| lease.health != ProviderHealth::Unavailable)
            .filter(|lease| lease.trust >= self.profile.minimum_trust)
            .filter(|lease| explicit_provider.is_none_or(|id| lease.provider_id == id))
            .filter_map(|lease| {
                let descriptor = lease
                    .tools
                    .iter()
                    .find(|tool| {
                        tool.stable_id == tool_id
                            && tool.descriptor_digest == expected_digest
                            && tool.digest_is_valid()
                            && (tool.platforms.iter().any(|item| item == "any")
                                || tool
                                    .platforms
                                    .iter()
                                    .any(|item| item == &self.profile.platform))
                    })?
                    .clone();
                let health = match lease.health {
                    ProviderHealth::Healthy => 500_000_i128,
                    ProviderHealth::Degraded => 0,
                    ProviderHealth::Unavailable => return None,
                };
                let locality = match lease.locality.as_str() {
                    "same_process" => 500_000,
                    "same_device" => 300_000,
                    "lan" => 100_000,
                    _ => 0,
                };
                let preference = self
                    .profile
                    .preferred_providers
                    .iter()
                    .position(|item| item == &lease.provider_id)
                    .map_or(0, |position| 250_000_i128 - (position as i128 * 1_000));
                let score = i128::from(lease.trust) * 1_000_000 + health + locality + preference
                    - i128::from(lease.estimated_latency_ms) * 100
                    - i128::from(lease.estimated_cost_micros);
                Some(RouteCandidate {
                    lease,
                    descriptor,
                    score,
                })
            })
            .collect::<Vec<_>>();

        candidates.sort_by_key(|candidate| {
            (
                Reverse(candidate.score),
                candidate.lease.provider_id.clone(),
                candidate.lease.runtime_instance_id,
            )
        });
        let candidate = candidates
            .into_iter()
            .next()
            .ok_or_else(|| FabricError::NoRoute(tool_id.into()))?;
        let approval_required =
            risk_rank(&candidate.descriptor.risk) >= risk_rank(&self.profile.approval_required_at);
        Ok(PolicyDecision {
            route: ToolRoute {
                provider_id: candidate.lease.provider_id,
                runtime_instance_id: candidate.lease.runtime_instance_id,
                lease_revision: candidate.lease.revision,
            },
            descriptor: candidate.descriptor,
            approval_required,
            score: candidate.score,
        })
    }
}

const fn risk_rank(risk: &RiskLevel) -> u8 {
    match risk {
        RiskLevel::ReadOnly => 0,
        RiskLevel::Low => 1,
        RiskLevel::Medium => 2,
        RiskLevel::High => 3,
        RiskLevel::Critical => 4,
    }
}
