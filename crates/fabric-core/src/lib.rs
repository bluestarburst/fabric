mod artifact;
mod audit;
pub mod caller;
mod catalog;
mod identity;
mod policy;
mod service;

pub use artifact::{ArtifactValidator, ValidationPolicy};
pub use audit::AuditRecord;
pub use catalog::{
    Catalog, CatalogEvent, CatalogSnapshot, DoctorReport, PendingApproval, PendingApprovalDecision,
    ProposalFilter, sign_lease,
};
pub use identity::{ApprovalClaims, FabricIdentity, KeyringSecretStore, SecretStore};
pub use policy::{PolicyDecision, PolicyEngine, PolicyProfile, RouteCandidate};
pub use service::{
    CompositeToolExecutor, FabricService, ToolExecutor, ToolProgressReporter,
    approval_subject_digest,
};

#[derive(Debug, thiserror::Error)]
pub enum FabricError {
    #[error("catalog error: {0}")]
    Catalog(String),
    #[error("invalid protocol object: {0}")]
    Invalid(String),
    #[error("policy denied request: {0}")]
    PolicyDenied(String),
    #[error("approval required: {0}")]
    ApprovalRequired(String),
    #[error("no current route for {0}")]
    NoRoute(String),
    #[error("request deadline has elapsed")]
    DeadlineElapsed,
    #[error("idempotency key was reused with different input")]
    IdempotencyConflict,
    #[error("executor failed: {0}")]
    Executor(String),
    #[error("secret store error: {0}")]
    SecretStore(String),
}

pub type Result<T> = std::result::Result<T, FabricError>;
