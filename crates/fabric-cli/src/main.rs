mod managed_file_store;

use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::{Args, Parser, Subcommand, ValueEnum};
use directories::ProjectDirs;
use fabric_core::{
    ArtifactValidator, Catalog, CompositeToolExecutor, FabricError, FabricIdentity, FabricService,
    KeyringSecretStore, PolicyEngine, PolicyProfile, ProposalFilter, SecretStore, ToolExecutor,
    ValidationPolicy, sign_lease,
};
use fabric_hermes::{HermesDelegateConfig, HermesDelegateExecutor};
use fabric_mcp::{FabricMcp, ProjectionConfig};
use fabric_openrtc::{
    OpenRtcFabricConfig, OpenRtcFabricRuntime, OpenRtcToolExecutor, ToolExecutorLocalProvider,
};
use fabric_protocol::{
    PROTOCOL_VERSION, ProposalKind, ProposalState, ProviderHealth, ProviderLease, ToolCall,
    ToolResult,
};
use fabric_upstream_mcp::{UpstreamMcpConfig, UpstreamMcpExecutor};
use rand::RngCore as _;
use rmcp::{
    ServiceExt,
    transport::{
        StreamableHttpServerConfig,
        streamable_http_server::{
            session::local::LocalSessionManager, tower::StreamableHttpService,
        },
    },
};
use serde_json::json;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

use managed_file_store::ManagedFileStore;
use uuid::Uuid;

#[derive(Debug, Parser)]
#[command(
    name = "fabric",
    version,
    about = "Cross-platform capability fabric for agent systems"
)]
struct Cli {
    #[arg(long, global = true, env = "FABRIC_DATABASE")]
    database: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    Daemon(ServeArgs),
    Mcp(McpArgs),
    Serve(ServeArgs),
    Inspect,
    Doctor,
    Providers {
        #[command(subcommand)]
        command: ProviderCommand,
    },
    Tools {
        #[command(subcommand)]
        command: ListCommand,
    },
    Skills {
        #[command(subcommand)]
        command: ListCommand,
    },
    Proposals {
        #[command(subcommand)]
        command: ProposalCommand,
    },
    Approvals {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
    Secrets {
        #[command(subcommand)]
        command: SecretCommand,
    },
}

#[derive(Debug, Args)]
struct McpArgs {
    #[arg(long, value_enum, default_value_t = McpTransport::Stdio)]
    transport: McpTransport,
    #[arg(long)]
    direct_tool: Vec<String>,
    #[command(flatten)]
    openrtc: OpenRtcArgs,
    #[command(flatten)]
    upstream: UpstreamArgs,
    #[command(flatten)]
    hermes: HermesArgs,
    /// Proxy stdio MCP to the persistent local Fabric daemon.
    #[arg(long, env = "FABRIC_DAEMON_ADDRESS")]
    daemon_address: Option<SocketAddr>,
    /// OS credential-store reference shared with the persistent daemon.
    #[arg(
        long,
        env = "FABRIC_DAEMON_TOKEN_REF",
        default_value = "fabric.daemon.owner-token"
    )]
    daemon_token_ref: String,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum McpTransport {
    Stdio,
}

#[derive(Debug, Clone, Args)]
struct ServeArgs {
    #[arg(long, default_value = "127.0.0.1:7337")]
    bind: SocketAddr,
    #[arg(long)]
    allowed_origin: Vec<String>,
    #[arg(long)]
    direct_tool: Vec<String>,
    #[command(flatten)]
    openrtc: OpenRtcArgs,
    #[command(flatten)]
    upstream: UpstreamArgs,
    #[command(flatten)]
    hermes: HermesArgs,
    /// Authenticated local MCP proxy listener used by harness stdio shims.
    #[arg(long, default_value = "127.0.0.1:7338")]
    proxy_bind: SocketAddr,
    /// OS credential-store reference for HTTP admin and MCP proxy authentication.
    #[arg(
        long,
        env = "FABRIC_DAEMON_TOKEN_REF",
        default_value = "fabric.daemon.owner-token"
    )]
    owner_token_ref: String,
}

#[derive(Debug, Clone, Args, Default)]
struct OpenRtcArgs {
    #[arg(long = "openrtc-api-key", env = "FABRIC_OPENRTC_API_KEY")]
    api_key: Option<String>,
    #[arg(long = "openrtc-device-id", env = "FABRIC_OPENRTC_DEVICE_ID")]
    device_id: Option<String>,
    #[arg(long = "openrtc-device-name", env = "FABRIC_OPENRTC_DEVICE_NAME")]
    device_name: Option<String>,
    #[arg(long = "openrtc-assertion-ref", env = "FABRIC_OPENRTC_ASSERTION_REF")]
    assertion_ref: Option<String>,
    #[arg(
        long = "openrtc-assertion-provider-id",
        env = "FABRIC_OPENRTC_ASSERTION_PROVIDER_ID"
    )]
    assertion_provider_id: Option<String>,
    #[arg(long = "openrtc-device-key-ref", env = "FABRIC_OPENRTC_DEVICE_KEY_REF")]
    device_key_ref: Option<String>,
    #[arg(
        long = "openrtc-device-certificate-ref",
        env = "FABRIC_OPENRTC_DEVICE_CERTIFICATE_REF"
    )]
    device_certificate_ref: Option<String>,
}

#[derive(Debug, Clone, Args, Default)]
struct UpstreamArgs {
    /// Start an opt-in stdio MCP provider from this owner-only JSON config.
    #[arg(
        id = "upstream_config",
        long = "upstream-config",
        env = "FABRIC_UPSTREAM_CONFIG"
    )]
    config: Vec<PathBuf>,
}

#[derive(Debug, Clone, Args, Default)]
struct HermesArgs {
    /// Register bounded Hermes delegation routes from owner-only JSON configs.
    #[arg(
        id = "hermes_delegate_config",
        long = "hermes-delegate-config",
        env = "FABRIC_HERMES_DELEGATE_CONFIG"
    )]
    config: Vec<PathBuf>,
}

struct ServiceProviderArgs {
    openrtc: OpenRtcArgs,
    upstream: UpstreamArgs,
    hermes: HermesArgs,
}

#[derive(Debug, Subcommand)]
enum ListCommand {
    List,
}

#[derive(Debug, Subcommand)]
enum ProviderCommand {
    List,
    TrustKey {
        provider_id: String,
        key_id: String,
        public_key_base64: String,
    },
}

#[derive(Debug, Subcommand)]
enum ProposalCommand {
    List,
    Show { proposal_id: Uuid },
    Approve { proposal_id: Uuid },
    Reject { proposal_id: Uuid },
    Activate { proposal_id: Uuid },
}

#[derive(Debug, Subcommand)]
enum ApprovalCommand {
    Issue {
        subject_digest: String,
        #[arg(long, default_value = "tool.call")]
        action: String,
    },
}

#[derive(Debug, Subcommand)]
enum SecretCommand {
    /// Read a secret from stdin and store it under an OS credential reference.
    Set { name: String },
}

struct NoProviderExecutor;
#[async_trait]
impl ToolExecutor for NoProviderExecutor {
    async fn execute(&self, call: &ToolCall) -> fabric_core::Result<ToolResult> {
        Err(FabricError::Executor(format!(
            "provider route for {} is not connected",
            call.tool_id
        )))
    }
    async fn cancel(&self, _request_id: Uuid) -> fabric_core::Result<()> {
        Ok(())
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ApprovalIssueRequest {
    subject_digest: String,
    action: String,
    decision: OwnerApprovalDecision,
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum OwnerApprovalDecision {
    AllowOnce,
    Deny,
}

#[derive(Clone)]
struct OwnerAdminState {
    catalog: Catalog,
    identity: FabricIdentity,
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() -> Result<()> {
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "fabric=info".into()),
        )
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .init();
    let cli = Cli::parse();
    // A daemon-backed MCP shim owns no catalog or signing identity. Avoid
    // opening either (and prompting for the identity in Keychain) per session.
    if let Command::Mcp(args) = &cli.command
        && let Some(address) = args.daemon_address
    {
        return run_daemon_proxy(address, &args.daemon_token_ref).await;
    }
    let database = cli.database.unwrap_or(default_database_path()?);
    if let Some(parent) = database.parent() {
        std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    let catalog = Catalog::open(&database).map_err(anyhow::Error::msg)?;
    match cli.command {
        Command::Mcp(args) => {
            run_stdio(
                catalog,
                load_identity()?,
                args.direct_tool,
                args.openrtc,
                args.upstream,
                args.hermes,
            )
            .await
        }
        Command::Serve(args) | Command::Daemon(args) => {
            run_http(catalog, load_identity()?, args).await
        }
        Command::Inspect => print_value(
            &json!({"doctor": catalog.doctor().map_err(anyhow::Error::msg)?, "catalog": catalog.snapshot().map_err(anyhow::Error::msg)?}),
            cli.json,
        ),
        Command::Doctor => {
            let report = catalog.doctor().map_err(anyhow::Error::msg)?;
            print_value(&serde_json::to_value(&report)?, cli.json)?;
            if !report.database_ok || !report.audit_chain_ok {
                anyhow::bail!("Fabric doctor found integrity failures");
            }
            Ok(())
        }
        Command::Providers { command } => match command {
            ProviderCommand::List => print_value(
                &serde_json::to_value(catalog.current_leases().map_err(anyhow::Error::msg)?)?,
                cli.json,
            ),
            ProviderCommand::TrustKey {
                provider_id,
                key_id,
                public_key_base64,
            } => {
                use base64::{Engine as _, engine::general_purpose::STANDARD};
                let bytes = STANDARD.decode(public_key_base64)?;
                let bytes: [u8; 32] = bytes
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("public key must contain 32 bytes"))?;
                let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)?;
                catalog
                    .trust_provider_key("cli", &provider_id, &key_id, &key)
                    .map_err(anyhow::Error::msg)?;
                print_value(
                    &json!({"trusted": true, "providerId": provider_id, "keyId": key_id}),
                    cli.json,
                )
            }
        },
        Command::Tools {
            command: ListCommand::List,
        } => print_value(
            &serde_json::to_value(catalog.snapshot().map_err(anyhow::Error::msg)?.tools)?,
            cli.json,
        ),
        Command::Skills {
            command: ListCommand::List,
        } => print_value(
            &serde_json::to_value(
                catalog
                    .list_proposals(&ProposalFilter {
                        kind: Some(ProposalKind::Skill),
                        state: Some(ProposalState::Active),
                    })
                    .map_err(anyhow::Error::msg)?,
            )?,
            cli.json,
        ),
        Command::Proposals { command } => match command {
            ProposalCommand::List => print_value(
                &serde_json::to_value(
                    catalog
                        .list_proposals(&ProposalFilter::default())
                        .map_err(anyhow::Error::msg)?,
                )?,
                cli.json,
            ),
            ProposalCommand::Show { proposal_id } => print_value(
                &serde_json::to_value(
                    catalog
                        .get_proposal(proposal_id)
                        .map_err(anyhow::Error::msg)?,
                )?,
                cli.json,
            ),
            ProposalCommand::Approve { proposal_id } => print_value(
                &serde_json::to_value(
                    catalog
                        .decide_proposal(proposal_id, true, "cli")
                        .map_err(anyhow::Error::msg)?,
                )?,
                cli.json,
            ),
            ProposalCommand::Reject { proposal_id } => print_value(
                &serde_json::to_value(
                    catalog
                        .decide_proposal(proposal_id, false, "cli")
                        .map_err(anyhow::Error::msg)?,
                )?,
                cli.json,
            ),
            ProposalCommand::Activate { proposal_id } => print_value(
                &serde_json::to_value(
                    catalog
                        .activate_proposal(proposal_id, &load_identity()?, "cli")
                        .map_err(anyhow::Error::msg)?,
                )?,
                cli.json,
            ),
        },
        Command::Approvals {
            command:
                ApprovalCommand::Issue {
                    subject_digest,
                    action,
                },
        } => {
            let proof = load_identity()?
                .issue_approval(subject_digest, action)
                .map_err(anyhow::Error::msg)?;
            print_value(&json!({"approvalProof": proof}), true)
        }
        Command::Secrets {
            command: SecretCommand::Set { name },
        } => {
            use std::io::Read as _;
            let mut value = String::new();
            std::io::stdin().read_to_string(&mut value)?;
            let value = value.trim_end_matches(['\r', '\n']);
            if value.is_empty() {
                anyhow::bail!("refusing to store an empty secret");
            }
            if value.len() > 64 * 1024 {
                anyhow::bail!("secret exceeds 64 KiB");
            }
            KeyringSecretStore
                .set(&name, value.as_bytes())
                .map_err(anyhow::Error::msg)?;
            print_value(&json!({"stored": true}), true)
        }
    }
}

fn load_identity() -> Result<FabricIdentity> {
    let signing_key_ref = match std::env::var("FABRIC_SIGNING_KEY_REF") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => "signing-key-v1".to_string(),
        Err(error) => return Err(error).context("read FABRIC_SIGNING_KEY_REF"),
    };
    if let Some(store) = ManagedFileStore::from_env()? {
        FabricIdentity::load_or_create_with_ref(&store, &signing_key_ref)
            .map_err(anyhow::Error::msg)
    } else {
        FabricIdentity::load_or_create_with_ref(&KeyringSecretStore, &signing_key_ref)
            .map_err(anyhow::Error::msg)
    }
}

async fn service(
    catalog: Catalog,
    identity: FabricIdentity,
    direct_tool_allowlist: Vec<String>,
    providers: ServiceProviderArgs,
    wait_for_owner_approval: bool,
) -> Result<FabricMcp> {
    let openrtc = providers.openrtc.resolve()?;
    let mut local: Vec<(Arc<dyn ToolExecutor>, ProviderLease)> = Vec::new();
    for config in providers.upstream.resolve()? {
        let executor = Arc::new(
            UpstreamMcpExecutor::connect(config, |secret_ref| {
                KeyringSecretStore.get(secret_ref)?.ok_or_else(|| {
                    FabricError::SecretStore(
                        "Provider credential unavailable in OS credential store".into(),
                    )
                })
            })
            .await
            .map_err(anyhow::Error::msg)?,
        );
        let lease = register_upstream_provider(&catalog, &identity, &executor)?;
        local.push((executor, lease));
    }
    for config in providers.hermes.resolve()? {
        let executor = Arc::new(
            HermesDelegateExecutor::connect(config, |secret_ref| {
                let secret = KeyringSecretStore.get(secret_ref)?.ok_or_else(|| {
                    FabricError::SecretStore(
                        "Provider credential unavailable in OS credential store".into(),
                    )
                })?;
                String::from_utf8(secret)
                    .map_err(|_| FabricError::SecretStore("Hermes API secret is not UTF-8".into()))
            })
            .await
            .map_err(anyhow::Error::msg)?,
        );
        let lease = register_hermes_provider(&catalog, &identity, &executor)?;
        local.push((executor, lease));
    }
    let local_executor = local.iter().fold(
        CompositeToolExecutor::new(Arc::new(NoProviderExecutor)),
        |composite, (executor, lease)| {
            composite.with_provider(lease.provider_id.clone(), Arc::clone(executor))
        },
    );
    let local_executor: Arc<dyn ToolExecutor> = Arc::new(local_executor);
    let remote: Option<(Arc<OpenRtcFabricRuntime>, Arc<dyn ToolExecutor>)> =
        if let Some((config, control_plane)) = openrtc {
            let runtime = OpenRtcFabricRuntime::connect(config, control_plane, catalog.clone())
                .await
                .map_err(anyhow::Error::msg)?;
            let provider = (!local.is_empty()).then(|| {
                Arc::new(ToolExecutorLocalProvider::new(Arc::clone(&local_executor)))
                    as Arc<dyn fabric_openrtc::LocalToolProvider>
            });
            runtime.start(provider).await.map_err(anyhow::Error::msg)?;
            for (_, lease) in &local {
                runtime
                    .announce_lease(lease)
                    .await
                    .map_err(anyhow::Error::msg)?;
            }
            let executor =
                Arc::new(OpenRtcToolExecutor::new(Arc::clone(&runtime))) as Arc<dyn ToolExecutor>;
            Some((runtime, executor))
        } else {
            None
        };
    let fallback: Arc<dyn ToolExecutor> = remote.as_ref().map_or_else(
        || Arc::new(NoProviderExecutor) as Arc<dyn ToolExecutor>,
        |(_, executor)| Arc::clone(executor),
    );
    let composite = local.iter().fold(
        CompositeToolExecutor::new(fallback),
        |composite, (executor, lease)| {
            composite.with_provider(lease.provider_id.clone(), Arc::clone(executor))
        },
    );
    let executor: Arc<dyn ToolExecutor> = Arc::new(composite);
    let service = FabricService::new(
        catalog,
        PolicyEngine::new(PolicyProfile::default()),
        identity.clone(),
        executor,
    )
    .with_owner_approval_wait(wait_for_owner_approval);
    let mcp = FabricMcp::new(
        service,
        ArtifactValidator::new(ValidationPolicy::default()),
        ProjectionConfig {
            direct_tool_allowlist,
        },
    );
    match std::env::var("FABRIC_MCP_CALLER_PUBLIC_KEY") {
        Ok(encoded) => Ok(mcp.with_verifier(fabric_core::caller::CallerVerifier::new(&encoded)?)),
        Err(std::env::VarError::NotPresent) => Ok(mcp),
        Err(_) => anyhow::bail!("Invalid caller verification key"),
    }
}

async fn run_stdio(
    catalog: Catalog,
    identity: FabricIdentity,
    direct_tools: Vec<String>,
    openrtc: OpenRtcArgs,
    upstream: UpstreamArgs,
    hermes: HermesArgs,
) -> Result<()> {
    let server = service(
        catalog,
        identity,
        direct_tools,
        ServiceProviderArgs {
            openrtc,
            upstream,
            hermes,
        },
        false,
    )
    .await?
    .serve(rmcp::transport::stdio())
    .await?;
    server.waiting().await?;
    Ok(())
}

async fn run_http(catalog: Catalog, identity: FabricIdentity, args: ServeArgs) -> Result<()> {
    if !args.bind.ip().is_loopback() {
        anyhow::bail!("HTTP binds must remain loopback until OAuth is configured");
    }
    if !args.proxy_bind.ip().is_loopback() {
        anyhow::bail!("daemon MCP proxy binds must remain loopback");
    }
    let owner_token = load_or_create_owner_token(&args.owner_token_ref)?;
    let cancellation = CancellationToken::new();
    let mcp = service(
        catalog.clone(),
        identity.clone(),
        args.direct_tool,
        ServiceProviderArgs {
            openrtc: args.openrtc,
            upstream: args.upstream,
            hermes: args.hermes,
        },
        true,
    )
    .await?;
    let config = StreamableHttpServerConfig::default()
        .with_allowed_hosts(["localhost", "127.0.0.1", "::1", &args.bind.to_string()])
        .with_allowed_origins(args.allowed_origin)
        .with_cancellation_token(cancellation.child_token());
    let http_mcp = mcp.clone();
    let http_service = StreamableHttpService::new(
        move || Ok(http_mcp.clone()),
        Arc::new(LocalSessionManager::default()),
        config,
    );
    let approval_state = OwnerAdminState {
        catalog: catalog.clone(),
        identity,
    };
    let router = axum::Router::new()
        .route("/admin/status", axum::routing::get(owner_status))
        .route(
            "/admin/approvals",
            axum::routing::get(list_owner_approvals).post(issue_owner_approval),
        )
        .nest_service("/mcp", http_service)
        .with_state(approval_state)
        .layer(axum::middleware::from_fn_with_state(
            Arc::new(owner_token.clone()),
            require_owner_bearer,
        ));
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    let proxy_listener = tokio::net::TcpListener::bind(args.proxy_bind).await?;
    tracing::info!(
        address = %args.bind,
        proxy_address = %args.proxy_bind,
        "Fabric authenticated owner surfaces listening"
    );
    let proxy_mcp = mcp.clone();
    let proxy_token = owner_token;
    let proxy_cancellation = cancellation.child_token();
    let proxy = tokio::spawn(async move {
        loop {
            tokio::select! {
                () = proxy_cancellation.cancelled() => break,
                accepted = proxy_listener.accept() => {
                    let Ok((stream, _)) = accepted else { continue };
                    let service = proxy_mcp.clone();
                    let expected_token = proxy_token.clone();
                    tokio::spawn(async move {
                        if let Err(error) = serve_authenticated_proxy(stream, expected_token, service).await {
                            tracing::warn!(%error, "rejected or closed local Fabric MCP proxy connection");
                        }
                    });
                }
            }
        }
    });
    let expiry_catalog = catalog;
    let expiry = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        loop {
            interval.tick().await;
            let _ = expiry_catalog.expire_stale_leases(chrono::Utc::now());
        }
    });
    axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            cancellation.cancel();
        })
        .await?;
    expiry.abort();
    proxy.abort();
    Ok(())
}

async fn issue_owner_approval(
    axum::extract::State(state): axum::extract::State<OwnerAdminState>,
    axum::Json(request): axum::Json<ApprovalIssueRequest>,
) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    if request.subject_digest.len() != 64
        || !request
            .subject_digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            "subjectDigest must be a 64-character hexadecimal digest".into(),
        ));
    }
    if request.action != "tool.call" {
        return Err((
            axum::http::StatusCode::BAD_REQUEST,
            "only tool.call approvals may be issued through this surface".into(),
        ));
    }
    let proof = match request.decision {
        OwnerApprovalDecision::AllowOnce => Some(
            state
                .identity
                .issue_approval(request.subject_digest.clone(), request.action.clone())
                .map_err(|error| (axum::http::StatusCode::BAD_REQUEST, error.to_string()))?,
        ),
        OwnerApprovalDecision::Deny => None,
    };
    state
        .catalog
        .decide_pending_approval(&request.subject_digest, &request.action, proof.as_deref())
        .map_err(|error| (axum::http::StatusCode::BAD_REQUEST, error.to_string()))?;
    Ok(axum::Json(json!({
        "accepted": true,
        "decision": if proof.is_some() { "allow_once" } else { "deny" }
    })))
}

async fn list_owner_approvals(
    axum::extract::State(state): axum::extract::State<OwnerAdminState>,
) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let approvals = state.catalog.pending_approvals().map_err(|error| {
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            error.to_string(),
        )
    })?;
    Ok(axum::Json(json!({ "pendingApprovals": approvals })))
}

async fn owner_status(
    axum::extract::State(state): axum::extract::State<OwnerAdminState>,
) -> Result<axum::Json<serde_json::Value>, (axum::http::StatusCode, String)> {
    let report = state.catalog.doctor().map_err(|error| {
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            error.to_string(),
        )
    })?;
    Ok(axum::Json(serde_json::to_value(report).map_err(
        |error| {
            (
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                error.to_string(),
            )
        },
    )?))
}

async fn require_owner_bearer(
    axum::extract::State(expected): axum::extract::State<Arc<String>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse as _;
    let provided = request
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "));
    if provided.is_some_and(|provided| owner_tokens_match(&expected, provided)) {
        return next.run(request).await;
    }
    (
        axum::http::StatusCode::UNAUTHORIZED,
        "owner authentication required",
    )
        .into_response()
}

async fn serve_authenticated_proxy(
    mut stream: tokio::net::TcpStream,
    expected_token: String,
    service: FabricMcp,
) -> Result<()> {
    let mut preface = Vec::with_capacity(128);
    loop {
        if preface.len() >= 512 {
            anyhow::bail!("Fabric proxy authentication preface is too large");
        }
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            break;
        }
        preface.push(byte);
    }
    let provided = std::str::from_utf8(&preface)
        .context("Fabric proxy authentication preface is not UTF-8")?
        .strip_prefix("FABRIC-AUTH ")
        .context("Fabric proxy authentication preface is malformed")?;
    if !owner_tokens_match(&expected_token, provided) {
        anyhow::bail!("Fabric proxy owner authentication failed");
    }
    let server = service.serve(stream).await?;
    server.waiting().await?;
    Ok(())
}

async fn run_daemon_proxy(address: SocketAddr, token_ref: &str) -> Result<()> {
    if !address.ip().is_loopback() {
        anyhow::bail!("Fabric daemon proxy address must remain loopback");
    }
    let mut stream = tokio::net::TcpStream::connect(address)
        .await
        .with_context(|| format!("connect to Fabric daemon MCP proxy at {address}"))?;
    // A proxy starts for each ACP session. Check reachability first and never
    // open the legacy Keychain item for a missing app-owned token.
    let token = owner_token(token_ref, false)?
        .context("Fabric daemon owner token was not found in the OS credential store")?;
    stream
        .write_all(format!("FABRIC-AUTH {token}\n").as_bytes())
        .await?;
    stream.flush().await?;
    let (mut socket_read, mut socket_write) = stream.into_split();
    let stdin_to_socket =
        tokio::spawn(
            async move { tokio::io::copy(&mut tokio::io::stdin(), &mut socket_write).await },
        );
    let socket_to_stdout = tokio::spawn(async move {
        let copied = tokio::io::copy(&mut socket_read, &mut tokio::io::stdout()).await;
        let _ = tokio::io::stdout().flush().await;
        copied
    });
    tokio::select! {
        result = stdin_to_socket => { result??; }
        result = socket_to_stdout => { result??; }
    }
    Ok(())
}

fn load_or_create_owner_token(token_ref: &str) -> Result<String> {
    owner_token(token_ref, true)?.context("Fabric daemon owner token could not be created")
}

fn owner_token(token_ref: &str, create: bool) -> Result<Option<String>> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    if let Some(store) = ManagedFileStore::from_env()? {
        let bytes = resolve_owner_token_bytes(
            store.get(token_ref).map_err(anyhow::Error::msg)?,
            |bytes| store.set(token_ref, bytes).map_err(anyhow::Error::msg),
            create.then(|| {
                URL_SAFE_NO_PAD
                    .encode(rand::random::<[u8; 32]>())
                    .into_bytes()
            }),
        )?;
        return bytes
            .map(|bytes| String::from_utf8(bytes).context("Fabric daemon owner token is not UTF-8"))
            .transpose();
    }
    let service = match std::env::var("FABRIC_DAEMON_TOKEN_SERVICE") {
        Ok(value) if !value.is_empty() && value.len() <= 128 => value,
        Ok(_) => anyhow::bail!("invalid Fabric daemon token service"),
        Err(std::env::VarError::NotPresent) => "fabric".to_string(),
        Err(error) => return Err(error).context("read FABRIC_DAEMON_TOKEN_SERVICE"),
    };
    let read = |service: &str| -> Result<Option<Vec<u8>>> {
        let entry = keyring::Entry::new(service, token_ref)?;
        match entry.get_secret() {
            Ok(bytes) => Ok(Some(bytes)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.into()),
        }
    };
    let write = |bytes: &[u8]| -> Result<()> {
        keyring::Entry::new(&service, token_ref)?.set_secret(bytes)?;
        Ok(())
    };
    let bytes = resolve_owner_token_bytes(
        read(&service)?,
        write,
        create.then(|| {
            URL_SAFE_NO_PAD
                .encode(rand::random::<[u8; 32]>())
                .into_bytes()
        }),
    )?;
    bytes
        .map(|bytes| String::from_utf8(bytes).context("Fabric daemon owner token is not UTF-8"))
        .transpose()
}

fn resolve_owner_token_bytes(
    preferred: Option<Vec<u8>>,
    write_preferred: impl Fn(&[u8]) -> Result<()>,
    generated: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = preferred {
        return Ok(Some(bytes));
    }
    if let Some(bytes) = generated {
        write_preferred(&bytes)?;
        return Ok(Some(bytes));
    }
    Ok(None)
}

fn owner_tokens_match(expected: &str, provided: &str) -> bool {
    use hmac::{Hmac, Mac as _};
    use sha2::Sha256;
    let Ok(mut expected_mac) = Hmac::<Sha256>::new_from_slice(expected.as_bytes()) else {
        return false;
    };
    expected_mac.update(b"fabric-owner-authentication");
    let Ok(mut provided_mac) = Hmac::<Sha256>::new_from_slice(provided.as_bytes()) else {
        return false;
    };
    provided_mac.update(b"fabric-owner-authentication");
    expected_mac
        .verify_slice(&provided_mac.finalize().into_bytes())
        .is_ok()
}

struct KeyringAssertionProvider {
    token_ref: String,
    provider_id: Option<String>,
}

#[async_trait]
impl openrtc::native::AssertionProvider for KeyringAssertionProvider {
    async fn assertion(&self, _force_refresh: bool) -> Result<openrtc::native::IdentityAssertion> {
        let token = KeyringSecretStore
            .get(&self.token_ref)
            .map_err(anyhow::Error::msg)?
            .ok_or_else(|| {
                anyhow::anyhow!("OpenRTC assertion unavailable in OS credential store")
            })?;
        let token = String::from_utf8(token).context("OpenRTC assertion is not UTF-8")?;
        anyhow::ensure!(!token.trim().is_empty(), "OpenRTC assertion is empty");
        Ok(openrtc::native::IdentityAssertion {
            token,
            provider_id: self.provider_id.clone(),
        })
    }
}

struct KeyringDeviceSigner {
    signing_key: ed25519_dalek::SigningKey,
}

impl KeyringDeviceSigner {
    fn load_or_create(secret_ref: &str) -> Result<Self> {
        let signing_key = if let Some(bytes) = KeyringSecretStore
            .get(secret_ref)
            .map_err(anyhow::Error::msg)?
        {
            let bytes: [u8; 32] = bytes.try_into().map_err(|value: Vec<u8>| {
                anyhow::anyhow!(
                    "OpenRTC device key contains {} bytes instead of 32",
                    value.len(),
                )
            })?;
            ed25519_dalek::SigningKey::from_bytes(&bytes)
        } else {
            let mut bytes = [0_u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut bytes);
            KeyringSecretStore
                .set(secret_ref, &bytes)
                .map_err(anyhow::Error::msg)?;
            ed25519_dalek::SigningKey::from_bytes(&bytes)
        };
        Ok(Self { signing_key })
    }
}

impl openrtc::native::DeviceSigner for KeyringDeviceSigner {
    fn public_jwk(&self, _app_tag: &str) -> Result<serde_json::Value> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        Ok(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(self.signing_key.verifying_key().to_bytes()),
        }))
    }

    fn sign(&self, _app_tag: &str, challenge: &[u8]) -> Result<Vec<u8>> {
        use ed25519_dalek::Signer as _;
        Ok(self.signing_key.sign(challenge).to_bytes().to_vec())
    }
}

struct KeyringCertificateStore {
    secret_ref: String,
}

#[async_trait]
impl openrtc::native::CertificateStore for KeyringCertificateStore {
    async fn load(
        &self,
        app_tag: &str,
        principal_id: &str,
        device_id: &str,
    ) -> Result<Option<openrtc::native::StoredCertificate>> {
        let Some(bytes) = KeyringSecretStore
            .get(&self.secret_ref)
            .map_err(anyhow::Error::msg)?
        else {
            return Ok(None);
        };
        if bytes.is_empty() {
            return Ok(None);
        }
        let certificate: openrtc::native::StoredCertificate =
            serde_json::from_slice(&bytes).context("OpenRTC device certificate is invalid")?;
        Ok((certificate.app_tag == app_tag
            && certificate.principal_id == principal_id
            && certificate.device_id == device_id)
            .then_some(certificate))
    }

    async fn save(&self, certificate: &openrtc::native::StoredCertificate) -> Result<()> {
        KeyringSecretStore
            .set(&self.secret_ref, &serde_json::to_vec(certificate)?)
            .map_err(anyhow::Error::msg)
    }

    async fn remove(&self, _app_tag: &str, _principal_id: &str, _device_id: &str) -> Result<()> {
        KeyringSecretStore
            .set(&self.secret_ref, &[])
            .map_err(anyhow::Error::msg)
    }
}

impl OpenRtcArgs {
    fn resolve(self) -> Result<Option<(OpenRtcFabricConfig, openrtc::native::ControlPlane)>> {
        let values_present = [
            self.api_key.is_some(),
            self.device_id.is_some(),
            self.device_name.is_some(),
            self.assertion_ref.is_some(),
        ];
        if values_present.iter().all(|present| !present) {
            return Ok(None);
        }
        if !values_present.iter().all(|present| *present) {
            anyhow::bail!(
                "OpenRTC Fabric configuration requires API key, device ID, device name, and consumer assertion reference together"
            );
        }
        let api_key = self.api_key.expect("checked");
        let device_id = self.device_id.expect("checked");
        let assertion_ref = self.assertion_ref.expect("checked");
        let app_tag = openrtc::app_tag_from_api_key(openrtc::validate_api_key(&api_key)?);
        let device_key_ref = self
            .device_key_ref
            .unwrap_or_else(|| format!("fabric.openrtc.{app_tag}.{device_id}.device-key"));
        let certificate_ref = self
            .device_certificate_ref
            .unwrap_or_else(|| format!("fabric.openrtc.{app_tag}.{device_id}.device-certificate"));
        let control_plane = openrtc::native::ControlPlane::new(
            &api_key,
            Arc::new(KeyringAssertionProvider {
                token_ref: assertion_ref,
                provider_id: self.assertion_provider_id,
            }),
            Arc::new(KeyringDeviceSigner::load_or_create(&device_key_ref)?),
            Arc::new(KeyringCertificateStore {
                secret_ref: certificate_ref,
            }),
        )?;
        Ok(Some((
            OpenRtcFabricConfig {
                api_key,
                device_id,
                device_name: self.device_name.expect("checked"),
            },
            control_plane,
        )))
    }
}

impl UpstreamArgs {
    fn resolve(self) -> Result<Vec<UpstreamMcpConfig>> {
        self.config
            .into_iter()
            .map(|path| {
                require_owner_only_config(&path)?;
                let bytes = std::fs::read(&path)
                    .with_context(|| format!("read upstream MCP config {}", path.display()))?;
                serde_json::from_slice(&bytes)
                    .with_context(|| format!("parse upstream MCP config {}", path.display()))
            })
            .collect()
    }
}

impl HermesArgs {
    fn resolve(self) -> Result<Vec<HermesDelegateConfig>> {
        self.config
            .into_iter()
            .map(|path| {
                require_owner_only_config(&path)?;
                let bytes = std::fs::read(&path)
                    .with_context(|| format!("read Hermes delegate config {}", path.display()))?;
                serde_json::from_slice(&bytes)
                    .with_context(|| format!("parse Hermes delegate config {}", path.display()))
            })
            .collect()
    }
}

fn require_owner_only_config(path: &std::path::Path) -> Result<()> {
    let metadata =
        std::fs::metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    if !metadata.is_file() {
        anyhow::bail!("upstream MCP config {} is not a file", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if metadata.permissions().mode() & 0o077 != 0 {
            anyhow::bail!(
                "upstream MCP config {} must not be accessible by group or other users",
                path.display()
            );
        }
    }
    Ok(())
}

fn register_upstream_provider(
    catalog: &Catalog,
    identity: &FabricIdentity,
    executor: &UpstreamMcpExecutor,
) -> Result<ProviderLease> {
    let provider_id = executor.provider_id();
    catalog
        .trust_provider_key(
            "local-bootstrap",
            provider_id,
            &identity.key_id(),
            &identity.public_key(),
        )
        .map_err(anyhow::Error::msg)?;
    let now = chrono::Utc::now();
    let mut lease = ProviderLease {
        protocol_version: PROTOCOL_VERSION.into(),
        provider_id: provider_id.into(),
        device_id: "fabric-local-device".into(),
        runtime_instance_id: Uuid::new_v4(),
        revision: 1,
        issued_at: now,
        expires_at: now + chrono::Duration::hours(12),
        health: if executor.is_healthy() {
            ProviderHealth::Healthy
        } else {
            ProviderHealth::Unavailable
        },
        platforms: vec![std::env::consts::OS.into()],
        locality: "same_device".into(),
        trust: 80,
        estimated_latency_ms: 5,
        estimated_cost_micros: 0,
        tools: executor.descriptors().to_vec(),
        signing_key_id: String::new(),
        signature: String::new(),
    };
    sign_lease(identity, &mut lease);
    catalog.upsert_lease(&lease).map_err(anyhow::Error::msg)?;
    Ok(lease)
}

fn register_hermes_provider(
    catalog: &Catalog,
    identity: &FabricIdentity,
    executor: &HermesDelegateExecutor,
) -> Result<ProviderLease> {
    let provider_id = executor.provider_id();
    catalog
        .trust_provider_key(
            "local-bootstrap",
            provider_id,
            &identity.key_id(),
            &identity.public_key(),
        )
        .map_err(anyhow::Error::msg)?;
    let now = chrono::Utc::now();
    let mut lease = ProviderLease {
        protocol_version: PROTOCOL_VERSION.into(),
        provider_id: provider_id.into(),
        device_id: executor.device_id().into(),
        runtime_instance_id: Uuid::new_v4(),
        revision: 1,
        issued_at: now,
        expires_at: now + chrono::Duration::hours(12),
        health: ProviderHealth::Healthy,
        platforms: vec![std::env::consts::OS.into()],
        locality: "same_device".into(),
        trust: 80,
        estimated_latency_ms: 5,
        estimated_cost_micros: 0,
        tools: vec![executor.descriptor()],
        signing_key_id: String::new(),
        signature: String::new(),
    };
    sign_lease(identity, &mut lease);
    catalog.upsert_lease(&lease).map_err(anyhow::Error::msg)?;
    Ok(lease)
}

fn default_database_path() -> Result<PathBuf> {
    let dirs =
        ProjectDirs::from("app", "openrtc", "fabric").context("resolve platform data directory")?;
    Ok(dirs.data_local_dir().join("catalog.db"))
}

fn print_value(value: &serde_json::Value, json_output: bool) -> Result<()> {
    if json_output {
        println!("{}", serde_json::to_string_pretty(value)?);
    } else if let Some(array) = value.as_array() {
        for item in array {
            println!("{}", serde_json::to_string(item)?);
        }
    } else {
        println!("{}", serde_json::to_string_pretty(value)?);
    }
    Ok(())
}

#[cfg(test)]
mod caller_test;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_token_comparison_is_exact() {
        assert!(owner_tokens_match("secret-token", "secret-token"));
        assert!(!owner_tokens_match("secret-token", "secret-toke"));
        assert!(!owner_tokens_match("secret-token", "secret-token-extra"));
    }

    #[test]
    fn existing_owner_token_is_read_without_rewrite() {
        let existing = resolve_owner_token_bytes(
            Some(b"existing-token".to_vec()),
            |_| panic!("app-owned item must not be rewritten"),
            None,
        )
        .unwrap();
        assert_eq!(existing, Some(b"existing-token".to_vec()));
    }

    #[test]
    fn new_app_owned_daemon_token_does_not_read_legacy_keychain() {
        let token = resolve_owner_token_bytes(
            None,
            |bytes| {
                assert_eq!(bytes, b"new-owner-token");
                Ok(())
            },
            Some(b"new-owner-token".to_vec()),
        )
        .unwrap();
        assert_eq!(token, Some(b"new-owner-token".to_vec()));

        let missing_proxy_token = resolve_owner_token_bytes(
            None,
            |_| panic!("proxy must not create an owner token"),
            None,
        )
        .unwrap();
        assert_eq!(missing_proxy_token, None);
    }
}
