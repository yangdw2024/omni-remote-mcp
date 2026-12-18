use anyhow::{anyhow, Result};
use clap::Parser;
use omni_hub::audit::AuditStore;
use omni_hub::mcp::run_stdio_mcp;
use omni_hub::policy::PolicyEngine;
use omni_hub::server::build_router;
use omni_hub::state::{AuthConfig, HubState};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "omni-hub", about = "Omni Remote MCP Control Plane Hub")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:7890", env = "OMNI_HUB_BIND")]
    bind: SocketAddr,
    /// Admin token for /mcp, /api/*, and /ws/dashboard.
    #[arg(long, env = "OMNI_ADMIN_TOKEN")]
    admin_token: Option<String>,
    /// Shared node-only token for /ws/node (cannot access /mcp or /api/*).
    #[arg(long, env = "OMNI_NODE_TOKEN")]
    node_token: Option<String>,
    /// Optional JSON or TOML file mapping node_id -> token for strict per-node identity binding.
    #[arg(long, env = "OMNI_NODE_TOKENS_FILE")]
    node_tokens_file: Option<PathBuf>,
    /// Deprecated legacy single token (fallback when --admin-token is omitted).
    #[arg(long, env = "OMNI_TOKEN")]
    token: Option<String>,
    #[arg(long, env = "OMNI_POLICY_PATH")]
    policy: Option<PathBuf>,
    #[arg(long, default_value = "omni_hub_audit.db")]
    audit_db: PathBuf,
    #[arg(long)]
    dashboard_dist: Option<PathBuf>,
    #[arg(long, default_value_t = false)]
    mcp_stdio: bool,
}

fn load_node_tokens_file(path: &PathBuf) -> Result<HashMap<String, String>> {
    let raw = std::fs::read_to_string(path)?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let map: HashMap<String, String> = if ext == "toml" {
        toml::from_str(&raw)?
    } else {
        serde_json::from_str(&raw)?
    };
    Ok(map)
}

fn resolve_auth(args: &Args) -> Result<AuthConfig> {
    let node_tokens = match args.node_tokens_file {
        Some(ref p) => load_node_tokens_file(p)?,
        None => HashMap::new(),
    };

    if let Some(ref admin) = args.admin_token {
        let admin_trimmed = admin.trim().to_string();
        if admin_trimmed.is_empty() {
            return Err(anyhow!(
                "--admin-token / OMNI_ADMIN_TOKEN must not be empty"
            ));
        }
        let node_token = args
            .node_token
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if node_token.is_none() && node_tokens.is_empty() {
            tracing::warn!(
                "No --node-token or --node-tokens-file configured; /ws/node will reject all node connections (fail-closed)"
            );
        }
        return Ok(AuthConfig {
            admin_token: admin_trimmed,
            node_token,
            node_tokens,
        });
    }

    if let Some(ref legacy) = args.token {
        let legacy_trimmed = legacy.trim().to_string();
        if legacy_trimmed.is_empty() {
            return Err(anyhow!("--token / OMNI_TOKEN must not be empty"));
        }
        tracing::warn!(
            "DEPRECATED: --token is used for both admin and node auth. Migrate to --admin-token + --node-token (or --node-tokens-file)."
        );
        let node_token = args
            .node_token
            .as_deref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| Some(legacy_trimmed.clone()));
        return Ok(AuthConfig {
            admin_token: legacy_trimmed,
            node_token,
            node_tokens,
        });
    }

    Err(anyhow!(
        "Fail-closed: missing --admin-token (OMNI_ADMIN_TOKEN) or legacy --token (OMNI_TOKEN)"
    ))
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "omni_hub=info".into()),
        )
        .init();
    let args = Args::parse();
    let auth = resolve_auth(&args)?;
    let policy = match args.policy {
        Some(ref p) => PolicyEngine::from_file(p)?,
        None => PolicyEngine::default_strict()?,
    };
    let audit = AuditStore::open(&args.audit_db)?;
    let state = HubState::new_with_auth(auth, policy, audit);
    let reaper_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        loop {
            interval.tick().await;
            let now = chrono::Utc::now().timestamp_millis();
            let stale: Vec<String> = {
                let guard = reaper_state.nodes.read().await;
                guard
                    .iter()
                    .filter(|(_, n)| {
                        n.snapshot.light_status != omni_proto::LightStatus::Offline
                            && now - n.snapshot.last_seen_ms > 15_000
                    })
                    .map(|(k, _)| k.clone())
                    .collect()
            };
            for nid in stale {
                reaper_state.mark_offline(&nid).await;
            }
        }
    });
    let app = build_router(state.clone(), args.dashboard_dist);
    let listener = tokio::net::TcpListener::bind(args.bind).await?;
    tracing::info!("omni-hub listening on {}", args.bind);
    if args.mcp_stdio {
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        run_stdio_mcp(state).await?;
    } else {
        axum::serve(listener, app).await?;
    }
    Ok(())
}
