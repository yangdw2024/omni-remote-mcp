use anyhow::Result;
use clap::Parser;
use omni_node::client::{run_node_loop, NodeConfig};
use tokio_util::sync::CancellationToken;

#[derive(Parser, Debug)]
#[command(name = "omni-node", about = "Omni Remote MCP Controlled Node Agent")]
struct Args {
    #[arg(long, env = "OMNI_NODE_ID")]
    node_id: String,
    #[arg(long, env = "OMNI_NODE_NAME")]
    name: Option<String>,
    #[arg(
        long,
        default_value = "ws://127.0.0.1:7890/ws/node",
        env = "OMNI_HUB_URL"
    )]
    hub_url: String,
    #[arg(long, default_value = "dev-token", env = "OMNI_TOKEN")]
    token: String,
    #[arg(long, value_delimiter = ',', default_value = "default")]
    tags: Vec<String>,
    #[arg(long, env = "OMNI_GUI_TCP")]
    gui_tcp: Option<String>,
    #[arg(long, env = "OMNI_GUI_PIPE")]
    gui_pipe: Option<String>,
    #[arg(long, default_value_t = 5000)]
    heartbeat_ms: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "omni_node=info".into()),
        )
        .init();

    let args = Args::parse();
    let cfg = NodeConfig {
        name: args.name.unwrap_or_else(|| args.node_id.clone()),
        node_id: args.node_id,
        hub_url: args.hub_url,
        token: args.token,
        tags: args.tags,
        gui_tcp_addr: args.gui_tcp,
        gui_pipe_path: args.gui_pipe,
        heartbeat_interval_ms: args.heartbeat_ms,
    };

    let shutdown = CancellationToken::new();
    let sig_cancel = shutdown.clone();
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        sig_cancel.cancel();
    });

    run_node_loop(cfg, shutdown).await
}
