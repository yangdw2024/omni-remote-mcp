use crate::exec::{collect_metrics, NodeExecutor};
use anyhow::Result;
use futures_util::{SinkExt, StreamExt};
use omni_proto::{
    CapabilitiesReady, Envelope, GuiHealth, LightStatus, NodeHeartbeat, NodeHello, RpcRequest,
    RpcResponse,
};
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    pub node_id: String,
    pub name: String,
    pub hub_url: String,
    pub token: String,
    pub tags: Vec<String>,
    pub gui_tcp_addr: Option<String>,
    pub gui_pipe_path: Option<String>,
    pub heartbeat_interval_ms: u64,
}

pub async fn run_node_loop(cfg: NodeConfig, shutdown: CancellationToken) -> Result<()> {
    let executor = Arc::new(NodeExecutor::new(
        cfg.gui_tcp_addr.clone(),
        cfg.gui_pipe_path.clone(),
    ));
    let locked = Arc::new(AtomicBool::new(false));
    let mut backoff_ms = 500u64;

    loop {
        if shutdown.is_cancelled() {
            break;
        }
        match connect_once(&cfg, executor.clone(), locked.clone(), shutdown.clone()).await {
            Ok(()) => {
                backoff_ms = 500;
            }
            Err(e) => {
                tracing::warn!("Node connection error: {}; retrying in {}ms", e, backoff_ms);
            }
        }
        tokio::select! {
            _ = shutdown.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
        }
        backoff_ms = (backoff_ms * 2).min(15_000);
    }
    Ok(())
}

async fn connect_once(
    cfg: &NodeConfig,
    executor: Arc<NodeExecutor>,
    locked: Arc<AtomicBool>,
    shutdown: CancellationToken,
) -> Result<()> {
    let mut req = cfg.hub_url.clone().into_client_request()?;
    req.headers_mut()
        .insert("Authorization", format!("Bearer {}", cfg.token).parse()?);
    let (ws, _) = tokio_tungstenite::connect_async(req).await?;
    let (mut ws_tx, mut ws_rx) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Envelope>();

    let writer = tokio::spawn(async move {
        while let Some(env) = out_rx.recv().await {
            if let Ok(txt) = serde_json::to_string(&env) {
                if ws_tx.send(Message::Text(txt)).await.is_err() {
                    break;
                }
            }
        }
    });

    let has_gui = cfg.gui_tcp_addr.is_some() || cfg.gui_pipe_path.is_some();
    let mut capabilities = vec!["shell".into(), "file".into()];
    if has_gui {
        capabilities.push("gui".into());
    }
    let metrics = collect_metrics();
    if !metrics.gpu.is_empty() {
        capabilities.push("gpu".into());
    }

    let hello = NodeHello {
        name: cfg.name.clone(),
        tags: cfg.tags.clone(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        agent_version: env!("CARGO_PKG_VERSION").into(),
        capabilities,
        gui_engine: if has_gui {
            Some("omni-desktop-mcp".into())
        } else {
            None
        },
    };
    let _ = out_tx.send(Envelope::new(
        "node.hello",
        cfg.node_id.clone(),
        serde_json::to_value(hello)?,
    ));

    let active_cancel = Arc::new(Mutex::new(CancellationToken::new()));
    let hb_tx = out_tx.clone();
    let hb_node_id = cfg.node_id.clone();
    let hb_locked = locked.clone();
    let hb_interval = cfg.heartbeat_interval_ms;
    let hb_shutdown = shutdown.clone();
    let hb_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(hb_interval));
        loop {
            tokio::select! {
                _ = hb_shutdown.cancelled() => break,
                _ = ticker.tick() => {
                    let m = collect_metrics();
                    let is_locked = hb_locked.load(Ordering::SeqCst);
                    let hb = NodeHeartbeat {
                        light_status: if is_locked { LightStatus::Locked } else { LightStatus::Idle },
                        status_reason: Some(if is_locked { "Locked locally".into() } else { "Healthy".into() }),
                        rtt_ms: 1,
                        capabilities_ready: CapabilitiesReady {
                            gui: has_gui,
                            shell: true,
                            file: true,
                            gpu: !m.gpu.is_empty(),
                        },
                        gui_health: if has_gui {
                            Some(GuiHealth {
                                session_id: 1,
                                screen_locked: false,
                                display_count: 1,
                                capture_backend: Some("PrintWindow".into()),
                                named_pipe_connected: true,
                            })
                        } else {
                            None
                        },
                        metrics: m,
                        active_task: None,
                    };
                    if hb_tx.send(Envelope::new("node.heartbeat", hb_node_id.clone(), serde_json::to_value(hb).unwrap_or_default())).is_err() {
                        break;
                    }
                }
            }
        }
    });

    loop {
        tokio::select! {
            _ = shutdown.cancelled() => break,
            msg = ws_rx.next() => {
                let Some(Ok(Message::Text(txt))) = msg else { break; };
                let Ok(env) = serde_json::from_str::<Envelope>(&txt) else { continue; };
                match env.msg_type.as_str() {
                    "hub.kill_switch" => {
                        locked.store(true, Ordering::SeqCst);
                        {
                            let mut c = active_cancel.lock().await;
                            c.cancel();
                            *c = CancellationToken::new();
                        }
                        executor.kill_all_bg_jobs().await;
                        executor.send_gui_abort().await;
                    }
                    "hub.unlock" => {
                        locked.store(false, Ordering::SeqCst);
                    }
                    "hub.rpc_req" => {
                        let Ok(rpc) = serde_json::from_value::<RpcRequest>(env.payload) else { continue; };
                        let req_id = env.id.clone();
                        let nid = cfg.node_id.clone();
                        let tx = out_tx.clone();
                        let exec = executor.clone();
                        let is_locked = locked.clone();
                        let cancel_token = active_cancel.lock().await.child_token();

                        tokio::spawn(async move {
                            if is_locked.load(Ordering::SeqCst) && rpc.method != "desktop_observe" {
                                let resp = RpcResponse {
                                    ok: false,
                                    result: None,
                                    error: Some("ERR_NODE_LOCKED".into()),
                                    error_code: Some("ERR_NODE_LOCKED".into()),
                                };
                                let _ = tx.send(Envelope::with_id(req_id, "node.rpc_res", nid, serde_json::to_value(resp).unwrap_or_default()));
                                return;
                            }
                            let res = match rpc.method.as_str() {
                                "shell_exec" => exec.execute_shell(rpc.params, cancel_token).await,
                                "file_read" => exec.execute_file_read(rpc.params).await,
                                "file_write" => exec.execute_file_write(rpc.params).await,
                                "desktop_observe" => exec.forward_gui("observe", rpc.params).await,
                                "desktop_act" => exec.forward_gui("act", rpc.params).await,
                                other => Err(anyhow::anyhow!("Unsupported RPC method: {}", other)),
                            };
                            let resp = match res {
                                Ok(v) => RpcResponse { ok: true, result: Some(v), error: None, error_code: None },
                                Err(e) => RpcResponse { ok: false, result: None, error: Some(e.to_string()), error_code: Some("ERR_EXEC".into()) },
                            };
                            let _ = tx.send(Envelope::with_id(
                                req_id,
                                "node.rpc_res",
                                nid,
                                serde_json::to_value(resp).unwrap_or_else(|_| json!({"ok": false})),
                            ));
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    hb_task.abort();
    writer.abort();
    Ok(())
}
