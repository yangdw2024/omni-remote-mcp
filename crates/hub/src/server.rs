use crate::mcp::handle_mcp_jsonrpc;
use crate::state::{HubState, NodeAuth};
use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::{SinkExt, StreamExt};
use omni_proto::{Envelope, HitlDecision, HubWelcome, NodeHeartbeat, NodeHello, RpcResponse};
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::path::PathBuf;
use tokio::sync::mpsc;
use tower_http::services::ServeDir;

#[derive(Deserialize)]
pub struct AuditQuery {
    pub limit: Option<usize>,
    pub node_id: Option<String>,
}

#[derive(Deserialize)]
pub struct WsAuthQuery {
    pub token: Option<String>,
}

#[derive(Deserialize)]
pub struct KillSwitchBody {
    pub node_id: Option<String>,
    pub reason: Option<String>,
}

fn extract_token(headers: &HeaderMap) -> Option<&str> {
    if let Some(auth) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            return Some(tok.trim());
        }
    }
    if let Some(tok) = headers.get("x-omni-token").and_then(|v| v.to_str().ok()) {
        return Some(tok.trim());
    }
    None
}

fn check_admin_header(headers: &HeaderMap, state: &HubState) -> bool {
    extract_token(headers)
        .map(|tok| state.auth.verify_admin(tok))
        .unwrap_or(false)
}

fn extract_host_name(host_hdr: &str) -> &str {
    let trimmed = host_hdr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

fn is_allowed_host(host_hdr: &str) -> bool {
    let name = extract_host_name(host_hdr).to_ascii_lowercase();
    if name == "localhost" || name == "127.0.0.1" || name == "::1" {
        return true;
    }
    if name.parse::<IpAddr>().is_ok() {
        return true;
    }
    name.ends_with(".ts.net") || name.ends_with(".local")
}

async fn security_guard_middleware(
    State(state): State<HubState>,
    req: Request<Body>,
    next: Next,
) -> impl IntoResponse {
    let headers = req.headers();
    let host_opt = headers.get("host").and_then(|v| v.to_str().ok());
    if let Some(host) = host_opt {
        if !is_allowed_host(host) {
            return (StatusCode::FORBIDDEN, "Forbidden host").into_response();
        }
        if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
            let origin_host = origin
                .strip_prefix("http://")
                .or_else(|| origin.strip_prefix("https://"))
                .unwrap_or(origin);
            if !origin_host.eq_ignore_ascii_case(host) {
                return (StatusCode::FORBIDDEN, "Cross-origin request blocked").into_response();
            }
        }
    } else if headers.get("origin").is_some() {
        return (StatusCode::FORBIDDEN, "Origin without Host").into_response();
    }

    let path = req.uri().path();
    let requires_auth = path == "/mcp" || path.starts_with("/api/");
    if requires_auth && !check_admin_header(headers, &state) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "Unauthorized: missing or invalid admin Bearer token" })),
        )
            .into_response();
    }

    next.run(req).await
}

pub fn build_router(state: HubState, dashboard_dist: Option<PathBuf>) -> Router {
    let mut app = Router::new()
        .route("/ws/node", get(ws_node_handler))
        .route("/ws/dashboard", get(ws_dashboard_handler))
        .route("/mcp", post(http_mcp_handler))
        .route("/api/nodes", get(api_list_nodes))
        .route("/api/audit", get(api_list_audit))
        .route("/api/hitl", get(api_list_hitl))
        .route("/api/hitl/:id/decision", post(api_hitl_decision))
        .route("/api/nodes/:id/lock", post(api_lock_node))
        .route("/api/nodes/:id/unlock", post(api_unlock_node))
        .route("/api/kill-switch", post(api_kill_switch))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            security_guard_middleware,
        ))
        .with_state(state);

    if let Some(dir) = dashboard_dist {
        if dir.exists() {
            app = app.fallback_service(ServeDir::new(dir));
        }
    }
    app
}

async fn http_mcp_handler(State(state): State<HubState>, Json(req): Json<Value>) -> Json<Value> {
    Json(handle_mcp_jsonrpc(&state, req).await)
}

async fn api_list_nodes(State(state): State<HubState>) -> Json<Value> {
    let nodes = state.list_nodes(None, false).await;
    Json(json!({ "nodes": nodes }))
}

async fn api_list_audit(
    State(state): State<HubState>,
    Query(q): Query<AuditQuery>,
) -> impl IntoResponse {
    let limit = q.limit.unwrap_or(100).min(500);
    match state.audit.list_recent(limit, q.node_id.as_deref()) {
        Ok(records) => (StatusCode::OK, Json(json!({ "records": records }))),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn api_list_hitl(State(state): State<HubState>) -> Json<Value> {
    let pending = state.list_pending_hitl().await;
    Json(json!({ "pending": pending }))
}

async fn api_hitl_decision(
    State(state): State<HubState>,
    Path(id): Path<String>,
    Json(mut body): Json<HitlDecision>,
) -> impl IntoResponse {
    body.hitl_id = id;
    match state.resolve_hitl(body).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "ok": true }))),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn api_lock_node(State(state): State<HubState>, Path(id): Path<String>) -> Json<Value> {
    let affected = state
        .kill_switch(Some(&id), "Locked from dashboard".into())
        .await;
    Json(json!({ "ok": true, "affected": affected }))
}

async fn api_unlock_node(
    State(state): State<HubState>,
    Path(id): Path<String>,
) -> impl IntoResponse {
    match state.unlock_node(&id).await {
        Ok(snap) => (StatusCode::OK, Json(json!({ "ok": true, "node": snap }))),
        Err(e) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": e.to_string() })),
        ),
    }
}

async fn api_kill_switch(
    State(state): State<HubState>,
    Json(body): Json<KillSwitchBody>,
) -> Json<Value> {
    let reason = body
        .reason
        .unwrap_or_else(|| "Global Kill Switch triggered".into());
    let affected = state.kill_switch(body.node_id.as_deref(), reason).await;
    Json(json!({ "ok": true, "affected": affected }))
}

async fn ws_node_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    State(state): State<HubState>,
) -> impl IntoResponse {
    let node_auth = match extract_token(&headers).and_then(|t| state.auth.authorize_node(t)) {
        Some(a) => a,
        None => return (StatusCode::UNAUTHORIZED, "Invalid node token").into_response(),
    };
    ws.on_upgrade(move |socket| handle_node_socket(socket, state, node_auth))
}

async fn handle_node_socket(socket: WebSocket, state: HubState, node_auth: NodeAuth) {
    let (mut ws_tx, mut ws_rx) = socket.split();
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

    let mut current_node_id: Option<String> = None;

    while let Some(Ok(msg)) = ws_rx.next().await {
        if let Message::Text(txt) = msg {
            let env: Envelope = match serde_json::from_str(&txt) {
                Ok(e) => e,
                Err(_) => continue,
            };
            match env.msg_type.as_str() {
                "node.hello" => {
                    if let NodeAuth::ExactNode(ref allowed_id) = node_auth {
                        if env.node_id != *allowed_id {
                            tracing::warn!(
                                "Node token bound to '{}' attempted to register as '{}'; closing socket",
                                allowed_id,
                                env.node_id
                            );
                            break;
                        }
                    }
                    if let Some(ref existing) = current_node_id {
                        if *existing != env.node_id {
                            tracing::warn!(
                                "Socket already bound to '{}' attempted re-hello as '{}'; closing socket",
                                existing,
                                env.node_id
                            );
                            break;
                        }
                    }
                    if let Ok(hello) = serde_json::from_value::<NodeHello>(env.payload) {
                        current_node_id = Some(env.node_id.clone());
                        state
                            .register_node(env.node_id.clone(), hello, out_tx.clone())
                            .await;
                        let welcome = Envelope::new(
                            "hub.welcome",
                            env.node_id,
                            serde_json::to_value(HubWelcome {
                                heartbeat_interval_ms: 5000,
                                server_version: env!("CARGO_PKG_VERSION").into(),
                            })
                            .unwrap_or_default(),
                        );
                        let _ = out_tx.send(welcome);
                    }
                }
                "node.heartbeat" => {
                    if current_node_id.as_deref() != Some(env.node_id.as_str()) {
                        continue;
                    }
                    if let Ok(hb) = serde_json::from_value::<NodeHeartbeat>(env.payload) {
                        state.update_heartbeat(&env.node_id, hb).await;
                    }
                }
                "node.rpc_res" => {
                    if current_node_id.as_deref() != Some(env.node_id.as_str()) {
                        continue;
                    }
                    if let Ok(resp) = serde_json::from_value::<RpcResponse>(env.payload) {
                        state.complete_rpc(&env.id, resp).await;
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(nid) = current_node_id {
        state.mark_offline(&nid).await;
    }
    writer.abort();
}

async fn ws_dashboard_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(q): Query<WsAuthQuery>,
    State(state): State<HubState>,
) -> impl IntoResponse {
    let query_ok = q
        .token
        .as_deref()
        .map(|t| state.auth.verify_admin(t.trim()))
        .unwrap_or(false);
    if !query_ok && !check_admin_header(&headers, &state) {
        return (StatusCode::UNAUTHORIZED, "Invalid admin token").into_response();
    }
    ws.on_upgrade(move |socket| handle_dashboard_socket(socket, state))
}

async fn handle_dashboard_socket(mut socket: WebSocket, state: HubState) {
    let nodes = state.list_nodes(None, false).await;
    let audit = state.audit.list_recent(80, None).unwrap_or_default();
    let pending_hitl = state.list_pending_hitl().await;
    let init_msg = json!({
        "event": "snapshot",
        "data": { "nodes": nodes, "audit": audit, "pending_hitl": pending_hitl }
    });
    if socket
        .send(Message::Text(init_msg.to_string()))
        .await
        .is_err()
    {
        return;
    }

    let mut rx = state.dashboard_tx.subscribe();
    while let Ok(val) = rx.recv().await {
        if socket.send(Message::Text(val.to_string())).await.is_err() {
            break;
        }
    }
}
