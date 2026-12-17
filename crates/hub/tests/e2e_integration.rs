use omni_hub::audit::AuditStore;
use omni_hub::mcp::dispatch_tool;
use omni_hub::policy::PolicyEngine;
use omni_hub::server::build_router;
use omni_hub::state::HubState;
use omni_node::client::{run_node_loop, NodeConfig};
use omni_proto::{HitlAction, HitlDecision, LightStatus};
use serde_json::json;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

async fn spawn_hub_and_node(hitl_timeout_sec: u64) -> (HubState, CancellationToken) {
    let mut policy = PolicyEngine::default_strict().unwrap();
    policy.config.defaults.hitl_timeout_sec = hitl_timeout_sec;
    let audit = AuditStore::in_memory().unwrap();
    let state = HubState::new("test-secret".into(), policy, audit);

    let app = build_router(state.clone(), None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let shutdown = CancellationToken::new();
    let node_cfg = NodeConfig {
        node_id: "lab-test-node".into(),
        name: "Lab Test Node".into(),
        hub_url: format!("ws://{}/ws/node", addr),
        token: "test-secret".into(),
        tags: vec!["lab".into(), "test".into()],
        gui_tcp_addr: None,
        gui_pipe_path: None,
        heartbeat_interval_ms: 500,
    };
    let node_shutdown = shutdown.clone();
    tokio::spawn(async move {
        let _ = run_node_loop(node_cfg, node_shutdown).await;
    });

    // Wait for node registration
    for _ in 0..40 {
        let nodes = state.list_nodes(None, true).await;
        if nodes.iter().any(|n| n.node_id == "lab-test-node") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    (state, shutdown)
}

#[tokio::test]
async fn e2e_node_list_shell_and_sha256_file_transfer() {
    let (state, shutdown) = spawn_hub_and_node(5).await;

    // 1. node_list
    let listed = dispatch_tool(
        &state,
        "node_list",
        json!({ "tag": "lab", "only_online": true }),
    )
    .await
    .unwrap();
    assert_eq!(listed["count"], 1);

    // 2. shell_exec sync
    let shell_res = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "lab-test-node", "mode": "sync", "command": "echo hello_omni_remote" }),
    )
    .await
    .unwrap();
    assert_eq!(shell_res["exit_code"], 0);
    assert!(shell_res["stdout"]
        .as_str()
        .unwrap()
        .contains("hello_omni_remote"));

    // 3. file_transfer local -> node -> local with SHA-256 verification
    let tmp = tempfile::tempdir().unwrap();
    let src_file = tmp.path().join("input.txt");
    let mid_file = tmp.path().join("remote_copy.txt");
    let dst_file = tmp.path().join("roundtrip.txt");
    std::fs::write(&src_file, "omni-remote-sha256-payload-42").unwrap();

    let push = dispatch_tool(
        &state,
        "file_transfer",
        json!({
            "src_node": "local",
            "src_path": src_file.to_string_lossy(),
            "dst_node": "lab-test-node",
            "dst_path": mid_file.to_string_lossy(),
            "overwrite": true
        }),
    )
    .await
    .unwrap();
    assert_eq!(push["ok"], true);

    let pull = dispatch_tool(
        &state,
        "file_transfer",
        json!({
            "src_node": "lab-test-node",
            "src_path": mid_file.to_string_lossy(),
            "dst_node": "local",
            "dst_path": dst_file.to_string_lossy(),
            "overwrite": true
        }),
    )
    .await
    .unwrap();
    assert_eq!(pull["sha256"], push["sha256"]);
    assert_eq!(
        std::fs::read_to_string(&dst_file).unwrap(),
        "omni-remote-sha256-payload-42"
    );

    shutdown.cancel();
}

#[tokio::test]
async fn e2e_l3_deny_3_strike_autolock_and_operator_unlock() {
    let (state, shutdown) = spawn_hub_and_node(5).await;

    // 3 L3 strikes auto-lock the node
    for _ in 0..3 {
        let err = dispatch_tool(
            &state,
            "shell_exec",
            json!({ "node_id": "lab-test-node", "mode": "sync", "command": "rm -rf /" }),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("ERR_POLICY_DENY"));
    }

    let nodes = state.list_nodes(None, false).await;
    assert_eq!(nodes[0].light_status, LightStatus::Locked);

    // Locked node blocks even normal L1 writes
    let blocked = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "lab-test-node", "mode": "sync", "command": "echo blocked" }),
    )
    .await
    .unwrap_err();
    assert!(blocked.to_string().contains("ERR_NODE_LOCKED"));

    // MCP has NO unlock tool -> must unlock via Hub operator API
    let unknown = dispatch_tool(&state, "unlock_node", json!({ "node_id": "lab-test-node" }))
        .await
        .unwrap_err();
    assert!(unknown.to_string().contains("Unknown MCP tool"));

    let unlocked = state.unlock_node("lab-test-node").await.unwrap();
    assert_eq!(unlocked.light_status, LightStatus::Idle);

    // After unlock, L1 works again
    let ok = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "lab-test-node", "mode": "sync", "command": "echo recovered" }),
    )
    .await
    .unwrap();
    assert!(ok["stdout"].as_str().unwrap().contains("recovered"));

    shutdown.cancel();
}

#[tokio::test]
async fn e2e_l2_hitl_approve_and_fail_closed_timeout() {
    let (state, shutdown) = spawn_hub_and_node(1).await;

    // 1. Fail-closed timeout (1s)
    let timeout_err = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "lab-test-node", "mode": "sync", "command": "rm temp_nonexistent_file" }),
    )
    .await
    .unwrap_err();
    assert!(timeout_err.to_string().contains("ERR_HITL_TIMEOUT"));

    // 2. Approve path
    let state_clone = state.clone();
    tokio::spawn(async move {
        for _ in 0..20 {
            let pending = state_clone.list_pending_hitl().await;
            if let Some(req) = pending.first() {
                let _ = state_clone
                    .resolve_hitl(HitlDecision {
                        hitl_id: req.hitl_id.clone(),
                        action: HitlAction::Approve,
                        reason: Some("Approved in test".into()),
                    })
                    .await;
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    });

    // Safe command matching hitl_patterns via echo inside comment or harmless del check -> use `echo rm_test`? No, trigger hitl with `del /?`? Better: `git push --force`? No, trigger via desktop_act background_only=false or a harmless hitl command!
    // Use a harmless PowerShell/shell command that matches hitl_patterns: `echo ok # rm x`
    let approved = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "lab-test-node", "mode": "sync", "command": "echo hitl_ok # rm x" }),
    )
    .await
    .unwrap();
    assert!(approved["stdout"].as_str().unwrap().contains("hitl_ok"));

    let audits = state.audit.list_recent(20, Some("lab-test-node")).unwrap();
    assert!(audits.len() >= 2);

    shutdown.cancel();
}

#[test]
fn policy_example_toml_parses_and_enforces_shell_rules() {
    let policy_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../configs/policy.example.toml");
    let engine = PolicyEngine::from_file(&policy_path).unwrap();

    let deny_decision = engine.evaluate(
        "lab-linux-gpu",
        "shell_exec",
        &json!({ "command": "rm -rf /" }),
    );
    assert_eq!(deny_decision.risk, omni_proto::RiskLevel::L3Deny);

    let hitl_decision = engine.evaluate(
        "dorm-win-main",
        "shell_exec",
        &json!({ "command": "del C:\\temp\\foo.txt" }),
    );
    assert_eq!(hitl_decision.risk, omni_proto::RiskLevel::L2Hitl);
}

#[tokio::test]
async fn e2e_rate_limit_is_scoped_per_node() {
    let mut policy = PolicyEngine::default_strict().unwrap();
    policy.config.defaults.max_write_ops_per_min = 2;
    let audit = AuditStore::in_memory().unwrap();
    let state = HubState::new("test-secret".into(), policy, audit);

    let app = build_router(state.clone(), None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let shutdown = CancellationToken::new();
    for nid in ["node-a", "node-b"] {
        let cfg = NodeConfig {
            node_id: nid.into(),
            name: nid.into(),
            hub_url: format!("ws://{}/ws/node", addr),
            token: "test-secret".into(),
            tags: vec!["rl".into()],
            gui_tcp_addr: None,
            gui_pipe_path: None,
            heartbeat_interval_ms: 500,
        };
        let s = shutdown.clone();
        tokio::spawn(async move {
            let _ = run_node_loop(cfg, s).await;
        });
    }

    for _ in 0..40 {
        if state.list_nodes(Some("rl"), true).await.len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // node-a succeeds twice, 3rd write is rate-limited
    for _ in 0..2 {
        let ok = dispatch_tool(
            &state,
            "shell_exec",
            json!({ "node_id": "node-a", "mode": "sync", "command": "echo ok" }),
        )
        .await;
        assert!(ok.is_ok());
    }
    let rl_err = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "node-a", "mode": "sync", "command": "echo over" }),
    )
    .await
    .unwrap_err();
    assert!(rl_err.to_string().contains("ERR_RATE_LIMITED"));

    // node-b is unaffected
    let b_ok = dispatch_tool(
        &state,
        "shell_exec",
        json!({ "node_id": "node-b", "mode": "sync", "command": "echo b_ok" }),
    )
    .await;
    assert!(b_ok.is_ok());

    shutdown.cancel();
}

#[tokio::test]
async fn e2e_admin_and_node_token_isolation_and_spoof_rejection() {
    use omni_hub::state::{AuthConfig, NodeAuth};
    use std::collections::HashMap;

    let mut node_tokens = HashMap::new();
    node_tokens.insert("win-1".into(), "tok-win-1".into());
    let auth = AuthConfig {
        admin_token: "admin-secret".into(),
        node_token: Some("shared-node-secret".into()),
        node_tokens,
    };

    // Strict separation checks
    assert!(auth.verify_admin("admin-secret"));
    assert!(!auth.verify_admin("shared-node-secret"));
    assert!(!auth.verify_admin("tok-win-1"));

    assert_eq!(auth.authorize_node("admin-secret"), None);
    assert_eq!(
        auth.authorize_node("shared-node-secret"),
        Some(NodeAuth::SharedNode)
    );
    assert_eq!(
        auth.authorize_node("tok-win-1"),
        Some(NodeAuth::ExactNode("win-1".into()))
    );

    // Live router check: node token rejected on /api/nodes; exact node token cannot spoof node_id
    let policy = PolicyEngine::default_strict().unwrap();
    let audit = AuditStore::in_memory().unwrap();
    let state = HubState::new_with_auth(auth, policy, audit);
    let app = build_router(state.clone(), None);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // Attempt to connect /ws/node as "win-2" using token bound to "win-1"
    let shutdown = CancellationToken::new();
    let spoof_cfg = NodeConfig {
        node_id: "win-2".into(),
        name: "Spoofer".into(),
        hub_url: format!("ws://{}/ws/node", addr),
        token: "tok-win-1".into(),
        tags: vec!["spoof".into()],
        gui_tcp_addr: None,
        gui_pipe_path: None,
        heartbeat_interval_ms: 500,
    };
    let s1 = shutdown.clone();
    tokio::spawn(async move {
        let _ = run_node_loop(spoof_cfg, s1).await;
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        state.list_nodes(Some("spoof"), true).await.is_empty(),
        "Spoofed node_id must never register"
    );

    // Now connect with matching node_id "win-1" -> succeeds
    let valid_cfg = NodeConfig {
        node_id: "win-1".into(),
        name: "ValidWin1".into(),
        hub_url: format!("ws://{}/ws/node", addr),
        token: "tok-win-1".into(),
        tags: vec!["valid".into()],
        gui_tcp_addr: None,
        gui_pipe_path: None,
        heartbeat_interval_ms: 500,
    };
    let s2 = shutdown.clone();
    tokio::spawn(async move {
        let _ = run_node_loop(valid_cfg, s2).await;
    });
    for _ in 0..40 {
        if !state.list_nodes(Some("valid"), true).await.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(state.list_nodes(Some("valid"), true).await.len(), 1);

    // Verify /api/nodes HTTP rejects node token (401) and accepts admin token (200)
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    async fn http_get_status(addr: std::net::SocketAddr, path: &str, token: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET {} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n",
            path,
            addr.port(),
            token
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = String::new();
        stream.read_to_string(&mut buf).await.unwrap();
        buf.lines().next().unwrap_or("").to_string()
    }
    assert!(http_get_status(addr, "/api/nodes", "tok-win-1")
        .await
        .contains("401"));
    assert!(http_get_status(addr, "/api/nodes", "shared-node-secret")
        .await
        .contains("401"));
    assert!(http_get_status(addr, "/api/nodes", "admin-secret")
        .await
        .contains("200"));

    shutdown.cancel();
}
