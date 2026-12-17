use crate::state::HubState;
use anyhow::{anyhow, Result};
use base64::Engine;
use omni_proto::{
    mcp_tool_definitions, DesktopActInput, DesktopObserveInput, FileTransferInput, NodeListInput,
    RiskLevel, ShellExecInput,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

pub async fn handle_mcp_jsonrpc(state: &HubState, req: Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");

    let result: Result<Value> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": { "listChanged": true } },
            "serverInfo": { "name": "omni-remote-hub", "version": env!("CARGO_PKG_VERSION") }
        })),
        "notifications/initialized" => return Value::Null,
        "tools/list" => Ok(json!({ "tools": mcp_tool_definitions() })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match dispatch_tool(state, tool_name, args).await {
                Ok(val) => Ok(json!({
                    "content": [{ "type": "text", "text": serde_json::to_string_pretty(&val).unwrap_or_default() }],
                    "isError": false
                })),
                Err(e) => Ok(json!({
                    "content": [{ "type": "text", "text": e.to_string() }],
                    "isError": true
                })),
            }
        }
        _ => Err(anyhow!("Method not found: {}", method)),
    };

    match result {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": e.to_string() }
        }),
    }
}

pub async fn dispatch_tool(state: &HubState, name: &str, args: Value) -> Result<Value> {
    match name {
        "node_list" => {
            let input: NodeListInput = serde_json::from_value(args)?;
            let nodes = state
                .list_nodes(input.tag.as_deref(), input.only_online)
                .await;
            Ok(json!({ "nodes": nodes, "count": nodes.len() }))
        }
        "desktop_observe" => {
            let input: DesktopObserveInput = serde_json::from_value(args.clone())?;
            let summary = format!(
                "desktop_observe({:?}, win={:?})",
                input.mode, input.window_title
            );
            state
                .execute_node_rpc(&input.node_id, "desktop_observe", args, &summary, 20_000)
                .await
        }
        "desktop_act" => {
            let input: DesktopActInput = serde_json::from_value(args.clone())?;
            let summary = format!(
                "desktop_act({:?}, bg={})",
                input.action, input.background_only
            );
            state
                .execute_node_rpc(&input.node_id, "desktop_act", args, &summary, 20_000)
                .await
        }
        "shell_exec" => {
            let input: ShellExecInput = serde_json::from_value(args.clone())?;
            let cmd_preview = input.command.as_deref().unwrap_or("");
            let summary = format!("shell_exec({:?}): {}", input.mode, cmd_preview);
            let timeout_ms = input.timeout_sec.clamp(1, 300) * 1000;
            state
                .execute_node_rpc(&input.node_id, "shell_exec", args, &summary, timeout_ms)
                .await
        }
        "file_transfer" => {
            let input: FileTransferInput = serde_json::from_value(args.clone())?;
            handle_file_transfer(state, input, args).await
        }
        _ => Err(anyhow!("Unknown MCP tool: {}", name)),
    }
}

async fn handle_file_transfer(
    state: &HubState,
    input: FileTransferInput,
    raw_args: Value,
) -> Result<Value> {
    // Evaluate policy on both endpoints first
    let decision = state
        .policy
        .evaluate(&input.dst_node, "file_transfer", &raw_args);
    if decision.risk == RiskLevel::L3Deny {
        let _ = state.audit.record(
            &input.dst_node,
            "file_transfer",
            RiskLevel::L3Deny,
            &format!("{} -> {}", input.src_path, input.dst_path),
            &raw_args.to_string(),
            "denied",
            0,
            &decision.matched_rule,
        );
        return Err(anyhow!("ERR_POLICY_DENY: {}", decision.matched_rule));
    }

    // 1. Read source bytes + sha256
    let (data_b64, src_sha256, size_bytes) = if input.src_node == "local" {
        let bytes = tokio::fs::read(&input.src_path).await?;
        let max_bytes = state.policy.config.file.max_single_file_mb * 1024 * 1024;
        if bytes.len() as u64 > max_bytes {
            return Err(anyhow!("ERR_FILE_TOO_LARGE"));
        }
        let sha = hex::encode(Sha256::digest(&bytes));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        (b64, sha, bytes.len() as u64)
    } else {
        let res = state
            .execute_node_rpc(
                &input.src_node,
                "file_read",
                json!({
                    "path": input.src_path,
                    "max_bytes": state.policy.config.file.max_single_file_mb * 1024 * 1024
                }),
                &format!("file_read({})", input.src_path),
                60_000,
            )
            .await?;
        let b64 = res
            .get("data_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing data_b64 from source node"))?
            .to_string();
        let sha = res
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing sha256 from source node"))?
            .to_string();
        let sz = res.get("size_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
        (b64, sha, sz)
    };

    // 2. Write to destination & verify sha256
    if input.dst_node == "local" {
        let dst = std::path::Path::new(&input.dst_path);
        if dst.exists() && !input.overwrite {
            return Err(anyhow!("ERR_FILE_EXISTS: set overwrite=true to replace"));
        }
        if let Some(parent) = dst.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(&data_b64)?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if actual_sha != src_sha256 {
            return Err(anyhow!("ERR_SHA256_MISMATCH"));
        }
        tokio::fs::write(dst, &bytes).await?;
        Ok(json!({
            "ok": true,
            "src_node": input.src_node,
            "dst_node": input.dst_node,
            "size_bytes": size_bytes,
            "sha256": actual_sha
        }))
    } else {
        let res = state
            .execute_node_rpc(
                &input.dst_node,
                "file_write",
                json!({
                    "path": input.dst_path,
                    "data_b64": data_b64,
                    "expected_sha256": src_sha256,
                    "overwrite": input.overwrite
                }),
                &format!("file_write({})", input.dst_path),
                60_000,
            )
            .await?;
        Ok(json!({
            "ok": true,
            "src_node": input.src_node,
            "dst_node": input.dst_node,
            "size_bytes": size_bytes,
            "sha256": src_sha256,
            "dst_result": res
        }))
    }
}

pub async fn run_stdio_mcp(state: HubState) -> Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = tokio::io::BufReader::new(stdin).lines();

    let mut event_rx = state.dashboard_tx.subscribe();
    let mut last_notify = tokio::time::Instant::now();

    loop {
        tokio::select! {
            line_res = reader.next_line() => {
                let line = match line_res {
                    Ok(Some(l)) => l,
                    Ok(None) => break,
                    Err(_) => break,
                };
                if line.trim().is_empty() {
                    continue;
                }

                let req: Value = match serde_json::from_str(&line) {
                    Ok(v) => v,
                    Err(e) => {
                        let err = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}});
                        let _ = stdout.write_all(format!("{}\n", err).as_bytes()).await;
                        let _ = stdout.flush().await;
                        continue;
                    }
                };

                let resp = handle_mcp_jsonrpc(&state, req).await;
                if !resp.is_null() {
                    let _ = stdout.write_all(format!("{}\n", resp).as_bytes()).await;
                    let _ = stdout.flush().await;
                }
            }

            event_res = event_rx.recv() => {
                if let Ok(event_val) = event_res {
                    if let Some(event_type) = event_val.get("event").and_then(|v| v.as_str()) {
                        if event_type == "node_update" && last_notify.elapsed().as_secs() > 2 {
                            let notification = json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/tools/list_changed"
                            });
                            if stdout.write_all(format!("{}\n", notification).as_bytes()).await.is_ok() {
                                let _ = stdout.flush().await;
                                last_notify = tokio::time::Instant::now();
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
