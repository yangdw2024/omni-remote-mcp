use crate::audit::AuditStore;
use crate::policy::PolicyEngine;
use anyhow::{anyhow, Result};
use omni_proto::{
    ActiveTask, AuditRecord, CapabilitiesReady, Envelope, HitlAction, HitlDecision, HitlRequest,
    KillSwitch, LightStatus, NodeHeartbeat, NodeHello, NodeMetrics, NodeSnapshot, RiskLevel,
    RpcRequest, RpcResponse,
};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc, oneshot, RwLock};

pub struct ConnectedNode {
    pub snapshot: NodeSnapshot,
    pub tx: mpsc::UnboundedSender<Envelope>,
    pub write_timestamps: VecDeque<Instant>,
    pub strike_timestamps: VecDeque<Instant>,
    pub locked: bool,
}

pub struct PendingHitl {
    pub req: HitlRequest,
    pub tx: oneshot::Sender<HitlDecision>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeAuth {
    SharedNode,
    ExactNode(String),
}

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub admin_token: String,
    pub node_token: Option<String>,
    pub node_tokens: HashMap<String, String>,
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl AuthConfig {
    pub fn single_legacy_token(token: String) -> Self {
        Self {
            admin_token: token.clone(),
            node_token: Some(token),
            node_tokens: HashMap::new(),
        }
    }

    pub fn verify_admin(&self, presented: &str) -> bool {
        !self.admin_token.is_empty() && constant_time_eq(presented, &self.admin_token)
    }

    pub fn authorize_node(&self, presented: &str) -> Option<NodeAuth> {
        if presented.is_empty() {
            return None;
        }
        for (node_id, expected) in &self.node_tokens {
            if !expected.is_empty() && constant_time_eq(presented, expected) {
                return Some(NodeAuth::ExactNode(node_id.clone()));
            }
        }
        if let Some(ref shared) = self.node_token {
            if !shared.is_empty() && constant_time_eq(presented, shared) {
                return Some(NodeAuth::SharedNode);
            }
        }
        None
    }
}

#[derive(Clone)]
pub struct HubState {
    pub auth: Arc<AuthConfig>,
    pub policy: Arc<PolicyEngine>,
    pub audit: Arc<AuditStore>,
    pub nodes: Arc<RwLock<HashMap<String, ConnectedNode>>>,
    pub pending_rpcs: Arc<RwLock<HashMap<String, oneshot::Sender<RpcResponse>>>>,
    pub pending_hitl: Arc<RwLock<HashMap<String, PendingHitl>>>,
    pub dashboard_tx: broadcast::Sender<Value>,
}

impl HubState {
    pub fn new(token: String, policy: PolicyEngine, audit: AuditStore) -> Self {
        Self::new_with_auth(AuthConfig::single_legacy_token(token), policy, audit)
    }

    pub fn new_with_auth(auth: AuthConfig, policy: PolicyEngine, audit: AuditStore) -> Self {
        let (dashboard_tx, _) = broadcast::channel(256);
        Self {
            auth: Arc::new(auth),
            policy: Arc::new(policy),
            audit: Arc::new(audit),
            nodes: Arc::new(RwLock::new(HashMap::new())),
            pending_rpcs: Arc::new(RwLock::new(HashMap::new())),
            pending_hitl: Arc::new(RwLock::new(HashMap::new())),
            dashboard_tx,
        }
    }

    pub fn broadcast_event(&self, event_type: &str, data: Value) {
        let _ = self.dashboard_tx.send(json!({
            "event": event_type,
            "ts": chrono::Utc::now().timestamp_millis(),
            "data": data,
        }));
    }

    pub async fn register_node(
        &self,
        node_id: String,
        hello: NodeHello,
        tx: mpsc::UnboundedSender<Envelope>,
    ) {
        let now = chrono::Utc::now().timestamp_millis();
        let caps = CapabilitiesReady {
            gui: hello.capabilities.iter().any(|c| c == "gui"),
            shell: hello.capabilities.iter().any(|c| c == "shell"),
            file: hello.capabilities.iter().any(|c| c == "file"),
            gpu: hello.capabilities.iter().any(|c| c == "gpu"),
        };
        let snapshot = NodeSnapshot {
            node_id: node_id.clone(),
            name: hello.name,
            tags: hello.tags,
            os: hello.os,
            arch: hello.arch,
            capabilities: hello.capabilities,
            gui_engine: hello.gui_engine,
            light_status: LightStatus::Idle,
            status_reason: Some("Connected".into()),
            rtt_ms: 0,
            capabilities_ready: caps,
            gui_health: None,
            metrics: NodeMetrics::default(),
            active_task: None,
            last_seen_ms: now,
            l3_strikes: 0,
        };
        let mut guard = self.nodes.write().await;
        let prev_locked = guard.get(&node_id).map(|n| n.locked).unwrap_or(false);
        let mut snap = snapshot;
        if prev_locked {
            snap.light_status = LightStatus::Locked;
            snap.status_reason = Some("Locked before reconnect".into());
        }
        guard.insert(
            node_id.clone(),
            ConnectedNode {
                snapshot: snap.clone(),
                tx,
                write_timestamps: VecDeque::new(),
                strike_timestamps: VecDeque::new(),
                locked: prev_locked,
            },
        );
        drop(guard);
        self.broadcast_event(
            "node_update",
            serde_json::to_value(&snap).unwrap_or_default(),
        );
    }

    pub async fn update_heartbeat(&self, node_id: &str, hb: NodeHeartbeat) {
        let now = chrono::Utc::now().timestamp_millis();
        let mut guard = self.nodes.write().await;
        if let Some(node) = guard.get_mut(node_id) {
            node.snapshot.last_seen_ms = now;
            node.snapshot.rtt_ms = hb.rtt_ms;
            node.snapshot.capabilities_ready = hb.capabilities_ready;
            node.snapshot.gui_health = hb.gui_health;
            node.snapshot.metrics = hb.metrics;
            node.snapshot.active_task = hb.active_task;
            if hb.light_status == LightStatus::Locked {
                node.locked = true;
            }
            node.snapshot.light_status = if node.locked {
                LightStatus::Locked
            } else {
                hb.light_status
            };
            node.snapshot.status_reason = hb.status_reason;
            let snap = node.snapshot.clone();
            drop(guard);
            self.broadcast_event(
                "node_update",
                serde_json::to_value(&snap).unwrap_or_default(),
            );
        }
    }

    pub async fn mark_offline(&self, node_id: &str) {
        let mut guard = self.nodes.write().await;
        if let Some(node) = guard.get_mut(node_id) {
            node.snapshot.light_status = LightStatus::Offline;
            node.snapshot.status_reason = Some("Disconnected".into());
            node.snapshot.active_task = None;
            let snap = node.snapshot.clone();
            drop(guard);
            self.broadcast_event(
                "node_update",
                serde_json::to_value(&snap).unwrap_or_default(),
            );
        }
    }

    pub async fn list_nodes(&self, tag: Option<&str>, only_online: bool) -> Vec<NodeSnapshot> {
        let guard = self.nodes.read().await;
        guard
            .values()
            .map(|n| n.snapshot.clone())
            .filter(|s| {
                if only_online && s.light_status == LightStatus::Offline {
                    return false;
                }
                if let Some(t) = tag {
                    return s.tags.iter().any(|x| x.eq_ignore_ascii_case(t));
                }
                true
            })
            .collect()
    }

    pub async fn kill_switch(&self, target_node: Option<&str>, reason: String) -> Vec<String> {
        let mut affected = Vec::new();
        let mut guard = self.nodes.write().await;
        for (nid, node) in guard.iter_mut() {
            if let Some(target) = target_node {
                if nid != target {
                    continue;
                }
            }
            node.locked = true;
            node.snapshot.light_status = LightStatus::Locked;
            node.snapshot.status_reason = Some(reason.clone());
            node.snapshot.active_task = None;
            let env = Envelope::new(
                "hub.kill_switch",
                nid.clone(),
                serde_json::to_value(KillSwitch {
                    reason: reason.clone(),
                    lock_node: true,
                })
                .unwrap_or_default(),
            );
            let _ = node.tx.send(env);
            affected.push(nid.clone());
            self.broadcast_event(
                "node_update",
                serde_json::to_value(&node.snapshot).unwrap_or_default(),
            );
        }
        drop(guard);

        // Deny all pending HITL items for affected nodes
        let mut hitl_guard = self.pending_hitl.write().await;
        let to_cancel: Vec<String> = hitl_guard
            .iter()
            .filter(|(_, p)| affected.contains(&p.req.node_id))
            .map(|(k, _)| k.clone())
            .collect();
        for k in to_cancel {
            if let Some(p) = hitl_guard.remove(&k) {
                let _ = p.tx.send(HitlDecision {
                    hitl_id: k,
                    action: HitlAction::DenyAndLock,
                    reason: Some("Cancelled by Kill Switch".into()),
                });
            }
        }
        affected
    }

    pub async fn unlock_node(&self, node_id: &str) -> Result<NodeSnapshot> {
        let mut guard = self.nodes.write().await;
        let node = guard
            .get_mut(node_id)
            .ok_or_else(|| anyhow!("Node not found: {}", node_id))?;
        node.locked = false;
        node.strike_timestamps.clear();
        node.snapshot.l3_strikes = 0;
        if node.snapshot.light_status == LightStatus::Locked {
            node.snapshot.light_status = LightStatus::Idle;
            node.snapshot.status_reason = Some("Unlocked by operator".into());
        }
        let env = Envelope::new(
            "hub.unlock",
            node_id,
            json!({ "reason": "operator_unlock" }),
        );
        let _ = node.tx.send(env);
        let snap = node.snapshot.clone();
        drop(guard);
        self.broadcast_event(
            "node_update",
            serde_json::to_value(&snap).unwrap_or_default(),
        );
        Ok(snap)
    }

    pub async fn resolve_hitl(&self, decision: HitlDecision) -> Result<()> {
        let mut guard = self.pending_hitl.write().await;
        let pending = guard
            .remove(&decision.hitl_id)
            .ok_or_else(|| anyhow!("HITL request not found or expired"))?;
        drop(guard);
        let node_id = pending.req.node_id.clone();
        let action = decision.action;
        let _ = pending.tx.send(decision);
        if action == HitlAction::DenyAndLock {
            self.kill_switch(Some(&node_id), "Denied and locked during HITL".into())
                .await;
        }
        self.broadcast_event(
            "hitl_resolved",
            json!({ "node_id": node_id, "action": action }),
        );
        Ok(())
    }

    pub async fn list_pending_hitl(&self) -> Vec<HitlRequest> {
        let guard = self.pending_hitl.read().await;
        guard.values().map(|p| p.req.clone()).collect()
    }

    pub async fn complete_rpc(&self, req_id: &str, resp: RpcResponse) {
        let mut guard = self.pending_rpcs.write().await;
        if let Some(tx) = guard.remove(req_id) {
            let _ = tx.send(resp);
        }
    }

    pub async fn execute_node_rpc(
        &self,
        node_id: &str,
        tool: &str,
        params: Value,
        summary: &str,
        timeout_ms: u64,
    ) -> Result<Value> {
        let start = Instant::now();
        let params_json = serde_json::to_string(&params).unwrap_or_default();
        let decision = self.policy.evaluate(node_id, tool, &params);

        // 1. Check node existence & locked state
        {
            let mut guard = self.nodes.write().await;
            let node = guard
                .get_mut(node_id)
                .ok_or_else(|| anyhow!("ERR_NODE_NOT_FOUND: {}", node_id))?;
            if node.snapshot.light_status == LightStatus::Offline {
                return Err(anyhow!("ERR_NODE_OFFLINE: {}", node_id));
            }
            if node.locked && decision.risk != RiskLevel::L0Read {
                let rec = self.audit.record(
                    node_id,
                    tool,
                    decision.risk,
                    summary,
                    &params_json,
                    "blocked_locked",
                    start.elapsed().as_millis() as i64,
                    "ERR_NODE_LOCKED",
                )?;
                self.broadcast_audit(&rec);
                return Err(anyhow!(
                    "ERR_NODE_LOCKED: node '{}' is locked by operator or kill switch",
                    node_id
                ));
            }
            // Rate limit on writes
            if decision.risk >= RiskLevel::L1Write {
                let now = Instant::now();
                while let Some(&front) = node.write_timestamps.front() {
                    if now.duration_since(front) > Duration::from_secs(60) {
                        node.write_timestamps.pop_front();
                    } else {
                        break;
                    }
                }
                if node.write_timestamps.len() as u32
                    >= self.policy.config.defaults.max_write_ops_per_min
                {
                    let rec = self.audit.record(
                        node_id,
                        tool,
                        decision.risk,
                        summary,
                        &params_json,
                        "rate_limited",
                        start.elapsed().as_millis() as i64,
                        "ERR_RATE_LIMITED",
                    )?;
                    self.broadcast_audit(&rec);
                    return Err(anyhow!("ERR_RATE_LIMITED: exceeded max_write_ops_per_min"));
                }
                node.write_timestamps.push_back(now);
            }
        }

        // 2. Handle L3 Deny + 3-strike auto-lock
        if decision.risk == RiskLevel::L3Deny {
            let mut should_lock = false;
            {
                let mut guard = self.nodes.write().await;
                if let Some(node) = guard.get_mut(node_id) {
                    let now = Instant::now();
                    while let Some(&front) = node.strike_timestamps.front() {
                        if now.duration_since(front) > Duration::from_secs(10) {
                            node.strike_timestamps.pop_front();
                        } else {
                            break;
                        }
                    }
                    node.strike_timestamps.push_back(now);
                    node.snapshot.l3_strikes = node.strike_timestamps.len() as u32;
                    if node.snapshot.l3_strikes
                        >= self.policy.config.defaults.auto_lock_on_l3_strikes
                    {
                        should_lock = true;
                    }
                }
            }
            let rec = self.audit.record(
                node_id,
                tool,
                RiskLevel::L3Deny,
                summary,
                &params_json,
                "denied",
                start.elapsed().as_millis() as i64,
                &format!("Blocked by policy: {}", decision.matched_rule),
            )?;
            self.broadcast_audit(&rec);
            if should_lock {
                self.kill_switch(
                    Some(node_id),
                    format!(
                        "Auto-locked after {} L3 violations",
                        self.policy.config.defaults.auto_lock_on_l3_strikes
                    ),
                )
                .await;
            }
            return Err(anyhow!("ERR_POLICY_DENY: {}", decision.matched_rule));
        }

        // 3. Handle L2 HITL (Fail-Closed)
        let req_id = uuid::Uuid::new_v4().to_string();
        if decision.risk == RiskLevel::L2Hitl {
            let timeout_sec = self.policy.config.defaults.hitl_timeout_sec;
            let now_ms = chrono::Utc::now().timestamp_millis();
            let hitl_id = uuid::Uuid::new_v4().to_string();
            let hitl_req = HitlRequest {
                hitl_id: hitl_id.clone(),
                req_id: req_id.clone(),
                node_id: node_id.into(),
                tool: tool.into(),
                risk_level: RiskLevel::L2Hitl,
                matched_rule: decision.matched_rule.clone(),
                summary: summary.into(),
                params: params.clone(),
                created_at: now_ms,
                expires_at: now_ms + (timeout_sec as i64) * 1000,
            };
            let (htx, hrx) = oneshot::channel();
            {
                let mut hguard = self.pending_hitl.write().await;
                hguard.insert(
                    hitl_id.clone(),
                    PendingHitl {
                        req: hitl_req.clone(),
                        tx: htx,
                    },
                );
            }
            self.set_node_light(
                node_id,
                LightStatus::WaitingHitl,
                Some(decision.matched_rule.clone()),
                None,
            )
            .await;
            self.broadcast_event(
                "hitl_pending",
                serde_json::to_value(&hitl_req).unwrap_or_default(),
            );

            let hitl_result = tokio::time::timeout(Duration::from_secs(timeout_sec), hrx).await;
            match hitl_result {
                Ok(Ok(dec)) if dec.action == HitlAction::Approve => {}
                Ok(Ok(dec)) => {
                    self.pending_hitl.write().await.remove(&hitl_id);
                    if dec.action != HitlAction::DenyAndLock {
                        self.set_node_light(
                            node_id,
                            LightStatus::Idle,
                            Some("HITL denied".into()),
                            None,
                        )
                        .await;
                    }
                    let rec = self.audit.record(
                        node_id,
                        tool,
                        RiskLevel::L2Hitl,
                        summary,
                        &params_json,
                        "hitl_denied",
                        start.elapsed().as_millis() as i64,
                        dec.reason.as_deref().unwrap_or("Denied by operator"),
                    )?;
                    self.broadcast_audit(&rec);
                    return Err(anyhow!("ERR_HITL_DENIED: operator rejected action"));
                }
                _ => {
                    self.pending_hitl.write().await.remove(&hitl_id);
                    self.set_node_light(
                        node_id,
                        LightStatus::Idle,
                        Some("HITL timeout".into()),
                        None,
                    )
                    .await;
                    let rec = self.audit.record(
                        node_id,
                        tool,
                        RiskLevel::L2Hitl,
                        summary,
                        &params_json,
                        "hitl_timeout",
                        start.elapsed().as_millis() as i64,
                        "Fail-closed timeout",
                    )?;
                    self.broadcast_audit(&rec);
                    return Err(anyhow!(
                        "ERR_HITL_TIMEOUT: approval timed out (fail-closed)"
                    ));
                }
            }
        }

        // 4. Dispatch RPC to Node
        let (rtx, rrx) = oneshot::channel();
        self.pending_rpcs.write().await.insert(req_id.clone(), rtx);

        let active = ActiveTask {
            req_id: req_id.clone(),
            tool: tool.into(),
            summary: summary.into(),
            started_at: chrono::Utc::now().timestamp_millis(),
        };
        self.set_node_light(
            node_id,
            LightStatus::AiActive,
            Some(summary.into()),
            Some(active),
        )
        .await;

        let env = Envelope::with_id(
            req_id.clone(),
            "hub.rpc_req",
            node_id,
            serde_json::to_value(RpcRequest {
                method: tool.into(),
                params,
                timeout_ms,
            })?,
        );
        {
            let guard = self.nodes.read().await;
            let node = guard
                .get(node_id)
                .ok_or_else(|| anyhow!("ERR_NODE_NOT_FOUND: {}", node_id))?;
            node.tx
                .send(env)
                .map_err(|_| anyhow!("ERR_NODE_SEND_FAILED"))?;
        }

        let rpc_res = tokio::time::timeout(Duration::from_millis(timeout_ms + 2000), rrx).await;
        self.pending_rpcs.write().await.remove(&req_id);
        self.set_node_light(node_id, LightStatus::Idle, Some("Idle".into()), None)
            .await;

        match rpc_res {
            Ok(Ok(resp)) if resp.ok => {
                let val = resp.result.unwrap_or_else(|| json!({}));
                let res_summary = truncate(&val.to_string(), 240);
                let rec = self.audit.record(
                    node_id,
                    tool,
                    decision.risk,
                    summary,
                    &params_json,
                    "ok",
                    start.elapsed().as_millis() as i64,
                    &res_summary,
                )?;
                self.broadcast_audit(&rec);
                Ok(val)
            }
            Ok(Ok(resp)) => {
                let err = resp.error.unwrap_or_else(|| "Unknown node error".into());
                let rec = self.audit.record(
                    node_id,
                    tool,
                    decision.risk,
                    summary,
                    &params_json,
                    "error",
                    start.elapsed().as_millis() as i64,
                    &err,
                )?;
                self.broadcast_audit(&rec);
                Err(anyhow!("{}", err))
            }
            _ => {
                let rec = self.audit.record(
                    node_id,
                    tool,
                    decision.risk,
                    summary,
                    &params_json,
                    "timeout",
                    start.elapsed().as_millis() as i64,
                    "RPC timed out",
                )?;
                self.broadcast_audit(&rec);
                Err(anyhow!("ERR_RPC_TIMEOUT"))
            }
        }
    }

    async fn set_node_light(
        &self,
        node_id: &str,
        status: LightStatus,
        reason: Option<String>,
        active_task: Option<ActiveTask>,
    ) {
        let mut guard = self.nodes.write().await;
        if let Some(node) = guard.get_mut(node_id) {
            if !node.locked {
                node.snapshot.light_status = status;
                node.snapshot.status_reason = reason;
                node.snapshot.active_task = active_task;
                let snap = node.snapshot.clone();
                drop(guard);
                self.broadcast_event(
                    "node_update",
                    serde_json::to_value(&snap).unwrap_or_default(),
                );
            }
        }
    }

    fn broadcast_audit(&self, rec: &AuditRecord) {
        self.broadcast_event("audit_new", serde_json::to_value(rec).unwrap_or_default());
    }
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        format!("{}...", s.chars().take(max_chars).collect::<String>())
    }
}
