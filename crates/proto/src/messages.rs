use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROTOCOL_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LightStatus {
    Idle,
    AiActive,
    WaitingHitl,
    Locked,
    Degraded,
    Offline,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    L0Read,
    L1Write,
    L2Hitl,
    L3Deny,
}

impl RiskLevel {
    pub fn as_badge(&self) -> &'static str {
        match self {
            RiskLevel::L0Read => "L0",
            RiskLevel::L1Write => "L1",
            RiskLevel::L2Hitl => "L2",
            RiskLevel::L3Deny => "L3",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u32,
    #[serde(rename = "type")]
    pub msg_type: String,
    pub id: String,
    pub node_id: String,
    pub ts: i64,
    pub payload: Value,
}

impl Envelope {
    pub fn new(msg_type: impl Into<String>, node_id: impl Into<String>, payload: Value) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            msg_type: msg_type.into(),
            id: uuid::Uuid::new_v4().to_string(),
            node_id: node_id.into(),
            ts: chrono::Utc::now().timestamp_millis(),
            payload,
        }
    }

    pub fn with_id(
        id: impl Into<String>,
        msg_type: impl Into<String>,
        node_id: impl Into<String>,
        payload: Value,
    ) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            msg_type: msg_type.into(),
            id: id.into(),
            node_id: node_id.into(),
            ts: chrono::Utc::now().timestamp_millis(),
            payload,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NodeHello {
    pub name: String,
    pub tags: Vec<String>,
    pub os: String,
    pub arch: String,
    pub agent_version: String,
    pub capabilities: Vec<String>,
    pub gui_engine: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HubWelcome {
    pub heartbeat_interval_ms: u64,
    pub server_version: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct CapabilitiesReady {
    pub gui: bool,
    pub shell: bool,
    pub file: bool,
    pub gpu: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct GuiHealth {
    pub session_id: u32,
    pub screen_locked: bool,
    pub display_count: u32,
    pub capture_backend: Option<String>,
    pub named_pipe_connected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct GpuMetrics {
    pub name: String,
    pub util_pct: f32,
    pub vram_used_gb: f32,
    pub vram_total_gb: f32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct NodeMetrics {
    pub cpu_pct: f32,
    pub mem_used_gb: f32,
    pub mem_total_gb: f32,
    pub gpu: Vec<GpuMetrics>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ActiveTask {
    pub req_id: String,
    pub tool: String,
    pub summary: String,
    pub started_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NodeHeartbeat {
    pub light_status: LightStatus,
    pub status_reason: Option<String>,
    pub rtt_ms: u64,
    pub capabilities_ready: CapabilitiesReady,
    pub gui_health: Option<GuiHealth>,
    pub metrics: NodeMetrics,
    pub active_task: Option<ActiveTask>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    pub method: String,
    pub params: Value,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub ok: bool,
    pub result: Option<Value>,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlRequest {
    pub hitl_id: String,
    pub req_id: String,
    pub node_id: String,
    pub tool: String,
    pub risk_level: RiskLevel,
    pub matched_rule: String,
    pub summary: String,
    pub params: Value,
    pub created_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HitlAction {
    Approve,
    Deny,
    DenyAndLock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlDecision {
    pub hitl_id: String,
    pub action: HitlAction,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KillSwitch {
    pub reason: String,
    pub lock_node: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub node_id: String,
    pub name: String,
    pub tags: Vec<String>,
    pub os: String,
    pub arch: String,
    pub capabilities: Vec<String>,
    pub gui_engine: Option<String>,
    pub light_status: LightStatus,
    pub status_reason: Option<String>,
    pub rtt_ms: u64,
    pub capabilities_ready: CapabilitiesReady,
    pub gui_health: Option<GuiHealth>,
    pub metrics: NodeMetrics,
    pub active_task: Option<ActiveTask>,
    pub last_seen_ms: i64,
    pub l3_strikes: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    pub id: i64,
    pub ts: i64,
    pub node_id: String,
    pub tool: String,
    pub risk_level: RiskLevel,
    pub summary: String,
    pub params_json: String,
    pub status: String,
    pub latency_ms: i64,
    pub result_summary: String,
}
