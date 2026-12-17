use schemars::{schema_for, JsonSchema};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct NodeListInput {
    pub tag: Option<String>,
    #[serde(default = "default_true")]
    pub only_online: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ObserveMode {
    UiaDiff,
    UiaFull,
    Ocr,
    Screenshot,
    Hybrid,
}

fn default_observe_mode() -> ObserveMode {
    ObserveMode::UiaDiff
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DesktopObserveInput {
    pub node_id: String,
    #[serde(default = "default_observe_mode")]
    pub mode: ObserveMode,
    pub window_title: Option<String>,
    pub roi: Option<[i32; 4]>,
    #[serde(default)]
    pub include_image: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DesktopAction {
    Click,
    DoubleClick,
    RightClick,
    Type,
    Hotkey,
    Scroll,
    FocusWindow,
    Macro,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct ActionTarget {
    pub element_id: Option<String>,
    pub x: Option<i32>,
    pub y: Option<i32>,
    pub window_title: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct DesktopActInput {
    pub node_id: String,
    pub action: DesktopAction,
    pub target: Option<ActionTarget>,
    pub text: Option<String>,
    #[serde(default = "default_true")]
    pub background_only: bool,
    #[serde(default = "default_settle_ms")]
    pub wait_settle_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShellMode {
    Sync,
    StartBg,
    PollBg,
    KillBg,
}

fn default_shell_mode() -> ShellMode {
    ShellMode::Sync
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct ShellExecInput {
    pub node_id: String,
    #[serde(default = "default_shell_mode")]
    pub mode: ShellMode,
    pub command: Option<String>,
    pub cwd: Option<String>,
    pub job_id: Option<String>,
    #[serde(default = "default_timeout_sec")]
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FileTransferInput {
    pub src_node: String,
    pub src_path: String,
    pub dst_node: String,
    pub dst_path: String,
    #[serde(default)]
    pub overwrite: bool,
}

fn default_true() -> bool {
    true
}
fn default_settle_ms() -> u64 {
    300
}
fn default_timeout_sec() -> u64 {
    30
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolDef {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

pub fn mcp_tool_definitions() -> Vec<McpToolDef> {
    vec![
        McpToolDef {
            name: "node_list".into(),
            description:
                "列出所有已注册的远程设备、当前状态灯、可用能力（gui/shell/file/gpu）与硬件负载。"
                    .into(),
            input_schema: serde_json::to_value(schema_for!(NodeListInput)).unwrap(),
        },
        McpToolDef {
            name: "desktop_observe".into(),
            description: "感知指定节点的桌面状态，优先本地 UIA 增量 diff 与离线 OCR。".into(),
            input_schema: serde_json::to_value(schema_for!(DesktopObserveInput)).unwrap(),
        },
        McpToolDef {
            name: "desktop_act".into(),
            description: "在指定节点执行 GUI 操作，默认非抢占后台模式。".into(),
            input_schema: serde_json::to_value(schema_for!(DesktopActInput)).unwrap(),
        },
        McpToolDef {
            name: "shell_exec".into(),
            description: "在指定节点执行受控终端命令，支持同步短命令与后台长任务轮询。".into(),
            input_schema: serde_json::to_value(schema_for!(ShellExecInput)).unwrap(),
        },
        McpToolDef {
            name: "file_transfer".into(),
            description: "在任意两个节点或本机之间流式传输文件并自动校验 SHA-256。".into(),
            input_schema: serde_json::to_value(schema_for!(FileTransferInput)).unwrap(),
        },
    ]
}
