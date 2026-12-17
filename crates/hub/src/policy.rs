use anyhow::Result;
use globset::{Glob, GlobSet, GlobSetBuilder};
use omni_proto::RiskLevel;
use regex::Regex;
use serde::Deserialize;
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Deserialize)]
pub struct PolicyConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub shell: ShellPolicyConfig,
    #[serde(default)]
    pub gui: GuiPolicyConfig,
    #[serde(default)]
    pub file: FilePolicyConfig,
    #[serde(default)]
    pub node_overrides: HashMap<String, NodeOverrideConfig>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize)]
pub struct DefaultsConfig {
    #[serde(default = "default_hitl_timeout")]
    pub hitl_timeout_sec: u64,
    #[serde(default = "default_rate_limit")]
    pub max_write_ops_per_min: u32,
    #[serde(default = "default_strikes")]
    pub auto_lock_on_l3_strikes: u32,
    #[serde(default = "default_true")]
    pub enforce_background_only: bool,
}

fn default_hitl_timeout() -> u64 {
    60
}
fn default_rate_limit() -> u32 {
    45
}
fn default_strikes() -> u32 {
    3
}
fn default_true() -> bool {
    true
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            hitl_timeout_sec: 60,
            max_write_ops_per_min: 45,
            auto_lock_on_l3_strikes: 3,
            enforce_background_only: true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ShellPolicyConfig {
    #[serde(default)]
    pub deny_patterns: Vec<String>,
    #[serde(default)]
    pub hitl_patterns: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct GuiPolicyConfig {
    #[serde(default)]
    pub protected_processes: Vec<String>,
    #[serde(default)]
    pub sensitive_window_titles: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FilePolicyConfig {
    #[serde(default)]
    pub deny_paths: Vec<String>,
    #[serde(default = "default_max_mb")]
    pub max_single_file_mb: u64,
}

fn default_max_mb() -> u64 {
    512
}

impl Default for FilePolicyConfig {
    fn default() -> Self {
        Self {
            deny_paths: vec![],
            max_single_file_mb: 512,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NodeOverrideConfig {
    #[serde(default)]
    pub allowed_workdirs: Vec<String>,
    #[serde(default)]
    pub require_hitl_outside_workdirs: bool,
    #[serde(default)]
    pub read_only_mode: bool,
}

#[derive(Debug, Clone)]
pub struct PolicyDecision {
    pub risk: RiskLevel,
    pub matched_rule: String,
}

pub struct PolicyEngine {
    pub config: PolicyConfig,
    shell_deny: Vec<(String, Regex)>,
    shell_hitl: Vec<(String, Regex)>,
    file_deny: GlobSet,
}

fn normalize_path_for_prefix(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    if let Some(rest) = s.strip_prefix("//?/") {
        s = rest.to_string();
    }
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    // Windows drive-letter paths (e.g. C:/foo) compare case-insensitively.
    if s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':' {
        s.make_ascii_lowercase();
    }
    s
}

pub fn path_is_within_dir(path: &str, allowed_dir: &str) -> bool {
    let norm_path = normalize_path_for_prefix(path);
    let norm_dir = normalize_path_for_prefix(allowed_dir);
    if norm_dir.is_empty() {
        return false;
    }
    if norm_path == norm_dir {
        return true;
    }
    if norm_dir == "/" {
        return norm_path.starts_with('/');
    }
    norm_path
        .strip_prefix(&norm_dir)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

impl PolicyEngine {
    pub fn from_file(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        let config: PolicyConfig = toml::from_str(&text)?;
        Self::new(config)
    }

    pub fn default_strict() -> Result<Self> {
        let config = PolicyConfig {
            version: 1,
            defaults: DefaultsConfig::default(),
            shell: ShellPolicyConfig {
                deny_patterns: vec![
                    r"(^|\s)rm\s+-[a-z]*r[a-z]*f\s+(/|~|\$HOME|\*)".into(),
                    r"(^|\s)(mkfs|fdisk|diskpart|format\s+[a-z]:)".into(),
                    r"(^|\s)(shutdown|reboot|poweroff|halt)(\s|$)".into(),
                    r"(curl|wget)[^|]*\|\s*(sh|bash|zsh|pwsh|powershell)".into(),
                    r"(authorized_keys|/etc/sudoers|id_rsa|id_ed25519)".into(),
                ],
                hitl_patterns: vec![
                    r"(^|\s)(rm|del|erase|Remove-Item)\s+".into(),
                    r"(^|\s)(kill|pkill|taskkill|Stop-Process)\s+".into(),
                    r"(^|\s)git\s+push\s+.*(--force|-f)".into(),
                ],
            },
            gui: GuiPolicyConfig {
                protected_processes: vec![
                    "omni-node.exe".into(),
                    "omni-hub.exe".into(),
                    "antigravity.exe".into(),
                    "1password.exe".into(),
                    "keepass.exe".into(),
                    "bitwarden.exe".into(),
                ],
                sensitive_window_titles: vec![
                    "密码".into(),
                    "Password".into(),
                    "Keychain".into(),
                    "Bitwarden".into(),
                    "1Password".into(),
                    "支付宝".into(),
                    "微信支付".into(),
                    "网银".into(),
                    "付款".into(),
                ],
            },
            file: FilePolicyConfig {
                deny_paths: vec![
                    "**/.ssh/**".into(),
                    "**/.aws/**".into(),
                    "**/.gnupg/**".into(),
                    "**/.env".into(),
                    "/etc/shadow".into(),
                ],
                max_single_file_mb: 512,
            },
            node_overrides: HashMap::new(),
        };
        Self::new(config)
    }

    pub fn new(config: PolicyConfig) -> Result<Self> {
        let mut shell_deny = Vec::new();
        for pat in &config.shell.deny_patterns {
            shell_deny.push((pat.clone(), Regex::new(&format!("(?i){}", pat))?));
        }
        let mut shell_hitl = Vec::new();
        for pat in &config.shell.hitl_patterns {
            shell_hitl.push((pat.clone(), Regex::new(&format!("(?i){}", pat))?));
        }
        let mut gb = GlobSetBuilder::new();
        for g in &config.file.deny_paths {
            gb.add(Glob::new(g)?);
        }
        let file_deny = gb.build()?;
        Ok(Self {
            config,
            shell_deny,
            shell_hitl,
            file_deny,
        })
    }

    pub fn evaluate(&self, node_id: &str, tool: &str, params: &Value) -> PolicyDecision {
        let node_ov = self.config.node_overrides.get(node_id);
        match tool {
            "node_list" => PolicyDecision {
                risk: RiskLevel::L0Read,
                matched_rule: "builtin.read".into(),
            },
            "desktop_observe" => {
                if let Some(title) = params.get("window_title").and_then(|v| v.as_str()) {
                    if let Some(s) = self.match_sensitive_window(title) {
                        return PolicyDecision {
                            risk: RiskLevel::L2Hitl,
                            matched_rule: format!("gui.sensitive_window: {}", s),
                        };
                    }
                }
                PolicyDecision {
                    risk: RiskLevel::L0Read,
                    matched_rule: "gui.observe".into(),
                }
            }
            "desktop_act" => {
                if node_ov.map(|o| o.read_only_mode).unwrap_or(false) {
                    return PolicyDecision {
                        risk: RiskLevel::L3Deny,
                        matched_rule: "node.read_only_mode".into(),
                    };
                }
                let title = params
                    .get("target")
                    .and_then(|t| t.get("window_title"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let lower_title = title.to_lowercase();
                for proc_name in &self.config.gui.protected_processes {
                    if lower_title.contains(&proc_name.to_lowercase()) {
                        return PolicyDecision {
                            risk: RiskLevel::L3Deny,
                            matched_rule: format!("gui.protected_process: {}", proc_name),
                        };
                    }
                }
                if let Some(s) = self.match_sensitive_window(title) {
                    return PolicyDecision {
                        risk: RiskLevel::L2Hitl,
                        matched_rule: format!("gui.sensitive_window: {}", s),
                    };
                }
                let bg_only = params
                    .get("background_only")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                if self.config.defaults.enforce_background_only && !bg_only {
                    return PolicyDecision {
                        risk: RiskLevel::L2Hitl,
                        matched_rule: "defaults.enforce_background_only".into(),
                    };
                }
                PolicyDecision {
                    risk: RiskLevel::L1Write,
                    matched_rule: "gui.act".into(),
                }
            }
            "shell_exec" => {
                let mode = params
                    .get("mode")
                    .and_then(|v| v.as_str())
                    .unwrap_or("sync");
                if mode == "poll_bg" {
                    return PolicyDecision {
                        risk: RiskLevel::L0Read,
                        matched_rule: "shell.poll".into(),
                    };
                }
                if node_ov.map(|o| o.read_only_mode).unwrap_or(false) {
                    return PolicyDecision {
                        risk: RiskLevel::L3Deny,
                        matched_rule: "node.read_only_mode".into(),
                    };
                }
                let cmd = params.get("command").and_then(|v| v.as_str()).unwrap_or("");
                for (pat, re) in &self.shell_deny {
                    if re.is_match(cmd) {
                        return PolicyDecision {
                            risk: RiskLevel::L3Deny,
                            matched_rule: format!("shell.deny_patterns: {}", pat),
                        };
                    }
                }
                for (pat, re) in &self.shell_hitl {
                    if re.is_match(cmd) {
                        return PolicyDecision {
                            risk: RiskLevel::L2Hitl,
                            matched_rule: format!("shell.hitl_patterns: {}", pat),
                        };
                    }
                }
                if let Some(ov) = node_ov {
                    if ov.require_hitl_outside_workdirs && !ov.allowed_workdirs.is_empty() {
                        let cwd = params.get("cwd").and_then(|v| v.as_str()).unwrap_or("");
                        let in_allowed = ov
                            .allowed_workdirs
                            .iter()
                            .any(|w| path_is_within_dir(cwd, w));
                        if !in_allowed {
                            return PolicyDecision {
                                risk: RiskLevel::L2Hitl,
                                matched_rule: "node_override.outside_workdirs".into(),
                            };
                        }
                    }
                }
                PolicyDecision {
                    risk: RiskLevel::L1Write,
                    matched_rule: "shell.exec".into(),
                }
            }
            "file_read" => {
                if let Some(fp) = params.get("path").and_then(|v| v.as_str()) {
                    let norm = fp.replace('\\', "/");
                    if self.file_deny.is_match(&norm) {
                        return PolicyDecision {
                            risk: RiskLevel::L3Deny,
                            matched_rule: format!("file.deny_paths: {}", norm),
                        };
                    }
                    if let Some(ov) = node_ov {
                        if ov.require_hitl_outside_workdirs
                            && !ov.allowed_workdirs.is_empty()
                            && !ov
                                .allowed_workdirs
                                .iter()
                                .any(|w| path_is_within_dir(fp, w))
                        {
                            return PolicyDecision {
                                risk: RiskLevel::L2Hitl,
                                matched_rule: "node_override.outside_workdirs".into(),
                            };
                        }
                    }
                }
                PolicyDecision {
                    risk: RiskLevel::L0Read,
                    matched_rule: "file.read".into(),
                }
            }
            "file_write" => {
                if node_ov.map(|o| o.read_only_mode).unwrap_or(false) {
                    return PolicyDecision {
                        risk: RiskLevel::L3Deny,
                        matched_rule: "node.read_only_mode".into(),
                    };
                }
                if let Some(fp) = params.get("path").and_then(|v| v.as_str()) {
                    let norm = fp.replace('\\', "/");
                    if self.file_deny.is_match(&norm) {
                        return PolicyDecision {
                            risk: RiskLevel::L3Deny,
                            matched_rule: format!("file.deny_paths: {}", norm),
                        };
                    }
                    if let Some(ov) = node_ov {
                        if ov.require_hitl_outside_workdirs
                            && !ov.allowed_workdirs.is_empty()
                            && !ov
                                .allowed_workdirs
                                .iter()
                                .any(|w| path_is_within_dir(fp, w))
                        {
                            return PolicyDecision {
                                risk: RiskLevel::L2Hitl,
                                matched_rule: "node_override.outside_workdirs".into(),
                            };
                        }
                    }
                }
                PolicyDecision {
                    risk: RiskLevel::L1Write,
                    matched_rule: "file.write".into(),
                }
            }
            "file_transfer" => {
                for key in ["src_path", "dst_path"] {
                    if let Some(p) = params.get(key).and_then(|v| v.as_str()) {
                        let norm = p.replace('\\', "/");
                        if self.file_deny.is_match(&norm) {
                            return PolicyDecision {
                                risk: RiskLevel::L3Deny,
                                matched_rule: format!("file.deny_paths: {}", norm),
                            };
                        }
                    }
                }
                if let Some(ov) = node_ov {
                    if ov.require_hitl_outside_workdirs && !ov.allowed_workdirs.is_empty() {
                        for key in ["src_path", "dst_path"] {
                            if let Some(p) = params.get(key).and_then(|v| v.as_str()) {
                                if !ov
                                    .allowed_workdirs
                                    .iter()
                                    .any(|w| path_is_within_dir(p, w))
                                {
                                    return PolicyDecision {
                                        risk: RiskLevel::L2Hitl,
                                        matched_rule: format!(
                                            "node_override.outside_workdirs: {}",
                                            key
                                        ),
                                    };
                                }
                            }
                        }
                    }
                }
                PolicyDecision {
                    risk: RiskLevel::L1Write,
                    matched_rule: "file.transfer".into(),
                }
            }
            _ => PolicyDecision {
                risk: RiskLevel::L3Deny,
                matched_rule: "unknown_tool".into(),
            },
        }
    }

    fn match_sensitive_window(&self, title: &str) -> Option<&str> {
        let lower = title.to_lowercase();
        for s in &self.config.gui.sensitive_window_titles {
            if lower.contains(&s.to_lowercase()) {
                return Some(s.as_str());
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn policy_with_workdirs() -> PolicyEngine {
        let mut engine = PolicyEngine::default_strict().unwrap();
        engine.config.node_overrides.insert(
            "lab-linux-gpu".into(),
            NodeOverrideConfig {
                allowed_workdirs: vec!["/data/work".into()],
                require_hitl_outside_workdirs: true,
                read_only_mode: false,
            },
        );
        engine.config.node_overrides.insert(
            "win-dev".into(),
            NodeOverrideConfig {
                allowed_workdirs: vec![r"Z:\sandbox\projects".into()],
                require_hitl_outside_workdirs: true,
                read_only_mode: false,
            },
        );
        engine
    }

    #[test]
    fn path_containment_prevents_prefix_confusion_and_normalizes_windows() {
        assert!(path_is_within_dir("/data/work", "/data/work"));
        assert!(path_is_within_dir("/data/work/sub/a.log", "/data/work/"));
        assert!(!path_is_within_dir("/data/work_evil/a.log", "/data/work"));
        assert!(path_is_within_dir(
            r"\\?\z:\sandbox\projects\omni\Cargo.toml",
            r"Z:\sandbox\projects"
        ));
        assert!(!path_is_within_dir(
            r"Z:\sandbox\projects2\secret.txt",
            r"Z:\sandbox\projects"
        ));
    }

    #[test]
    fn enforce_background_only_upgrades_foreground_act_to_hitl() {
        let mut engine = PolicyEngine::default_strict().unwrap();
        let bg = engine.evaluate(
            "win-dev",
            "desktop_act",
            &json!({ "action": "click", "background_only": true }),
        );
        assert_eq!(bg.risk, RiskLevel::L1Write);

        let fg = engine.evaluate(
            "win-dev",
            "desktop_act",
            &json!({ "action": "click", "background_only": false }),
        );
        assert_eq!(fg.risk, RiskLevel::L2Hitl);
        assert_eq!(fg.matched_rule, "defaults.enforce_background_only");

        engine.config.defaults.enforce_background_only = false;
        let fg_allowed = engine.evaluate(
            "win-dev",
            "desktop_act",
            &json!({ "action": "click", "background_only": false }),
        );
        assert_eq!(fg_allowed.risk, RiskLevel::L1Write);
    }

    #[test]
    fn allowed_workdirs_enforced_for_shell_and_file_transfer() {
        let engine = policy_with_workdirs();

        let shell_ok = engine.evaluate(
            "lab-linux-gpu",
            "shell_exec",
            &json!({ "command": "ls", "cwd": "/data/work/run1" }),
        );
        assert_eq!(shell_ok.risk, RiskLevel::L1Write);

        let shell_evil = engine.evaluate(
            "lab-linux-gpu",
            "shell_exec",
            &json!({ "command": "ls", "cwd": "/data/work_evil" }),
        );
        assert_eq!(shell_evil.risk, RiskLevel::L2Hitl);

        let xfer_ok = engine.evaluate(
            "lab-linux-gpu",
            "file_transfer",
            &json!({ "src_path": "/data/work/in.txt", "dst_path": "/data/work/out.txt" }),
        );
        assert_eq!(xfer_ok.risk, RiskLevel::L1Write);

        let xfer_out = engine.evaluate(
            "lab-linux-gpu",
            "file_transfer",
            &json!({ "src_path": "/data/work/in.txt", "dst_path": "/tmp/escape.txt" }),
        );
        assert_eq!(xfer_out.risk, RiskLevel::L2Hitl);

        let read_out = engine.evaluate(
            "win-dev",
            "file_read",
            &json!({ "path": r"Z:\other\notes.txt" }),
        );
        assert_eq!(read_out.risk, RiskLevel::L2Hitl);
    }
}
