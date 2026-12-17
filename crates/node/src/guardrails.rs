use regex::Regex;
use std::sync::OnceLock;

/// Non-overridable local hard guardrails on the controlled node.
pub fn check_local_shell_guardrail(cmd: &str) -> Result<(), String> {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let regs = PATTERNS.get_or_init(|| {
        [
            r"(?i)(^|\s)rm\s+-[a-z]*r[a-z]*f\s+(/|~|\$HOME|\*)",
            r"(?i)(^|\s)(mkfs|fdisk|diskpart|format\s+[a-z]:)",
            r"(?i)(^|\s)(shutdown|reboot|poweroff|halt)(\s|$)",
            r"(?i)(curl|wget)[^|]*\|\s*(sh|bash|zsh|pwsh|powershell)",
            r"(?i)(authorized_keys|/etc/sudoers|id_rsa|id_ed25519)",
        ]
        .iter()
        .map(|p| Regex::new(p).unwrap())
        .collect()
    });
    for re in regs {
        if re.is_match(cmd) {
            return Err(format!(
                "ERR_LOCAL_GUARDRAIL: command blocked by local node safety rule ({})",
                re.as_str()
            ));
        }
    }
    Ok(())
}

pub fn check_local_file_guardrail(path: &str) -> Result<(), String> {
    let norm = path.replace('\\', "/").to_lowercase();
    let blocked = [
        "/.ssh/",
        "/.aws/",
        "/.gnupg/",
        "/etc/shadow",
        "/etc/sudoers",
        "c:/windows/system32/",
        "login data",
    ];
    for b in blocked {
        if norm.contains(b) || norm.ends_with("/.env") {
            return Err(format!("ERR_LOCAL_GUARDRAIL: path blocked locally ({})", b));
        }
    }
    Ok(())
}

pub fn check_local_gui_guardrail(window_title: &str) -> Result<(), String> {
    let lower = window_title.to_lowercase();
    for proc_name in [
        "omni-node.exe",
        "omni-hub.exe",
        "antigravity.exe",
        "1password",
        "keepass",
        "bitwarden",
    ] {
        if lower.contains(proc_name) {
            return Err(format!(
                "ERR_LOCAL_GUARDRAIL: protected process/window blocked locally ({})",
                proc_name
            ));
        }
    }
    Ok(())
}
