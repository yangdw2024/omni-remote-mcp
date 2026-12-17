use crate::guardrails::{
    check_local_file_guardrail, check_local_gui_guardrail, check_local_shell_guardrail,
};
use anyhow::{anyhow, Result};
use base64::Engine;
use omni_proto::{GpuMetrics, NodeMetrics, ShellExecInput, ShellMode};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use sysinfo::System;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

pub struct BgJob {
    pub command: String,
    pub child: Option<Child>,
    pub stdout: Arc<Mutex<String>>,
    pub stderr: Arc<Mutex<String>>,
    pub exit_code: Arc<Mutex<Option<i32>>>,
    pub finished: Arc<Mutex<bool>>,
}

#[derive(Default)]
pub struct NodeExecutor {
    pub bg_jobs: Arc<Mutex<HashMap<String, BgJob>>>,
    pub gui_tcp_addr: Option<String>,
    pub gui_pipe_path: Option<String>,
}

impl NodeExecutor {
    pub fn new(gui_tcp_addr: Option<String>, gui_pipe_path: Option<String>) -> Self {
        Self {
            bg_jobs: Arc::new(Mutex::new(HashMap::new())),
            gui_tcp_addr,
            gui_pipe_path,
        }
    }

    pub async fn kill_all_bg_jobs(&self) {
        let mut guard = self.bg_jobs.lock().await;
        for job in guard.values_mut() {
            if let Some(ref mut child) = job.child {
                let _ = child.kill().await;
            }
            *job.finished.lock().await = true;
        }
        guard.clear();
    }

    pub async fn execute_shell(&self, params: Value, cancel: CancellationToken) -> Result<Value> {
        let input: ShellExecInput = serde_json::from_value(params)?;
        match input.mode {
            ShellMode::Sync => {
                let cmd = input
                    .command
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing command for sync shell_exec"))?;
                check_local_shell_guardrail(cmd).map_err(|e| anyhow!(e))?;
                let mut command = build_shell_command(cmd, input.cwd.as_deref());
                command.stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = command.spawn()?;
                let stdout_pipe = child.stdout.take();
                let stderr_pipe = child.stderr.take();

                let out_task = tokio::spawn(async move {
                    let mut buf = String::new();
                    if let Some(mut s) = stdout_pipe {
                        let _ = tokio::io::AsyncReadExt::read_to_string(&mut s, &mut buf).await;
                    }
                    buf
                });
                let err_task = tokio::spawn(async move {
                    let mut buf = String::new();
                    if let Some(mut s) = stderr_pipe {
                        let _ = tokio::io::AsyncReadExt::read_to_string(&mut s, &mut buf).await;
                    }
                    buf
                });

                let status = tokio::select! {
                    _ = cancel.cancelled() => {
                        let _ = child.kill().await;
                        return Err(anyhow!("ERR_CANCELLED_BY_KILL_SWITCH"));
                    }
                    res = tokio::time::timeout(std::time::Duration::from_secs(input.timeout_sec.clamp(1, 300)), child.wait()) => {
                        match res {
                            Ok(Ok(st)) => st,
                            Ok(Err(e)) => return Err(anyhow!(e)),
                            Err(_) => {
                                let _ = child.kill().await;
                                return Err(anyhow!("ERR_SHELL_TIMEOUT"));
                            }
                        }
                    }
                };
                let stdout = out_task.await.unwrap_or_default();
                let stderr = err_task.await.unwrap_or_default();
                Ok(json!({
                    "exit_code": status.code().unwrap_or(-1),
                    "stdout": stdout,
                    "stderr": stderr
                }))
            }
            ShellMode::StartBg => {
                let cmd = input
                    .command
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing command for start_bg"))?;
                check_local_shell_guardrail(cmd).map_err(|e| anyhow!(e))?;
                let mut command = build_shell_command(cmd, input.cwd.as_deref());
                command.stdout(Stdio::piped()).stderr(Stdio::piped());
                let mut child = command.spawn()?;
                let job_id = format!("job_{}", &uuid::Uuid::new_v4().to_string()[..8]);
                let stdout_arc = Arc::new(Mutex::new(String::new()));
                let stderr_arc = Arc::new(Mutex::new(String::new()));
                let exit_arc = Arc::new(Mutex::new(None));
                let fin_arc = Arc::new(Mutex::new(false));

                if let Some(mut s) = child.stdout.take() {
                    let out = stdout_arc.clone();
                    tokio::spawn(async move {
                        let mut buf = String::new();
                        let _ = tokio::io::AsyncReadExt::read_to_string(&mut s, &mut buf).await;
                        *out.lock().await = buf;
                    });
                }
                if let Some(mut s) = child.stderr.take() {
                    let err = stderr_arc.clone();
                    tokio::spawn(async move {
                        let mut buf = String::new();
                        let _ = tokio::io::AsyncReadExt::read_to_string(&mut s, &mut buf).await;
                        *err.lock().await = buf;
                    });
                }

                self.bg_jobs.lock().await.insert(
                    job_id.clone(),
                    BgJob {
                        command: cmd.to_string(),
                        child: Some(child),
                        stdout: stdout_arc,
                        stderr: stderr_arc,
                        exit_code: exit_arc,
                        finished: fin_arc,
                    },
                );
                Ok(json!({ "job_id": job_id, "status": "running" }))
            }
            ShellMode::PollBg => {
                let job_id = input
                    .job_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing job_id for poll_bg"))?;
                let mut guard = self.bg_jobs.lock().await;
                let job = guard
                    .get_mut(job_id)
                    .ok_or_else(|| anyhow!("ERR_JOB_NOT_FOUND: {}", job_id))?;
                if let Some(ref mut child) = job.child {
                    if let Ok(Some(st)) = child.try_wait() {
                        *job.exit_code.lock().await = st.code();
                        *job.finished.lock().await = true;
                        job.child = None;
                    }
                }
                let finished = *job.finished.lock().await;
                let code = *job.exit_code.lock().await;
                let stdout = job.stdout.lock().await.clone();
                let stderr = job.stderr.lock().await.clone();
                Ok(json!({
                    "job_id": job_id,
                    "command": job.command,
                    "finished": finished,
                    "exit_code": code,
                    "stdout": stdout,
                    "stderr": stderr
                }))
            }
            ShellMode::KillBg => {
                let job_id = input
                    .job_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("Missing job_id for kill_bg"))?;
                let mut guard = self.bg_jobs.lock().await;
                let mut job = guard
                    .remove(job_id)
                    .ok_or_else(|| anyhow!("ERR_JOB_NOT_FOUND: {}", job_id))?;
                if let Some(ref mut child) = job.child {
                    let _ = child.kill().await;
                }
                Ok(json!({ "job_id": job_id, "killed": true }))
            }
        }
    }

    pub async fn execute_file_read(&self, params: Value) -> Result<Value> {
        let path = params
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing path"))?;
        check_local_file_guardrail(path).map_err(|e| anyhow!(e))?;
        let max_bytes = params
            .get("max_bytes")
            .and_then(|v| v.as_u64())
            .unwrap_or(512 * 1024 * 1024);
        let bytes = tokio::fs::read(path).await?;
        if bytes.len() as u64 > max_bytes {
            return Err(anyhow!("ERR_FILE_TOO_LARGE"));
        }
        let sha = hex::encode(Sha256::digest(&bytes));
        let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
        Ok(json!({
            "size_bytes": bytes.len(),
            "sha256": sha,
            "data_b64": b64
        }))
    }

    pub async fn execute_file_write(&self, params: Value) -> Result<Value> {
        let path_str = params
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing path"))?;
        check_local_file_guardrail(path_str).map_err(|e| anyhow!(e))?;
        let overwrite = params
            .get("overwrite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let path = Path::new(path_str);
        if path.exists() && !overwrite {
            return Err(anyhow!("ERR_FILE_EXISTS"));
        }
        let b64 = params
            .get("data_b64")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("Missing data_b64"))?;
        let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
        let actual_sha = hex::encode(Sha256::digest(&bytes));
        if let Some(expected) = params.get("expected_sha256").and_then(|v| v.as_str()) {
            if actual_sha != expected {
                return Err(anyhow!("ERR_SHA256_MISMATCH"));
            }
        }
        if let Some(parent) = path.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        tokio::fs::write(path, &bytes).await?;
        Ok(json!({
            "ok": true,
            "path": path_str,
            "size_bytes": bytes.len(),
            "sha256": actual_sha
        }))
    }

    pub async fn forward_gui(&self, method: &str, params: Value) -> Result<Value> {
        if let Some(title) = params
            .get("target")
            .and_then(|t| t.get("window_title"))
            .and_then(|v| v.as_str())
            .or_else(|| params.get("window_title").and_then(|v| v.as_str()))
        {
            check_local_gui_guardrail(title).map_err(|e| anyhow!(e))?;
        }
        let req_line = json!({ "method": method, "params": params }).to_string();
        if let Some(ref addr) = self.gui_tcp_addr {
            let mut stream = TcpStream::connect(addr).await?;
            stream
                .write_all(format!("{}\n", req_line).as_bytes())
                .await?;
            stream.flush().await?;
            let mut reader = BufReader::new(stream);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await?;
            let resp: Value = serde_json::from_str(resp_line.trim())?;
            if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Ok(resp.get("result").cloned().unwrap_or_else(|| json!({})));
            }
            let err = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("GUI bridge error");
            return Err(anyhow!("{}", err));
        }
        #[cfg(windows)]
        if let Some(ref pipe_name) = self.gui_pipe_path {
            use tokio::net::windows::named_pipe::ClientOptions;
            let mut client = ClientOptions::new().open(pipe_name)?;
            client
                .write_all(format!("{}\n", req_line).as_bytes())
                .await?;
            client.flush().await?;
            let mut reader = BufReader::new(client);
            let mut resp_line = String::new();
            reader.read_line(&mut resp_line).await?;
            let resp: Value = serde_json::from_str(resp_line.trim())?;
            if resp.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
                return Ok(resp.get("result").cloned().unwrap_or_else(|| json!({})));
            }
            let err = resp
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("GUI pipe bridge error");
            return Err(anyhow!("{}", err));
        }
        Err(anyhow!(
            "ERR_GUI_UNAVAILABLE: no windows-gui-bridge configured on this node"
        ))
    }

    pub async fn send_gui_abort(&self) {
        let _ = self.forward_gui("abort", json!({})).await;
    }
}

fn build_shell_command(cmd: &str, cwd: Option<&str>) -> Command {
    #[cfg(windows)]
    let mut command = {
        let mut c = Command::new("powershell");
        c.args(["-NoProfile", "-Command", cmd]);
        c
    };
    #[cfg(not(windows))]
    let mut command = {
        let mut c = Command::new("sh");
        c.args(["-c", cmd]);
        c
    };
    if let Some(dir) = cwd {
        command.current_dir(dir);
    }
    command
}

pub fn collect_metrics() -> NodeMetrics {
    let mut sys = System::new_all();
    sys.refresh_cpu_all();
    sys.refresh_memory();
    let cpu_pct = sys.global_cpu_usage();
    let mem_used_gb = sys.used_memory() as f32 / (1024.0 * 1024.0 * 1024.0);
    let mem_total_gb = sys.total_memory() as f32 / (1024.0 * 1024.0 * 1024.0);
    let gpu = collect_nvidia_gpu();
    NodeMetrics {
        cpu_pct: (cpu_pct * 10.0).round() / 10.0,
        mem_used_gb: (mem_used_gb * 10.0).round() / 10.0,
        mem_total_gb: (mem_total_gb * 10.0).round() / 10.0,
        gpu,
    }
}

fn collect_nvidia_gpu() -> Vec<GpuMetrics> {
    let output = std::process::Command::new("nvidia-smi")
        .args([
            "--query-gpu=name,utilization.gpu,memory.used,memory.total",
            "--format=csv,noheader,nounits",
        ])
        .output();
    let Ok(out) = output else {
        return vec![];
    };
    if !out.status.success() {
        return vec![];
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if parts.len() < 4 {
                return None;
            }
            Some(GpuMetrics {
                name: parts[0].to_string(),
                util_pct: parts[1].parse().unwrap_or(0.0),
                vram_used_gb: (parts[2].parse::<f32>().unwrap_or(0.0) / 1024.0 * 10.0).round()
                    / 10.0,
                vram_total_gb: (parts[3].parse::<f32>().unwrap_or(0.0) / 1024.0 * 10.0).round()
                    / 10.0,
            })
        })
        .collect()
}
