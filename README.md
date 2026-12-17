# omni-remote-mcp

AI-First、非抢占式的多机远程控制平面（Rust Hub/Node + Python `omni-desktop-mcp` 桥接 + React 19 状态灯监视面板）。

## 核心特性

- **极简 5 工具 MCP 面**：`node_list`、`desktop_observe`、`desktop_act`、`shell_exec`、`file_transfer`（自动 SHA-256 校验）。
- **实时状态灯监视面板**：绿（空闲）/ 蓝（AI 接管中）/ 黄（待人工审批）/ 橙（人工锁定）/ 红空心（能力降级）/ 灰（离线），配合 SQLite 全链路审计时间线。
- **双端纵深安全护栏**：Hub 侧 L0–L3 策略分级 + Fail-Closed 60 秒 HITL 弹窗 + 3 次 L3 违规自动熔断；Node 侧不可被远程覆盖的硬护栏；`locked` 状态仅允许人工通过面板解锁，禁止任何 MCP 工具自解。
- **无缝复用 `omni-desktop-mcp`**：Windows 节点通过 `adapters/windows-gui-bridge/bridge.py` 挂载现有后台非抢占桌面引擎，Linux 无头服务器仅需单二进制 `omni-node`。

## 快速启动

### 1. 构建后端与前端面板

```bash
cargo build --workspace
cd apps/dashboard && pnpm install && pnpm build
```

### 2. 启动本地中枢 Hub（兼面板服务）

```bash
cargo run -p omni-hub -- --bind 127.0.0.1:7890 --token dev-token --policy configs/policy.example.toml --dashboard-dist apps/dashboard/dist
```

如需以 stdio MCP 模式接入 Claude Code / Antigravity / Cursor，追加 `--mcp-stdio` 参数即可。打开浏览器访问 `http://127.0.0.1:7890` 查看实时状态灯监视面板。

### 3. 在被控电脑启动 Node

- **Linux 无头服务器 / 算力机**：
  ```bash
  omni-node --node-id lab-linux-gpu --name "实验室算力机" --hub-url ws://<Hub-Tailscale-IP>:7890/ws/node --token dev-token --tags lab,server,gpu
  ```
- **Windows 桌面主机（配合 `omni-desktop-mcp`）**：
  ```powershell
  python adapters/windows-gui-bridge/bridge.py --tcp 127.0.0.1:17891
  omni-node --node-id dorm-win-main --name "寝室主力机" --hub-url ws://<Hub-Tailscale-IP>:7890/ws/node --token dev-token --tags dorm,windows --gui-tcp 127.0.0.1:17891
  ```

## 测试与验证

```bash
cargo test --workspace
cargo clippy --workspace --all-targets
python -m unittest discover -s adapters/windows-gui-bridge -v
cd apps/dashboard && pnpm build
```
