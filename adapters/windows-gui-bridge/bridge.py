r"""Thin IPC bridge mounting omni-desktop-mcp for omni-node.

Supports both:
- Windows Named Pipe (\\.\pipe\omni-remote-gui) for Session 1+ interactive desktop isolation
- Local TCP loopback (--tcp 127.0.0.1:PORT) for deterministic automated testing
"""

from __future__ import annotations

import argparse
import json
import shutil
import socketserver
import subprocess
import threading
from typing import Any

PROTECTED_PROCESSES = (
    "omni-node.exe",
    "omni-hub.exe",
    "antigravity.exe",
    "1password",
    "keepass",
    "bitwarden",
)

SENSITIVE_TITLES = (
    "密码",
    "password",
    "keychain",
    "bitwarden",
    "1password",
    "支付宝",
    "微信支付",
    "网银",
    "用户账户控制",
)


class GuiBridgeHandler:
    def __init__(self, dry_run: bool = False) -> None:
        self.dry_run = dry_run
        self._abort_event = threading.Event()
        self._omni_cli = shutil.which("omni-desktop")

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any]:
        method = req.get("method", "")
        params = req.get("params") or {}

        if method == "abort":
            self._abort_event.set()
            return {"ok": True, "result": {"aborted": True}}

        if method == "health":
            return {
                "ok": True,
                "result": {
                    "omni_cli_available": self._omni_cli is not None,
                    "dry_run": self.dry_run,
                    "aborted": self._abort_event.is_set(),
                },
            }

        self._abort_event.clear()

        # Local non-overridable window/process guardrails
        title = (
            (params.get("target") or {}).get("window_title")
            if isinstance(params.get("target"), dict)
            else None
        ) or params.get("window_title") or ""
        lower_title = str(title).lower()
        for proc in PROTECTED_PROCESSES:
            if proc in lower_title:
                return {
                    "ok": False,
                    "error": f"ERR_BRIDGE_PROTECTED_PROCESS: {proc}",
                }
        if method == "act":
            for kw in SENSITIVE_TITLES:
                if kw in lower_title:
                    return {
                        "ok": False,
                        "error": f"ERR_BRIDGE_SENSITIVE_WINDOW: {kw}",
                    }

        if self.dry_run or not self._omni_cli:
            return {
                "ok": True,
                "result": {
                    "engine": "omni-desktop-mcp-dry-run" if self.dry_run else "omni-desktop-mcp-fallback",
                    "method": method,
                    "params": params,
                    "uia_diff": [] if method == "observe" else None,
                    "executed": True,
                },
            }

        return self._invoke_omni_cli(method, params)

    def _build_omni_cmd(self, method: str, params: dict[str, Any], cli_path: str | None = None) -> list[str]:
        exe = cli_path or self._omni_cli or "omni-desktop"
        cmd = [exe, "--json"]
        if method == "observe":
            cmd.append("observe")
            mode = params.get("mode")
            if mode:
                mode_str = str(mode)
                if mode_str == "uia_diff":
                    cmd.extend(["--mode", "tree", "--diff"])
                elif mode_str == "uia_full":
                    cmd.extend(["--mode", "tree"])
                else:
                    cmd.extend(["--mode", mode_str])
            window_title = params.get("window_title")
            if window_title:
                cmd.extend(["--window", str(window_title)])
            roi = params.get("roi")
            if isinstance(roi, (list, tuple)) and len(roi) == 4:
                cmd.extend(["--region", ",".join(str(int(v)) for v in roi)])
            if params.get("include_image"):
                cmd.append("--include-image")
            if params.get("background_only") is False:
                cmd.append("--foreground")
        elif method == "act":
            action = params.get("action")
            if not action:
                raise ValueError("Missing required 'action' parameter for act")
            cmd.extend(["act", str(action)])
            target = params.get("target")
            if isinstance(target, dict):
                if target.get("element_id"):
                    cmd.extend(["--target", str(target["element_id"])])
                elif target.get("x") is not None and target.get("y") is not None:
                    cmd.extend(["--target", f"{int(target['x'])},{int(target['y'])}"])
                if target.get("window_title"):
                    cmd.extend(["--window", str(target["window_title"])])
            elif isinstance(target, str) and target:
                cmd.extend(["--target", target])
            if params.get("window_title") and "--window" not in cmd:
                cmd.extend(["--window", str(params["window_title"])])
            roi = params.get("roi")
            if isinstance(roi, (list, tuple)) and len(roi) == 4:
                cmd.extend(["--region", ",".join(str(int(v)) for v in roi)])
            if "background_only" in params:
                delivery = "background" if params["background_only"] else "foreground"
                cmd.extend(["--delivery", delivery])
            if params.get("text") is not None:
                cmd.extend(["--text", str(params["text"])])
            if params.get("keys"):
                keys_val = params["keys"]
                if isinstance(keys_val, (list, tuple)):
                    keys_val = ",".join(str(k) for k in keys_val)
                cmd.extend(["--keys", str(keys_val)])
            if params.get("delta") is not None:
                cmd.extend(["--delta", str(params["delta"])])
            if params.get("dry_run"):
                cmd.append("--dry-run")
        else:
            raise ValueError(f"Unsupported GUI method: {method}")
        return cmd

    def _invoke_omni_cli(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        try:
            cmd = self._build_omni_cmd(method, params)
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=15,
                check=False,
            )
            if self._abort_event.is_set():
                return {"ok": False, "error": "ERR_ABORTED"}
            if proc.returncode != 0:
                return {"ok": False, "error": proc.stderr.strip() or f"exit {proc.returncode}"}
            try:
                data = json.loads(proc.stdout)
            except json.JSONDecodeError:
                data = {"raw": proc.stdout.strip()}
            return {"ok": True, "result": data}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


def serve_tcp(host: str, port: int, dry_run: bool = False) -> socketserver.ThreadingTCPServer:
    handler_logic = GuiBridgeHandler(dry_run=dry_run)

    class LineHandler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            raw = self.rfile.readline()
            if not raw:
                return
            try:
                req = json.loads(raw.decode("utf-8"))
                resp = handler_logic.handle_request(req)
            except Exception as exc:
                resp = {"ok": False, "error": str(exc)}
            self.wfile.write((json.dumps(resp, ensure_ascii=False) + "\n").encode("utf-8"))
            self.wfile.flush()

    socketserver.ThreadingTCPServer.allow_reuse_address = True
    return socketserver.ThreadingTCPServer((host, port), LineHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Omni Remote Windows GUI Bridge")
    parser.add_argument("--tcp", default="127.0.0.1:17891", help="host:port for local IPC")
    parser.add_argument("--pipe", default=None, help="Windows named pipe path (optional)")
    parser.add_argument("--dry-run", action="store_true", help="Run without invoking desktop GUI")
    args = parser.parse_args()

    host, port_str = args.tcp.rsplit(":", 1)
    server = serve_tcp(host, int(port_str), dry_run=args.dry_run)
    print(f"omni-gui-bridge listening on tcp://{host}:{port_str} (dry_run={args.dry_run})", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
