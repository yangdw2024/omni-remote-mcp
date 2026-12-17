import json
import socket
import threading
import unittest

from bridge import GuiBridgeHandler, serve_tcp


class TestGuiBridge(unittest.TestCase):
    def test_protected_process_and_sensitive_window_blocked(self) -> None:
        h = GuiBridgeHandler(dry_run=True)
        r1 = h.handle_request(
            {"method": "act", "params": {"action": "click", "target": {"window_title": "antigravity.exe"}}}
        )
        self.assertFalse(r1["ok"])
        self.assertIn("PROTECTED_PROCESS", r1["error"])

        r2 = h.handle_request(
            {"method": "act", "params": {"action": "type", "target": {"window_title": "支付宝付款"}}}
        )
        self.assertFalse(r2["ok"])
        self.assertIn("SENSITIVE_WINDOW", r2["error"])

    def test_build_omni_cmd_matches_real_cli_flags(self) -> None:
        h = GuiBridgeHandler(dry_run=True)

        obs_cmd = h._build_omni_cmd(
            "observe",
            {
                "mode": "uia_diff",
                "window_title": "OriginPro",
                "roi": [10, 20, 300, 400],
                "include_image": True,
                "background_only": False,
            },
            cli_path="omni-desktop",
        )
        self.assertEqual(
            obs_cmd,
            [
                "omni-desktop",
                "--json",
                "observe",
                "--mode",
                "tree",
                "--diff",
                "--window",
                "OriginPro",
                "--region",
                "10,20,300,400",
                "--include-image",
                "--foreground",
            ],
        )

        act_cmd = h._build_omni_cmd(
            "act",
            {
                "action": "click",
                "target": {"element_id": "e12", "window_title": "Notepad"},
                "roi": [0, 0, 100, 100],
                "background_only": True,
                "dry_run": True,
            },
            cli_path="omni-desktop",
        )
        self.assertEqual(
            act_cmd,
            [
                "omni-desktop",
                "--json",
                "act",
                "click",
                "--target",
                "e12",
                "--window",
                "Notepad",
                "--region",
                "0,0,100,100",
                "--delivery",
                "background",
                "--dry-run",
            ],
        )
        self.assertNotIn("--action", act_cmd)

        xy_cmd = h._build_omni_cmd(
            "act",
            {"action": "click", "target": {"x": 150, "y": 260}, "background_only": False},
            cli_path="omni-desktop",
        )
        self.assertIn("--target", xy_cmd)
        self.assertIn("150,260", xy_cmd)
        self.assertIn("--delivery", xy_cmd)
        self.assertIn("foreground", xy_cmd)

    def test_tcp_ipc_observe_act_and_abort(self) -> None:
        srv = serve_tcp("127.0.0.1", 0, dry_run=True)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            def call(payload: dict) -> dict:
                with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
                    s.sendall((json.dumps(payload) + "\n").encode("utf-8"))
                    data = s.makefile("r", encoding="utf-8").readline()
                    return json.loads(data)

            obs = call({"method": "observe", "params": {"mode": "uia_diff", "window_title": "OriginPro"}})
            self.assertTrue(obs["ok"])
            self.assertEqual(obs["result"]["method"], "observe")

            ab = call({"method": "abort", "params": {}})
            self.assertTrue(ab["ok"])
            self.assertTrue(ab["result"]["aborted"])
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
