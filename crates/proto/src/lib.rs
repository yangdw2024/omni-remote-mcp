pub mod mcp;
pub mod messages;

pub use mcp::*;
pub use messages::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrip_and_light_status() {
        let hb = NodeHeartbeat {
            light_status: LightStatus::AiActive,
            status_reason: Some("Executing desktop_act".into()),
            rtt_ms: 14,
            capabilities_ready: CapabilitiesReady {
                gui: true,
                shell: true,
                file: true,
                gpu: true,
            },
            gui_health: Some(GuiHealth {
                session_id: 1,
                screen_locked: false,
                display_count: 1,
                capture_backend: Some("PrintWindow".into()),
                named_pipe_connected: true,
            }),
            metrics: NodeMetrics {
                cpu_pct: 25.5,
                mem_used_gb: 16.0,
                mem_total_gb: 64.0,
                gpu: vec![GpuMetrics {
                    name: "RTX 4090".into(),
                    util_pct: 70.0,
                    vram_used_gb: 12.0,
                    vram_total_gb: 24.0,
                }],
            },
            active_task: Some(ActiveTask {
                req_id: "req_1".into(),
                tool: "desktop_act".into(),
                summary: "Click Export".into(),
                started_at: 1700000000000,
            }),
        };
        let env = Envelope::new(
            "node.heartbeat",
            "lab-win-4090",
            serde_json::to_value(&hb).unwrap(),
        );
        let parsed: Envelope = serde_json::from_str(&serde_json::to_string(&env).unwrap()).unwrap();
        assert_eq!(parsed.v, PROTOCOL_VERSION);
        let parsed_hb: NodeHeartbeat = serde_json::from_value(parsed.payload).unwrap();
        assert_eq!(parsed_hb.light_status, LightStatus::AiActive);
    }

    #[test]
    fn five_mcp_tools_defined() {
        let tools = mcp_tool_definitions();
        assert_eq!(tools.len(), 5);
        for t in tools {
            assert!(t.input_schema.get("properties").is_some());
        }
    }
}
