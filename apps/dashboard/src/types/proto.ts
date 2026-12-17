export type LightStatus =
  | 'idle'
  | 'ai_active'
  | 'waiting_hitl'
  | 'locked'
  | 'degraded'
  | 'offline';

export type RiskLevel = 'l0_read' | 'l1_write' | 'l2_hitl' | 'l3_deny';

export interface CapabilitiesReady {
  gui: boolean;
  shell: boolean;
  file: boolean;
  gpu: boolean;
}

export interface GuiHealth {
  session_id: number;
  screen_locked: boolean;
  display_count: number;
  capture_backend?: string | null;
  named_pipe_connected: boolean;
}

export interface GpuMetrics {
  name: string;
  util_pct: number;
  vram_used_gb: number;
  vram_total_gb: number;
}

export interface NodeMetrics {
  cpu_pct: number;
  mem_used_gb: number;
  mem_total_gb: number;
  gpu: GpuMetrics[];
}

export interface ActiveTask {
  req_id: string;
  tool: string;
  summary: string;
  started_at: number;
}

export interface NodeSnapshot {
  node_id: string;
  name: string;
  tags: string[];
  os: string;
  arch: string;
  capabilities: string[];
  gui_engine?: string | null;
  light_status: LightStatus;
  status_reason?: string | null;
  rtt_ms: number;
  capabilities_ready: CapabilitiesReady;
  gui_health?: GuiHealth | null;
  metrics: NodeMetrics;
  active_task?: ActiveTask | null;
  last_seen_ms: number;
  l3_strikes: number;
}

export interface AuditRecord {
  id: number;
  ts: number;
  node_id: string;
  tool: string;
  risk_level: RiskLevel;
  summary: string;
  params_json: string;
  status: string;
  latency_ms: number;
  result_summary: string;
}

export interface HitlRequest {
  hitl_id: string;
  req_id: string;
  node_id: string;
  tool: string;
  risk_level: RiskLevel;
  matched_rule: string;
  summary: string;
  params: Record<string, unknown>;
  created_at: number;
  expires_at: number;
}
