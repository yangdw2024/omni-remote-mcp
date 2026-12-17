import type { LightStatus, NodeSnapshot } from '../types/proto';
import { useHubStore } from '../stores/hubStore';

const STATUS_LABEL: Record<LightStatus, string> = {
  idle: '在线空闲',
  ai_active: 'AI 接管中',
  waiting_hitl: '待人工审批',
  locked: '人工锁定',
  degraded: '能力降级',
  offline: '已离线',
};

export function NodeCard({ node }: { node: NodeSnapshot }) {
  const { selectedNodeId, setSelectedNodeId, triggerKillSwitch, unlockNode } = useHubStore();
  const selected = selectedNodeId === node.node_id;
  const memPct =
    node.metrics.mem_total_gb > 0
      ? Math.min(100, (node.metrics.mem_used_gb / node.metrics.mem_total_gb) * 100)
      : 0;

  return (
    <div
      className={`node-card ${selected ? 'selected' : ''}`}
      onClick={() => setSelectedNodeId(selected ? null : node.node_id)}
      style={{ cursor: 'pointer' }}
    >
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className={`light-dot light-${node.light_status}`} />
          <strong>{node.name}</strong>
          <span className="pill">{node.tags[0] ?? node.os}</span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span style={{ fontSize: 11, color: 'var(--muted)' }}>
            {STATUS_LABEL[node.light_status]} · {node.rtt_ms}ms
          </span>
          {node.light_status === 'locked' ? (
            <button
              className="btn btn-approve"
              onClick={(e) => {
                e.stopPropagation();
                unlockNode(node.node_id);
              }}
            >
              解锁
            </button>
          ) : (
            <button
              className="btn"
              onClick={(e) => {
                e.stopPropagation();
                triggerKillSwitch(node.node_id);
              }}
            >
              锁定
            </button>
          )}
        </div>
      </div>

      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
        <span
          className={`pill ${node.capabilities_ready.gui ? 'on' : node.capabilities.includes('gui') ? 'warn' : ''}`}
          title={node.gui_health?.screen_locked ? 'Windows 已锁屏，GUI 降级' : 'GUI 通道'}
        >
          GUI {node.gui_health?.capture_backend ? `· ${node.gui_health.capture_backend}` : ''}
        </span>
        <span className={`pill ${node.capabilities_ready.shell ? 'on' : ''}`}>Shell</span>
        <span className={`pill ${node.capabilities_ready.file ? 'on' : ''}`}>File</span>
        {node.capabilities_ready.gpu && <span className="pill on">GPU</span>}
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', color: 'var(--muted)' }}>
          <span>CPU {node.metrics.cpu_pct.toFixed(0)}%</span>
          <span>
            RAM {node.metrics.mem_used_gb.toFixed(1)}/{node.metrics.mem_total_gb.toFixed(0)} GB
          </span>
        </div>
        <div className="bar-track">
          <div className="bar-fill" style={{ width: `${Math.max(4, memPct)}%` }} />
        </div>
        {node.metrics.gpu.map((g, idx) => (
          <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', color: '#93c5fd' }}>
            <span>{g.name}</span>
            <span>
              {g.util_pct.toFixed(0)}% · {g.vram_used_gb.toFixed(1)}/{g.vram_total_gb.toFixed(0)}G
            </span>
          </div>
        ))}
      </div>

      <div
        style={{
          fontSize: 12,
          padding: '7px 10px',
          borderRadius: 8,
          background: node.active_task ? 'rgba(59,130,246,0.16)' : '#141822',
          border: node.active_task ? '1px solid rgba(59,130,246,0.45)' : '1px solid var(--border)',
          color: node.active_task ? '#dbeafe' : 'var(--muted)',
        }}
      >
        {node.active_task
          ? `${node.active_task.tool} · ${node.active_task.summary}`
          : node.status_reason || '空闲 · 等待调度'}
      </div>
    </div>
  );
}
