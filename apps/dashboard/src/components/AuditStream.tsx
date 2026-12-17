import { useState } from 'react';
import type { RiskLevel } from '../types/proto';
import { useHubStore } from '../stores/hubStore';

const RISK_BADGE: Record<RiskLevel, { label: string; color: string }> = {
  l0_read: { label: 'L0', color: '#22c55e' },
  l1_write: { label: 'L1', color: '#3b82f6' },
  l2_hitl: { label: 'L2', color: '#f59e0b' },
  l3_deny: { label: 'L3', color: '#ef4444' },
};

export function AuditStream() {
  const { audit, selectedNodeId, riskFilter, setRiskFilter, setSelectedNodeId } = useHubStore();
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const filtered = audit.filter((rec) => {
    if (selectedNodeId && rec.node_id !== selectedNodeId) return false;
    if (riskFilter === 'high' && rec.risk_level !== 'l2_hitl' && rec.risk_level !== 'l3_deny') {
      return false;
    }
    return true;
  });

  return (
    <aside className="audit-pane">
      <div
        style={{
          padding: '12px 14px',
          borderBottom: '1px solid var(--border)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
        }}
      >
        <strong style={{ fontSize: 13 }}>
          实时审计时间线 {selectedNodeId ? `(${selectedNodeId})` : ''}
        </strong>
        <div style={{ display: 'flex', gap: 6 }}>
          {selectedNodeId && (
            <button className="btn" onClick={() => setSelectedNodeId(null)}>
              全部设备
            </button>
          )}
          <button
            className={`btn ${riskFilter === 'high' ? 'btn-active' : ''}`}
            onClick={() => setRiskFilter(riskFilter === 'high' ? 'all' : 'high')}
          >
            仅 L2/L3
          </button>
        </div>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', padding: 10, display: 'flex', flexDirection: 'column', gap: 8 }}>
        {filtered.length === 0 && (
          <div style={{ fontSize: 12, color: 'var(--muted)', padding: 16, textAlign: 'center' }}>
            暂无审计记录
          </div>
        )}
        {filtered.map((rec) => {
          const badge = RISK_BADGE[rec.risk_level];
          const isOpen = expandedId === rec.id;
          return (
            <div
              key={rec.id}
              onClick={() => setExpandedId(isOpen ? null : rec.id)}
              style={{
                background: 'var(--card)',
                border: '1px solid var(--border)',
                borderRadius: 8,
                padding: '8px 10px',
                fontSize: 12,
                cursor: 'pointer',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', minWidth: 0 }}>
                  <span style={{ color: badge.color, fontWeight: 700 }}>{badge.label}</span>
                  <span style={{ color: 'var(--muted)' }}>[{rec.node_id}]</span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                    {rec.summary}
                  </span>
                </div>
                <span style={{ color: 'var(--muted)', flexShrink: 0 }}>
                  {rec.latency_ms}ms · {rec.status}
                </span>
              </div>
              {isOpen && (
                <div style={{ marginTop: 8, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  <pre className="code-box">{rec.params_json}</pre>
                  <div style={{ color: 'var(--muted)' }}>结果: {rec.result_summary}</div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </aside>
  );
}
