import { useEffect, useState } from 'react';
import { useHubStore } from '../stores/hubStore';

export function HitlModal() {
  const { pendingHitl, resolveHitl } = useHubStore();
  const current = pendingHitl[0];
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    if (!current) return;
    const timer = setInterval(() => setNow(Date.now()), 200);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') void resolveHitl(current.hitl_id, 'deny');
      if (e.key === 'Enter') void resolveHitl(current.hitl_id, 'approve');
    };
    window.addEventListener('keydown', onKey);
    return () => {
      clearInterval(timer);
      window.removeEventListener('keydown', onKey);
    };
  }, [current, resolveHitl]);

  if (!current) return null;

  const totalMs = Math.max(1000, current.expires_at - current.created_at);
  const remainMs = Math.max(0, current.expires_at - now);
  const pct = Math.min(100, (remainMs / totalMs) * 100);

  return (
    <div className="modal-backdrop">
      <div className="modal-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <span className="light-dot light-waiting_hitl" />
            <strong>高危操作人工审批 (HITL)</strong>
          </div>
          <span style={{ fontSize: 12, color: 'var(--amber)' }}>
            {(remainMs / 1000).toFixed(1)}s 后自动拒绝
          </span>
        </div>

        <div className="bar-track">
          <div className="bar-fill" style={{ width: `${pct}%`, background: 'var(--amber)' }} />
        </div>

        <div style={{ fontSize: 13 }}>
          目标设备: <strong>{current.node_id}</strong> · 工具: <code>{current.tool}</code>
        </div>
        <div style={{ fontSize: 12, color: '#fcd34d' }}>命中策略: {current.matched_rule}</div>

        <pre className="code-box">{JSON.stringify(current.params, null, 2)}</pre>

        <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
          <button className="btn" onClick={() => resolveHitl(current.hitl_id, 'deny')}>
            拒绝 (Esc)
          </button>
          <button
            className="btn btn-danger"
            onClick={() => resolveHitl(current.hitl_id, 'deny_and_lock')}
          >
            拒绝并锁定该机
          </button>
          <button className="btn btn-approve" onClick={() => resolveHitl(current.hitl_id, 'approve')}>
            仅放行这一次 (Enter)
          </button>
        </div>
      </div>
    </div>
  );
}
