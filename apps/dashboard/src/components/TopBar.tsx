import { useHubStore } from '../stores/hubStore';

const TAGS = [
  { key: 'all', label: '全部' },
  { key: 'dorm', label: '寝室' },
  { key: 'lab', label: '实验室' },
  { key: 'home', label: '家里' },
  { key: 'server', label: '服务器' },
];

export function TopBar() {
  const { connected, nodes, pendingHitl, tagFilter, setTagFilter, triggerKillSwitch } =
    useHubStore();
  const list = Object.values(nodes);
  const onlineCount = list.filter((n) => n.light_status !== 'offline').length;
  const activeCount = list.filter((n) => n.light_status === 'ai_active').length;

  return (
    <header className="topbar">
      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        <span className={`light-dot ${connected ? 'light-idle' : 'light-offline'}`} />
        <strong style={{ fontSize: 15 }}>Omni Remote MCP</strong>
        <span style={{ fontSize: 12, color: 'var(--muted)' }}>
          {onlineCount}/{list.length} 在线 · {activeCount} 接管中
        </span>
      </div>

      <div style={{ display: 'flex', gap: 6 }}>
        {TAGS.map((t) => (
          <button
            key={t.key}
            className={`btn ${tagFilter === t.key ? 'btn-active' : ''}`}
            onClick={() => setTagFilter(t.key)}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
        {pendingHitl.length > 0 && (
          <span className="pill warn">待审批: {pendingHitl.length}</span>
        )}
        <button className="btn btn-danger" onClick={() => triggerKillSwitch()}>
          全局一键急停
        </button>
      </div>
    </header>
  );
}
