import { useEffect, useState } from 'react';
import { AuditStream } from './components/AuditStream';
import { HitlModal } from './components/HitlModal';
import { NodeCard } from './components/NodeCard';
import { TopBar } from './components/TopBar';
import { useHubStore } from './stores/hubStore';

export function App() {
  const { nodes, tagFilter, token, authRequired, setToken, connect } = useHubStore();
  const [tokenInput, setTokenInput] = useState(token);

  useEffect(() => {
    return connect();
  }, [connect, token]);

  const filteredNodes = Object.values(nodes).filter((n) => {
    if (tagFilter === 'all') return true;
    return n.tags.some((t) => t.toLowerCase() === tagFilter);
  });

  return (
    <div className="layout">
      <TopBar />
      {(authRequired || !token) && (
        <div
          style={{
            margin: '12px 16px 0',
            padding: '12px 16px',
            borderRadius: 10,
            border: '1px solid var(--border)',
            background: 'var(--card)',
            display: 'flex',
            alignItems: 'center',
            gap: 10,
            flexWrap: 'wrap',
          }}
        >
          <span style={{ fontSize: 13 }}>
            控制面已启用 Bearer Token 鉴权，请输入 Hub Token 以连接状态流：
          </span>
          <input
            type="password"
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            placeholder="输入 --token 值"
            style={{
              padding: '6px 10px',
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'var(--bg)',
              color: 'var(--text)',
              fontSize: 13,
              minWidth: 220,
            }}
          />
          <button
            className="btn btn-approve"
            onClick={() => setToken(tokenInput)}
          >
            连接 Hub
          </button>
        </div>
      )}
      <main className="main-grid">
        <section className="nodes-pane">
          {filteredNodes.length === 0 ? (
            <div style={{ color: 'var(--muted)', fontSize: 13, padding: 24 }}>
              当前暂无已连接节点。启动 <code>omni-node</code> 后将自动在此亮起状态灯。
            </div>
          ) : (
            filteredNodes.map((n) => <NodeCard key={n.node_id} node={n} />)
          )}
        </section>
        <AuditStream />
      </main>
      <HitlModal />
    </div>
  );
}
