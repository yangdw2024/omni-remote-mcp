import { create } from 'zustand';
import type { AuditRecord, HitlRequest, NodeSnapshot } from '../types/proto';

const TOKEN_STORAGE_KEY = 'omni_hub_token';

function readInitialToken(): string {
  try {
    const params = new URLSearchParams(window.location.search);
    const fromUrl = params.get('token')?.trim();
    if (fromUrl) {
      localStorage.setItem(TOKEN_STORAGE_KEY, fromUrl);
      params.delete('token');
      const nextSearch = params.toString();
      const nextUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ''}${window.location.hash}`;
      window.history.replaceState({}, '', nextUrl);
      return fromUrl;
    }
    return localStorage.getItem(TOKEN_STORAGE_KEY) ?? '';
  } catch {
    return '';
  }
}

interface HubStore {
  connected: boolean;
  token: string;
  authRequired: boolean;
  nodes: Record<string, NodeSnapshot>;
  audit: AuditRecord[];
  pendingHitl: HitlRequest[];
  tagFilter: string;
  selectedNodeId: string | null;
  riskFilter: string;
  setToken: (token: string) => void;
  setTagFilter: (tag: string) => void;
  setSelectedNodeId: (nodeId: string | null) => void;
  setRiskFilter: (risk: string) => void;
  connect: () => () => void;
  triggerKillSwitch: (nodeId?: string) => Promise<void>;
  unlockNode: (nodeId: string) => Promise<void>;
  resolveHitl: (hitlId: string, action: 'approve' | 'deny' | 'deny_and_lock') => Promise<void>;
}

export const useHubStore = create<HubStore>((set, get) => ({
  connected: false,
  token: readInitialToken(),
  authRequired: false,
  nodes: {},
  audit: [],
  pendingHitl: [],
  tagFilter: 'all',
  selectedNodeId: null,
  riskFilter: 'all',

  setToken: (raw) => {
    const token = raw.trim();
    try {
      if (token) localStorage.setItem(TOKEN_STORAGE_KEY, token);
      else localStorage.removeItem(TOKEN_STORAGE_KEY);
    } catch {
      // ignore storage errors
    }
    set({ token, authRequired: !token });
  },
  setTagFilter: (tagFilter) => set({ tagFilter }),
  setSelectedNodeId: (selectedNodeId) => set({ selectedNodeId }),
  setRiskFilter: (riskFilter) => set({ riskFilter }),

  connect: () => {
    const token = get().token;
    if (!token) {
      set({ connected: false, authRequired: true });
      return () => {};
    }
    let opened = false;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(
      `${proto}//${window.location.host}/ws/dashboard?token=${encodeURIComponent(token)}`
    );

    ws.onopen = () => {
      opened = true;
      set({ connected: true, authRequired: false });
    };
    ws.onclose = () => set({ connected: false, authRequired: !opened });
    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data as string) as { event: string; data: unknown };
        if (msg.event === 'snapshot') {
          const snap = msg.data as {
            nodes: NodeSnapshot[];
            audit: AuditRecord[];
            pending_hitl: HitlRequest[];
          };
          const map: Record<string, NodeSnapshot> = {};
          for (const n of snap.nodes) map[n.node_id] = n;
          set({ nodes: map, audit: snap.audit, pendingHitl: snap.pending_hitl });
        } else if (msg.event === 'node_update') {
          const node = msg.data as NodeSnapshot;
          set((s) => ({ nodes: { ...s.nodes, [node.node_id]: node } }));
        } else if (msg.event === 'audit_new') {
          const rec = msg.data as AuditRecord;
          set((s) => ({ audit: [rec, ...s.audit].slice(0, 200) }));
        } else if (msg.event === 'hitl_pending') {
          const req = msg.data as HitlRequest;
          set((s) => ({ pendingHitl: [...s.pendingHitl, req] }));
        } else if (msg.event === 'hitl_resolved') {
          fetch('/api/hitl', {
            headers: { Authorization: `Bearer ${get().token}` },
          })
            .then((r) => {
              if (r.status === 401) {
                set({ authRequired: true });
                throw new Error('Unauthorized');
              }
              return r.json();
            })
            .then((d: { pending: HitlRequest[] }) => set({ pendingHitl: d.pending }))
            .catch(() => {});
        }
      } catch {
        // ignore malformed frames
      }
    };

    return () => ws.close();
  },

  triggerKillSwitch: async (nodeId) => {
    const res = await fetch('/api/kill-switch', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${get().token}`,
      },
      body: JSON.stringify({
        node_id: nodeId ?? null,
        reason: nodeId ? 'Single-node Kill Switch' : 'Global Kill Switch',
      }),
    });
    if (res.status === 401) set({ authRequired: true });
  },

  unlockNode: async (nodeId) => {
    const res = await fetch(`/api/nodes/${encodeURIComponent(nodeId)}/unlock`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${get().token}` },
    });
    if (res.status === 401) set({ authRequired: true });
  },

  resolveHitl: async (hitlId, action) => {
    const res = await fetch(`/api/hitl/${encodeURIComponent(hitlId)}/decision`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${get().token}`,
      },
      body: JSON.stringify({ hitl_id: hitlId, action, reason: 'Operator decision from dashboard' }),
    });
    if (res.status === 401) {
      set({ authRequired: true });
      return;
    }
    set((s) => ({ pendingHitl: s.pendingHitl.filter((h) => h.hitl_id !== hitlId) }));
  },
}));
