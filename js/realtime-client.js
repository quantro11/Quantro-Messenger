/**
 * Quantro Messenger v15.1 — High-Scale Single-Leader Visibility-Aware Realtime Client
 * - Single-Leader Multi-Tab Election via Web Locks API (navigator.locks):
 *   Only ONE tab per browser opens the SSE stream and broadcasts events to follower tabs.
 * - Pauses SSE when tab is hidden (cuts background server/DB load by ~80%).
 * - Applies randomized exponential jitter on reconnects (prevents thundering-herd storms).
 */

const LEADER_LOCK_NAME = 'quantro_realtime_leader_v15';

export function computeJitteredDelay(attempt = 0, baseMs = 1500, maxMs = 30_000, randFn = Math.random) {
  const exp = Math.min(maxMs, baseMs * Math.pow(1.6, Math.min(attempt, 8)));
  const jitter = (randFn() * 0.5 - 0.25) * exp; // ±25% jitter
  return Math.max(500, Math.round(exp + jitter));
}

export class HighScaleRealtimeClient {
  constructor({
    getStreamUrl,
    getWsUrl,
    onRooms,
    onTyping,
    onCallSignals,
    onHeartbeat,
    onFallbackPoll,
    onTransportChange,
    shouldKeepAlive,
  }) {
    this.getStreamUrl = getStreamUrl;
    this.getWsUrl = getWsUrl || (() => null);
    this.onRooms = onRooms || (() => {});
    this.onTyping = onTyping || (() => {});
    this.onCallSignals = onCallSignals || (() => {});
    this.onHeartbeat = onHeartbeat || (() => {});
    this.onFallbackPoll = onFallbackPoll || (() => {});
    this.onTransportChange = onTransportChange || (() => {});
    this.shouldKeepAlive = shouldKeepAlive || (() => false);

    this.es = null;
    this.ws = null;
    this.wsPingTimer = null;
    this.activeTransport = 'idle';
    this.running = false;
    this.isLeader = false;
    this._releaseLockFn = null;
    this.reconnectTimer = null;
    this.reconnectAttempt = 0;
    this.channel = null;
    this._onVisibility = null;
    this._tabId = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;

    if (typeof BroadcastChannel !== 'undefined') {
      try {
        this.channel = new BroadcastChannel('quantro_sync_v15');
        this.channel.onmessage = (ev) => {
          const msg = ev?.data;
          if (!this.running || !msg || msg.from === this._tabId) return;
          if (msg.type === 'rooms') this.onRooms(msg.payload);
          else if (msg.type === 'typing') this.onTyping(msg.payload);
          else if (msg.type === 'call') this.onCallSignals(msg.payload);
          else if (msg.type === 'leader_released' && this.running && !this.isLeader) {
            if (typeof document === 'undefined' || !document.hidden) {
              this._tryAcquireLeadership();
            }
          }
        };
      } catch { this.channel = null; }
    }
  }

  _broadcast(type, payload) {
    if (!this.channel) return;
    try { this.channel.postMessage({ from: this._tabId, type, payload }); } catch { /* ignore */ }
  }

  _releaseLeadership() {
    this._pendingLock = null;
    this._closeStream();
    if (this._releaseLockFn) {
      const fn = this._releaseLockFn;
      this._releaseLockFn = null;
      this.isLeader = false;
      fn();
      this._broadcast('leader_released', { ts: Date.now() });
    } else {
      this.isLeader = false;
    }
  }

  _canConnectNow() {
    if (typeof document === 'undefined' || !document.hidden) return true;
    try { return Boolean(this.shouldKeepAlive()); } catch { return false; }
  }

  _tryAcquireLeadership() {
    if (!this.running || this.isLeader) return;
    if (!this._canConnectNow()) return;

    if (typeof navigator !== 'undefined' && navigator.locks && typeof navigator.locks.request === 'function') {
      if (this._pendingLock) return;
      const token = this._pendingLock = Symbol();
      navigator.locks.request(LEADER_LOCK_NAME, { ifAvailable: true }, (lock) => {
        if (this._pendingLock !== token) return;
        this._pendingLock = null;
        if (!this.running || !this._canConnectNow()) return;
        if (!lock) {
          // Another tab already owns the SSE stream — stay a zero-connection follower!
          this.isLeader = false;
          return;
        }
        this.isLeader = true;
        this.reconnectAttempt = 0;
        this._connect();
        return new Promise((resolve) => {
          this._releaseLockFn = resolve;
        });
      }).catch(() => {
        if (this._pendingLock !== token) return;
        this._pendingLock = null;
        if (!this.running || !this._canConnectNow()) return;
        // Fallback if Web Locks blocked in private context
        this.isLeader = true;
        this._connect();
      });
      return;
    }

    this.isLeader = true;
    this._connect();
  }

  start() {
    if (this.running) return;
    this.running = true;
    this.reconnectAttempt = 0;

    if (typeof document !== 'undefined' && !this._onVisibility) {
      this._onVisibility = () => {
        if (!this.running) return;
        if (document.hidden && !this._canConnectNow()) {
          this._releaseLeadership();
        } else {
          this.reconnectAttempt = 0;
          this._tryAcquireLeadership();
        }
      };
      document.addEventListener('visibilitychange', this._onVisibility);
    }

    if (this._canConnectNow()) {
      this._tryAcquireLeadership();
    }
  }

  restart() {
    if (!this.running) return;
    if (!this._canConnectNow()) return this._releaseLeadership();
    if (this.isLeader) {
      this._closeStream();
      if (this._canConnectNow()) {
        this.reconnectAttempt = 0;
        this._connect();
      }
    } else if (this._canConnectNow()) {
      this._tryAcquireLeadership();
    }
  }

  stop() {
    this.running = false;
    this._releaseLeadership();
    if (typeof document !== 'undefined' && this._onVisibility) {
      document.removeEventListener('visibilitychange', this._onVisibility);
      this._onVisibility = null;
    }
  }

  _closeStream() {
    if (this.reconnectTimer) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
    if (this.wsPingTimer) {
      clearInterval(this.wsPingTimer);
      this.wsPingTimer = null;
    }
    if (this.ws) {
      try { this.ws.close(); } catch { /* ignore */ }
      this.ws = null;
    }
    if (this.es) {
      try { this.es.close(); } catch { /* ignore */ }
      this.es = null;
    }
    this.activeTransport = 'idle';
  }

  sendWsFrame(frame) {
    if (this.ws && this.ws.readyState === 1) {
      try { this.ws.send(JSON.stringify(frame)); return true; } catch { return false; }
    }
    return false;
  }

  _scheduleReconnect() {
    if (!this.running || !this.isLeader) return;
    if (!this._canConnectNow()) return;
    const delay = computeJitteredDelay(this.reconnectAttempt);
    this.reconnectAttempt = Math.min(this.reconnectAttempt + 1, 8);
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null;
      if (this.running && this.isLeader && this._canConnectNow()) {
        this._connect();
      }
    }, delay);
  }

  _connect() {
    this._closeStream();
    if (!this.isLeader) return;

    // Priority 1: Persistent WebSocket Gateway (zero serverless polling overhead!)
    const wsUrl = this.getWsUrl();
    if (wsUrl && typeof WebSocket !== 'undefined' && /^wss?:\/\//i.test(wsUrl)) {
      try {
        const ws = new WebSocket(wsUrl);
        this.ws = ws;
        ws.onopen = () => {
          if (this.ws !== ws) return;
          this.reconnectAttempt = 0;
          this.activeTransport = 'websocket';
          this.onTransportChange('websocket');
          this.wsPingTimer = setInterval(() => this.sendWsFrame({ type: 'ping' }), 25_000);
        };
        ws.onmessage = (ev) => {
          if (this.ws !== ws) return;
          try {
            const msg = JSON.parse(ev.data);
            if (msg.type === 'rooms') { this.onRooms(msg.payload); this._broadcast('rooms', msg.payload); }
            else if (msg.type === 'typing') { this.onTyping(msg.payload); this._broadcast('typing', msg.payload); }
            else if (msg.type === 'call') { this.onCallSignals(msg.payload); this._broadcast('call', msg.payload); }
            else if (msg.type === 'room_refresh') { this.onFallbackPoll(); }
            else if (msg.type === 'heartbeat') { this.onHeartbeat(msg); }
          } catch { /* ignore */ }
        };
        ws.onclose = () => {
          if (this.ws === ws) {
            this._closeStream();
            this._scheduleReconnect();
          }
        };
        ws.onerror = () => {
          if (this.ws !== ws) return;
          try { ws.close(); } catch { /* ignore */ }
        };
        return;
      } catch {
        /* fall through to SSE */
      }
    }

    if (typeof EventSource === 'undefined') {
      this.onFallbackPoll();
      this._scheduleReconnect();
      return;
    }
    const url = this.getStreamUrl();
    if (!url) return;
    try {
      const es = new EventSource(url, { withCredentials: true });
      this.es = es;
      es.onopen = () => {
        if (this.es !== es) return;
        this.reconnectAttempt = 0;
        this.activeTransport = 'sse';
        this.onTransportChange('sse');
      };
      es.addEventListener('rooms', (ev) => {
        if (this.es !== es) return;
        try {
          const data = JSON.parse(ev.data);
          this.onRooms(data);
          this._broadcast('rooms', data);
        } catch { /* ignore */ }
      });
      es.addEventListener('typing', (ev) => {
        if (this.es !== es) return;
        try {
          const data = JSON.parse(ev.data);
          this.onTyping(data);
          this._broadcast('typing', data);
        } catch { /* ignore */ }
      });
      es.addEventListener('call', (ev) => {
        if (this.es !== es) return;
        try {
          const data = JSON.parse(ev.data);
          this.onCallSignals(data);
          this._broadcast('call', data);
        } catch { /* ignore */ }
      });
      es.addEventListener('heartbeat', (ev) => {
        if (this.es !== es) return;
        try { this.onHeartbeat(JSON.parse(ev.data)); } catch { /* ignore */ }
      });
      es.onerror = () => {
        if (this.es !== es) return;
        this._closeStream();
        this._scheduleReconnect();
      };
    } catch {
      this._scheduleReconnect();
    }
  }
}
