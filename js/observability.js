/**
 * Quantro Messenger v24.0 — Zero-PII Client Observability & SLA Metrics Engine
 * Tracks real ML-KEM-768 encrypt/decrypt latencies (p50/p95), transport mode (WebSocket vs SSE),
 * reconnects, and client errors in a bounded in-memory ring buffer — zero message plaintext!
 */

const MAX_SAMPLES = 120;

const metrics = {
  startedAt: Date.now(),
  encryptMs: [],
  decryptMs: [],
  pqMessagesCount: 0,
  transport: 'idle',
  reconnects: 0,
  errors: 0,
  lastErrorKind: null,
  lastErrorAt: null,
};

function pushBounded(arr, val) {
  const num = Number(val);
  if (!Number.isFinite(num) || num < 0) return;
  arr.push(Math.round(num * 100) / 100);
  if (arr.length > MAX_SAMPLES) arr.shift();
}

export function percentile(arr, p = 50) {
  if (!Array.isArray(arr) || !arr.length) return 0;
  const sorted = arr.slice().sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return sorted[idx];
}

export function recordCryptoTiming(kind, durationMs, { postQuantum = false } = {}) {
  if (kind === 'encrypt') pushBounded(metrics.encryptMs, durationMs);
  else if (kind === 'decrypt') pushBounded(metrics.decryptMs, durationMs);
  if (postQuantum) metrics.pqMessagesCount++;
}

export function recordTransportState(transportName, { isReconnect = false } = {}) {
  if (transportName) metrics.transport = String(transportName);
  if (isReconnect) metrics.reconnects++;
}

export function recordObservabilityError(kind = 'runtime') {
  metrics.errors++;
  metrics.lastErrorKind = String(kind).slice(0, 48);
  metrics.lastErrorAt = new Date().toISOString();
}

export function getSlaSnapshot() {
  const uptimeSec = Math.max(1, Math.floor((Date.now() - metrics.startedAt) / 1000));
  return {
    uptimeSec,
    transport: metrics.transport,
    reconnects: metrics.reconnects,
    errors: metrics.errors,
    lastErrorKind: metrics.lastErrorKind,
    lastErrorAt: metrics.lastErrorAt,
    pqMessagesCount: metrics.pqMessagesCount,
    encryptSamples: metrics.encryptMs.length,
    encryptP50Ms: percentile(metrics.encryptMs, 50),
    encryptP95Ms: percentile(metrics.encryptMs, 95),
    decryptSamples: metrics.decryptMs.length,
    decryptP50Ms: percentile(metrics.decryptMs, 50),
    decryptP95Ms: percentile(metrics.decryptMs, 95),
  };
}

export function resetSlaMetricsForTest() {
  metrics.startedAt = Date.now();
  metrics.encryptMs.length = 0;
  metrics.decryptMs.length = 0;
  metrics.pqMessagesCount = 0;
  metrics.transport = 'idle';
  metrics.reconnects = 0;
  metrics.errors = 0;
  metrics.lastErrorKind = null;
  metrics.lastErrorAt = null;
}
