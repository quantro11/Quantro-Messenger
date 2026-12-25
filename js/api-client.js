/**
 * Quantro Messenger v18.0 — Same-Origin Zero-Trust BFF API Client & Safe Formatting Utilities
 */

export async function apiFetch(path, { method = 'GET', body = null, timeoutMs = 0 } = {}) {
  const opts = {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    headers: {},
  };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  if (timeoutMs > 0 && typeof globalThis.AbortSignal?.timeout === 'function') opts.signal = AbortSignal.timeout(timeoutMs);
  const resp = await fetch(path, opts);
  const json = await resp.json().catch(() => ({ ok: false, error: `HTTP ${resp.status}` }));
  if (!resp.ok || json.ok === false) {
    const err = new Error(json.error || `Sunucu hatası (${resp.status})`);
    err.status = resp.status;
    err.code = json.code || null;
    err.requestId = resp.headers?.get?.('x-request-id') || null;
    throw err;
  }
  return json;
}
