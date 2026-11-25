/**
 * Server-Side ONLY Supabase Gateway (Zero-Trust BFF)
 * Reads credentials EXCLUSIVELY from Vercel/OS Environment Variables.
 * Frontend NEVER sees SUPABASE_URL, SUPABASE_ANON_KEY, or Supabase JWTs.
 * Every database call uses typed JSON RPC payloads or strictly URL-encoded query params.
 */

function isPlaceholderUrl(hostname) {
  return /^(your[_-]|example|placeholder)/i.test(hostname)
    || /(your[_-]project|project[_-](ref|id))/i.test(hostname);
}

function isPlaceholderKey(val) {
  return /^(your[_-]|example|placeholder|changeme)/i.test(val);
}

function parseSupabaseUrl(raw) {
  const url = String(raw || '').trim().replace(/\/+$/, '');
  if (!url) return { url: '', valid: false, isPostgres: false, isPlaceholder: false };
  if (url.startsWith('postgres')) return { url, valid: false, isPostgres: true, isPlaceholder: false };
  if (!url.startsWith('https://')) return { url, valid: false, isPostgres: false, isPlaceholder: false };
  try {
    const u = new URL(url);
    const isPlaceholder = isPlaceholderUrl(u.hostname);
    const valid = u.protocol === 'https:' && u.hostname.includes('.') && !isPlaceholder;
    return { url, valid, isPostgres: false, isPlaceholder };
  } catch {
    return { url, valid: false, isPostgres: false, isPlaceholder: false };
  }
}

export function getSupabaseConfig() {
  // Collect standard and Vercel-Supabase Marketplace integration env vars (including custom prefixes).
  const dynamicUrlKeys = Object.keys(process.env)
    .filter((k) => /_SUPABASE_URL$/i.test(k) && !['SUPABASE_URL', 'NEXT_PUBLIC_SUPABASE_URL', 'VITE_SUPABASE_URL'].includes(k))
    .sort();
  const urlCandidates = [
    process.env.SUPABASE_URL,
    process.env.NEXT_PUBLIC_SUPABASE_URL,
    process.env.VITE_SUPABASE_URL,
    ...dynamicUrlKeys.map((k) => process.env[k]),
  ].map(parseSupabaseUrl).filter((c) => c.url);

  // Prefer the first real valid HTTPS URL so a stale manual placeholder never shadows a live Vercel integration URL.
  const chosenUrl = urlCandidates.find((c) => c.valid) || urlCandidates[0] || {
    url: '',
    valid: false,
    isPostgres: false,
    isPlaceholder: false,
  };

  // Zero-Trust RLS Enforcement: ONLY use anon / publishable keys — NEVER elevate to service_role / sb_secret.
  const dynamicKeyNames = Object.keys(process.env)
    .filter((k) => /_SUPABASE_(ANON|PUBLISHABLE(_DEFAULT)?)_KEY$/i.test(k)
      && ![
        'SUPABASE_ANON_KEY',
        'SUPABASE_PUBLISHABLE_KEY',
        'NEXT_PUBLIC_SUPABASE_ANON_KEY',
        'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY',
        'NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY',
      ].includes(k))
    .sort();
  const keyCandidates = [
    process.env.SUPABASE_ANON_KEY,
    process.env.SUPABASE_PUBLISHABLE_KEY,
    process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY,
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_KEY,
    process.env.NEXT_PUBLIC_SUPABASE_PUBLISHABLE_DEFAULT_KEY,
    ...dynamicKeyNames.map((k) => process.env[k]),
  ]
    .map((v) => String(v || '').trim())
    .filter((v) => v && !isPlaceholderKey(v));

  const apiKey = keyCandidates[0] || '';

  return {
    configured: Boolean(chosenUrl.valid && apiKey),
    hasUrl: Boolean(chosenUrl.url),
    urlValidHttps: chosenUrl.valid || (chosenUrl.url.startsWith('https://') && !chosenUrl.isPostgres),
    urlIsPostgresUri: chosenUrl.isPostgres,
    urlIsPlaceholder: chosenUrl.isPlaceholder,
    hasKey: Boolean(apiKey),
    url: chosenUrl.url,
    apiKey,
  };
}

export function buildSupabaseHeaders(apiKey, accessToken = null) {
  const h = {
    apikey: apiKey,
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  // New Supabase sb_publishable_* / sb_secret_* keys are NOT JWTs and must NOT be sent as Bearer tokens.
  // Always send Bearer when we have a user session JWT (accessToken) or a legacy JWT key (eyJ...).
  if (accessToken) {
    h.Authorization = `Bearer ${accessToken}`;
  } else if (typeof apiKey === 'string' && apiKey.startsWith('eyJ')) {
    h.Authorization = `Bearer ${apiKey}`;
  }
  return h;
}

function baseHeaders(apiKey, accessToken = null) {
  return buildSupabaseHeaders(apiKey, accessToken);
}

export async function createAnonymousSupabaseSession(fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) throw new Error('SUPABASE_NOT_CONFIGURED');

  const resp = await fetchImpl(`${cfg.url}/auth/v1/signup`, {
    method: 'POST',
    headers: baseHeaders(cfg.apiKey),
    body: JSON.stringify({}),
  });
  const json = await resp.json().catch(() => ({}));
  if (!resp.ok || !json.access_token) {
    throw new Error(json.msg || json.error_description || 'Supabase anonymous auth failed');
  }
  return {
    accessToken: json.access_token,
    refreshToken: json.refresh_token || null,
    authUserId: json.user?.id || null,
  };
}

export async function refreshSupabaseSession(refreshToken, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured || !refreshToken) return null;

  const resp = await fetchImpl(`${cfg.url}/auth/v1/token?grant_type=refresh_token`, {
    method: 'POST',
    headers: baseHeaders(cfg.apiKey),
    body: JSON.stringify({ refresh_token: refreshToken }),
  });
  const json = await resp.json().catch(() => ({}));
  if (!resp.ok || !json.access_token) return null;
  return {
    accessToken: json.access_token,
    refreshToken: json.refresh_token || refreshToken,
  };
}

export async function signOutSupabaseSession(accessToken, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured || !accessToken) return;
  try {
    await fetchImpl(`${cfg.url}/auth/v1/logout`, {
      method: 'POST',
      headers: baseHeaders(cfg.apiKey, accessToken),
    });
  } catch { /* best-effort revocation */ }
}

/**
 * Executes a 100% parameterized PostgreSQL RPC function via Supabase PostgREST.
 */
export async function callSupabaseRpc(fnName, params = {}, accessToken = null, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) throw new Error('SUPABASE_NOT_CONFIGURED');
  if (!/^[a-z0-9_]+$/i.test(fnName)) throw new Error('Invalid RPC identifier');

  const resp = await fetchImpl(`${cfg.url}/rest/v1/rpc/${fnName}`, {
    method: 'POST',
    headers: baseHeaders(cfg.apiKey, accessToken),
    body: JSON.stringify(params || {}),
  });
  const text = await resp.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }

  if (!resp.ok) {
    const msg = (data && (data.message || data.error || data.hint)) || `RPC ${fnName} failed (${resp.status})`;
    const err = new Error(msg);
    err.status = resp.status;
    throw err;
  }
  return data;
}

/**
 * Executes a strictly parameterized PostgREST table query (URLSearchParams encoding).
 */
export async function querySupabaseTable(table, { method = 'GET', query = {}, body = null, single = false } = {}, accessToken = null, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) throw new Error('SUPABASE_NOT_CONFIGURED');
  if (!/^[a-z0-9_]+$/i.test(table)) throw new Error('Invalid table identifier');

  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query || {})) {
    if (v !== undefined && v !== null) qs.set(k, String(v));
  }
  const url = `${cfg.url}/rest/v1/${table}${qs.toString() ? '?' + qs.toString() : ''}`;
  const headers = baseHeaders(cfg.apiKey, accessToken);
  if (method === 'POST' || method === 'PATCH') {
    headers.Prefer = 'return=representation';
  }
  if (single) {
    headers.Accept = 'application/vnd.pgrst.object+json';
  }

  const resp = await fetchImpl(url, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await resp.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }

  if (!resp.ok) {
    const msg = (data && (data.message || data.error)) || `Query ${table} failed (${resp.status})`;
    const err = new Error(msg);
    err.status = resp.status;
    throw err;
  }
  return data;
}

export async function uploadEncryptedBlob(bucket, storagePath, bytes, accessToken, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) throw new Error('SUPABASE_NOT_CONFIGURED');
  const encodedPath = storagePath.split('/').map(encodeURIComponent).join('/');
  const headers = {
    apikey: cfg.apiKey,
    'Content-Type': 'application/octet-stream',
    'x-upsert': 'false',
  };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  else if (cfg.apiKey.startsWith('eyJ')) headers.Authorization = `Bearer ${cfg.apiKey}`;
  const resp = await fetchImpl(`${cfg.url}/storage/v1/object/${encodeURIComponent(bucket)}/${encodedPath}`, {
    method: 'POST',
    headers,
    body: bytes,
  });
  if (!resp.ok) {
    const errText = await resp.text();
    throw new Error(`Storage upload failed (${resp.status}): ${errText}`);
  }
  return { path: storagePath };
}

export async function downloadEncryptedBlob(bucket, storagePath, accessToken, fetchImpl = globalThis.fetch) {
  const cfg = getSupabaseConfig();
  if (!cfg.configured) throw new Error('SUPABASE_NOT_CONFIGURED');
  const encodedPath = storagePath.split('/').map(encodeURIComponent).join('/');
  const headers = { apikey: cfg.apiKey };
  if (accessToken) headers.Authorization = `Bearer ${accessToken}`;
  else if (cfg.apiKey.startsWith('eyJ')) headers.Authorization = `Bearer ${cfg.apiKey}`;
  const resp = await fetchImpl(`${cfg.url}/storage/v1/object/authenticated/${encodeURIComponent(bucket)}/${encodedPath}`, {
    method: 'GET',
    headers,
  });
  if (!resp.ok) {
    throw new Error(`Storage download failed (${resp.status})`);
  }
  return new Uint8Array(await resp.arrayBuffer());
}
