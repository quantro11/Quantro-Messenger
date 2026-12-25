/**
 * Quantro Messenger v7.0 — Isolated Vercel Build Packaging & Zero-Exposure DB Migration
 * 1. Packages ONLY allowlisted frontend assets into ./public (prevents sql/, scripts/, test/ from ever being served).
 * 2. During Vercel build, connects over TLS using Vercel-Supabase Integration POSTGRES_URL* env vars
 *    and applies idempotent sql/v7_whatsapp_parity.sql + NOTIFY pgrst, 'reload schema'.
 * 3. Zero secrets are ever printed to build logs; zero public DDL endpoints exist at runtime.
 */

import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');
const PUBLIC_DIR = path.join(ROOT, 'public');

function stagePublicAssets() {
  fs.rmSync(PUBLIC_DIR, { recursive: true, force: true });
  fs.mkdirSync(PUBLIC_DIR, { recursive: true });

  const files = ['index.html', 'manifest.webmanifest', 'sw.js'];
  const dirs = ['css', 'js', 'assets', 'downloads', 'releases', 'tanitim'];

  for (const f of files) {
    const src = path.join(ROOT, f);
    if (fs.existsSync(src)) fs.copyFileSync(src, path.join(PUBLIC_DIR, f));
  }
  for (const d of dirs) {
    const src = path.join(ROOT, d);
    if (fs.existsSync(src)) fs.cpSync(src, path.join(PUBLIC_DIR, d), { recursive: true });
  }
  console.log('[build] Staged allowlisted frontend assets into public/');
}

function collectPostgresCandidates() {
  const dynamicKeys = Object.keys(process.env)
    .filter((k) => /_POSTGRES_URL(_NON_POOLING)?$/i.test(k)
      && !['POSTGRES_URL', 'POSTGRES_URL_NON_POOLING', 'POSTGRES_PRISMA_URL'].includes(k))
    .sort((a, b) => (b.includes('NON_POOLING') ? 1 : 0) - (a.includes('NON_POOLING') ? 1 : 0));

  const raw = [
    process.env.POSTGRES_URL_NON_POOLING,
    process.env.POSTGRES_URL,
    process.env.POSTGRES_PRISMA_URL,
    process.env.DATABASE_URL,
    ...dynamicKeys.map((k) => process.env[k]),
  ]
    .map((v) => String(v || '').trim())
    .filter((v) => v.startsWith('postgres://') || v.startsWith('postgresql://'));

  return Array.from(new Set(raw));
}

function sanitizeConnectionString(rawUrl) {
  try {
    const u = new URL(rawUrl);
    for (const key of ['ssl', 'sslmode', 'sslcert', 'sslkey', 'sslrootcert']) {
      u.searchParams.delete(key);
    }
    u.searchParams.delete('supa');
    return u.toString();
  } catch {
    throw new Error('[migrate] Invalid PostgreSQL URL');
  }
}

async function runIdempotentV7Migration() {
  const candidates = collectPostgresCandidates();
  if (!candidates.length) {
    console.log('[migrate] No POSTGRES_URL env var present; skipping build-time migration.');
    return;
  }

  let pg;
  try {
    pg = await import('pg');
  } catch {
    throw new Error('[migrate] PostgreSQL configured but pg driver unavailable.');
  }

  const Client = pg.Client || pg.default?.Client;
  const migrationFiles = ['v7_whatsapp_parity.sql', 'v8_realtime_scale.sql', 'v9_chat_features.sql', 'v10_all_emojis_ergonomics.sql', 'v13_production_hardening.sql', 'v14_session_revocation.sql', 'v15_high_scale_architecture.sql', 'v17_ops_recovery_retention.sql', 'v20_security_and_compliance.sql', 'v24_sovereign_pqc_enterprise.sql', 'v25_billing_security_and_entitlements.sql', 'v26_google_oauth_auth_hardening.sql', 'v27_unified_identity_and_email_only.sql', 'v28_group_admin_controls.sql', 'v29_cloud_key_vault.sql', 'v31_channels_and_rich_features.sql', 'v32_security_hardening_audit.sql', 'v33_rich_status_stories.sql', 'v34_contacts_autosync_and_gmail_visibility.sql', 'v35_message_delivery.sql', 'v36_fix_fk_on_update_cascade.sql'];
  const migrations = migrationFiles
    .map((name) => ({ name, path: path.join(ROOT, 'sql', name) }))
    .map((m) => ({ name: m.name, sql: fs.readFileSync(m.path, 'utf8') }));

  let lastErrCode = 'UNKNOWN';
  for (let i = 0; i < candidates.length; i++) {
    const connStr = sanitizeConnectionString(candidates[i]);
    const client = new Client({
      connectionString: connStr,
      ssl: {
        rejectUnauthorized: true,
        ...(process.env.POSTGRES_CA_PEM ? { ca: process.env.POSTGRES_CA_PEM.replace(/\\n/g, '\n') } : {}),
      },
      connectionTimeoutMillis: 12000,
    });
    let connected = false;
    try {
      await client.connect();
      connected = true;
      let appliedCount = 0;
      for (const m of migrations) {
        try {
          await client.query(m.sql);
          appliedCount++;
          console.log(`[migrate] Applied sql/${m.name} successfully.`);
        } catch (mErr) {
          const mCode = mErr?.code || 'ERR';
          const migrationError = new Error(`[migrate] sql/${m.name} failed (${mCode}); deployment aborted to prevent an incomplete database schema.`);
          migrationError.cause = mErr;
          throw migrationError;
        }
      }
      await client.query("NOTIFY pgrst, 'reload schema';");
      console.log(`[migrate] Reloaded PostgREST schema (${appliedCount}/${migrations.length} migrations applied, candidate #${i + 1}).`);
      await client.end().catch(() => {});
      return;
    } catch (err) {
      if (connected) {
        await client.end().catch(() => {});
        if (err.cause) throw err;
        throw new Error('[migrate] Schema reload failed');
      }
      lastErrCode = err?.code || 'ERR';
      console.warn(`[migrate] Candidate #${i + 1} failed (${lastErrCode}); trying next if available.`);
      await client.end().catch(() => {});
    }
  }
  throw new Error('[migrate] All configured database connections failed.');
}

async function main() {
  stagePublicAssets();
  if (!process.argv.includes('--stage-only')) await runIdempotentV7Migration();
}

main().catch((err) => {
  console.error('[build] Fatal error:', err?.message || err);
  process.exit(1);
});
