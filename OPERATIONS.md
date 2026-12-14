# Quantro Messenger — Production Operations & Incident Response Runbook (v17.0)

## 1. Production Environment Activation Checklist (Vercel)
All code integrations are live and tested. Activate external production SLAs by setting these Vercel Environment Variables and redeploying:

| Capability | Required Env Vars | Effect |
| :--- | :--- | :--- |
| **Dedicated Session Key** | `QUANTRO_SESSION_SECRET`, `QUANTRO_OTP_SECRET` | Dedicated HKDF master key for 365d HttpOnly AES-256-GCM cookies & OTP HMACs |
| **Distributed Rate Limit & Lockout** | `UPSTASH_REDIS_REST_URL`, `UPSTASH_REDIS_REST_TOKEN` | Activates multi-instance Redis rate limiting across all 8 APIs + instant global `session_version` revocation + cold-start-proof brute-force lockout |
| **Real SMS OTP** | `NETGSM_USER`, `NETGSM_PASS`, `NETGSM_HEADER` (or `TWILIO_*`) + `REQUIRE_OTP=1` | Enforces real SMS OTP on registration, sign-in and password reset |
| **WebRTC TURN Relay (NAT/4G)** | `TURN_URLS`, `TURN_USERNAME`, `TURN_CREDENTIAL` | Enables reliable encrypted calls behind symmetric corporate/4G NATs + IP privacy relay |
| **Background Web Push** | `VAPID_PUBLIC_KEY`, `VAPID_PRIVATE_KEY`, `VAPID_SUBJECT` | Enables lock-screen browser push notifications |

Verify readiness anytime via `GET /api/health` (reports capability booleans with zero secret leakage).

## 2. Automated CI/CD & Quality Gate
- `scripts/ci-workflow.yml` (copy into `.github/workflows/ci.yml` via GitHub UI to activate) runs on every `push` and `pull_request` to `main` on Node 20 & 22:
  1. Syntax check on all `api/*.js`, `js/*.js`, `scripts/*.mjs`
  2. `node scripts/migrate.mjs` allowlisted `public/` build staging
  3. Full `node --test test/*.test.js` security, crypto, scale & regression suite
- Vercel build automatically runs `node scripts/migrate.mjs`, applying idempotent SQL migrations (`v7`–`v17`) and reloading PostgREST schema.

## 3. Data Retention & KVKK/GDPR Hygiene
Schedule a daily cron job (Supabase `pg_cron` or Vercel Cron) calling:
```sql
SELECT public.cleanup_expired_ephemeral_data();
```
This purges WebRTC signaling rows older than 1 hour, stale typing indicators older than 5 minutes, and expired 24-hour statuses.

## 4. Incident Response Playbook (IRP)
1. **Suspected Credential / Cookie Compromise:**
   - User action: **Ayarlar → Bağlı Cihazlar → Diğer Tüm Oturumları Sonlandır** (or **Hesap Şifresi** reset via OTP) — immediately bumps `session_version` and invalidates all stolen cookies globally.
   - Operator action: Rotate `QUANTRO_SESSION_SECRET` in Vercel and redeploy to globally invalidate all sessions.
2. **Brute-Force / DDoS Spike:**
   - Verify Upstash Redis env vars are active; correlate offending IPs via structured JSON `security_audit` logs (`type: "security_audit"`) and `X-Request-Id` headers.
3. **Database Backup & Restore Drill (Monthly):**
   - Trigger Supabase PITR snapshot or `pg_dump --format=custom`, restore to a staging project, and run `node scripts/load-test.mjs <staging-url> 20 100`.
