/**
 * Quantro Messenger v25.0 — Cryptographically Verified Payment Webhook Receiver
 * Supports Stripe (HMAC-SHA256), Paddle Billing (HMAC-SHA256), and iyzico (HMAC-SHA256 V3).
 * - Uses crypto.timingSafeEqual + replay window tolerance (300s)
 * - Never trusts unverified payloads; never allows client self-upgrades
 * - Persists verified entitlements idempotently via PostgreSQL apply_verified_billing_event()
 */

import crypto from 'node:crypto';
import { applySecurityHeaders, validateUuid } from './_security.js';

const REPLAY_WINDOW_SEC = 300;
const VALID_TIERS = new Set(['free', 'pro', 'teams', 'sovereign']);

function timingSafeHexEqual(aHex, bHex) {
  const a = String(aHex || '').trim().toLowerCase();
  const b = String(bHex || '').trim().toLowerCase();
  if (!a || !b || a.length !== b.length || !/^[0-9a-f]+$/.test(a) || !/^[0-9a-f]+$/.test(b)) {
    return false;
  }
  return crypto.timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
}

export function verifyStripeWebhookSignature(rawBody, sigHeader, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!rawBody || !sigHeader || !secret) return { ok: false, reason: 'missing_params' };
  const parts = String(sigHeader).split(',').map((s) => s.trim());
  let ts = 0;
  const v1Sigs = [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx);
    const v = part.slice(idx + 1);
    if (k === 't') ts = Number.parseInt(v, 10);
    if (k === 'v1') v1Sigs.push(v);
  }
  if (!Number.isFinite(ts) || ts <= 0 || !v1Sigs.length) return { ok: false, reason: 'malformed_header' };
  if (Math.abs(nowSec - ts) > REPLAY_WINDOW_SEC) return { ok: false, reason: 'replay_window_exceeded' };

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${ts}.${rawBody}`, 'utf8')
    .digest('hex');

  const matched = v1Sigs.some((sig) => timingSafeHexEqual(sig, expected));
  return matched ? { ok: true, timestamp: ts } : { ok: false, reason: 'signature_mismatch' };
}

export function verifyPaddleWebhookSignature(rawBody, sigHeader, secret, nowSec = Math.floor(Date.now() / 1000)) {
  if (!rawBody || !sigHeader || !secret) return { ok: false, reason: 'missing_params' };
  const parts = String(sigHeader).split(';').map((s) => s.trim());
  let ts = 0;
  const h1Sigs = [];
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx);
    const v = part.slice(idx + 1);
    if (k === 'ts') ts = Number.parseInt(v, 10);
    if (k === 'h1') h1Sigs.push(v);
  }
  if (!Number.isFinite(ts) || ts <= 0 || !h1Sigs.length) return { ok: false, reason: 'malformed_header' };
  if (Math.abs(nowSec - ts) > REPLAY_WINDOW_SEC) return { ok: false, reason: 'replay_window_exceeded' };

  const expected = crypto
    .createHmac('sha256', secret)
    .update(`${ts}:${rawBody}`, 'utf8')
    .digest('hex');

  const matched = h1Sigs.some((sig) => timingSafeHexEqual(sig, expected));
  return matched ? { ok: true, timestamp: ts } : { ok: false, reason: 'signature_mismatch' };
}

export function verifyIyzicoWebhookSignature(payloadObj, sigHeader, secretKey) {
  if (!payloadObj || typeof payloadObj !== 'object' || !sigHeader || !secretKey) {
    return { ok: false, reason: 'missing_params' };
  }
  const eventType = String(payloadObj.iyziEventType || '');
  const paymentId = String(payloadObj.paymentId || payloadObj.subscriptionReferenceCode || '');
  const convId = String(payloadObj.paymentConversationId || payloadObj.customerReferenceCode || '');
  const status = String(payloadObj.status || '');
  if (!eventType || !paymentId) return { ok: false, reason: 'malformed_payload' };

  const keyInput = `${secretKey}${eventType}${paymentId}${convId}${status}`;
  const expected = crypto.createHmac('sha256', secretKey).update(keyInput, 'utf8').digest('hex');
  return timingSafeHexEqual(sigHeader, expected)
    ? { ok: true }
    : { ok: false, reason: 'signature_mismatch' };
}

export function normalizeWebhookEntitlement(provider, payload) {
  if (!payload || typeof payload !== 'object') return null;

  if (provider === 'stripe') {
    const type = String(payload.type || '');
    const obj = payload.data?.object || {};
    const uid = validateUuid(obj.client_reference_id || obj.metadata?.user_id || '');
    const rawTier = String(obj.metadata?.plan_tier || 'pro').toLowerCase();
    const tier = VALID_TIERS.has(rawTier) ? rawTier : 'pro';
    const seats = Math.max(1, Math.min(5000, Number(obj.metadata?.seats || 1) || 1));
    const amountMinor = Math.max(0, Number(obj.amount_total || obj.plan?.amount || 0) || 0);
    const currency = String(obj.currency || 'TRY').toUpperCase().slice(0, 8);
    if (!uid) return null;
    let status = 'paid';
    if (type === 'customer.subscription.deleted') status = 'canceled';
    else if (type === 'invoice.payment_failed') status = 'past_due';
    else if (!['checkout.session.completed', 'customer.subscription.updated', 'invoice.paid'].includes(type)) return null;
    return {
      provider: 'stripe',
      eventId: String(payload.id || `stripe_${Date.now()}`).slice(0, 120),
      userId: uid,
      planTier: status === 'canceled' ? 'free' : tier,
      seats,
      amountMinor,
      currency,
      status,
    };
  }

  if (provider === 'paddle') {
    const type = String(payload.event_type || '');
    const data = payload.data || {};
    const custom = data.custom_data || {};
    const uid = validateUuid(custom.user_id || '');
    const rawTier = String(custom.plan_tier || 'pro').toLowerCase();
    const tier = VALID_TIERS.has(rawTier) ? rawTier : 'pro';
    const seats = Math.max(1, Math.min(5000, Number(custom.seats || data.items?.[0]?.quantity || 1) || 1));
    const amountMinor = Math.max(0, Number(data.details?.totals?.total || 0) || 0);
    const currency = String(data.currency_code || 'USD').toUpperCase().slice(0, 8);
    if (!uid) return null;
    let status = 'active';
    if (type === 'subscription.canceled') status = 'canceled';
    else if (type === 'subscription.past_due') status = 'past_due';
    else if (!['subscription.activated', 'subscription.updated', 'transaction.completed'].includes(type)) return null;
    return {
      provider: 'paddle',
      eventId: String(payload.event_id || `paddle_${Date.now()}`).slice(0, 120),
      userId: uid,
      planTier: status === 'canceled' ? 'free' : tier,
      seats,
      amountMinor,
      currency,
      status,
    };
  }

  if (provider === 'iyzico') {
    const uid = validateUuid(payload.user_id || payload.paymentConversationId || '');
    const rawTier = String(payload.plan_tier || 'pro').toLowerCase();
    const tier = VALID_TIERS.has(rawTier) ? rawTier : 'pro';
    const seats = Math.max(1, Math.min(5000, Number(payload.seats || 1) || 1));
    const st = String(payload.status || '').toUpperCase();
    if (!uid) return null;
    const status = st === 'SUCCESS' ? 'paid' : (st === 'CANCELED' ? 'canceled' : null);
    if (!status) return null;
    return {
      provider: 'iyzico',
      eventId: String(payload.iyziReferenceCode || payload.paymentId || `iyz_${Date.now()}`).slice(0, 120),
      userId: uid,
      planTier: status === 'canceled' ? 'free' : tier,
      seats,
      amountMinor: Math.max(0, Math.round(Number(payload.paidPrice || 0) * 100) || 0),
      currency: String(payload.currency || 'TRY').toUpperCase().slice(0, 8),
      status,
    };
  }

  return null;
}

async function persistEntitlementToPostgres(ent) {
  const connStr = (
    process.env.POSTGRES_URL_NON_POOLING
    || process.env.POSTGRES_URL
    || process.env.DATABASE_URL
    || ''
  ).trim();
  if (!connStr) return { persisted: false, reason: 'no_postgres_url' };

  const pg = await import('pg');
  const Client = pg.Client || pg.default?.Client;
  const client = new Client({
    connectionString: connStr.replace(/[?&](sslmode|supa)=[^&]*/gi, ''),
    ssl: { rejectUnauthorized: false },
    connectionTimeoutMillis: 10_000,
  });
  try {
    await client.connect();
    const { rows } = await client.query(
      'SELECT public.apply_verified_billing_event($1,$2,$3,$4,$5,$6,$7,$8) AS result',
      [ent.provider, ent.eventId, ent.userId, ent.planTier, ent.seats, ent.amountMinor, ent.currency, ent.status],
    );
    return { persisted: true, result: rows?.[0]?.result || null };
  } finally {
    await client.end().catch(() => {});
  }
}

async function readRawBody(req, maxBytes = 256 * 1024) {
  if (typeof req.rawBody === 'string') return req.rawBody;
  if (typeof req.body === 'string') return req.body;
  if (Buffer.isBuffer(req.body)) return req.body.toString('utf8');
  if (req.body && typeof req.body === 'object') return JSON.stringify(req.body);
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) throw new Error('Payload too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}

export const config = { api: { bodyParser: false } };

export default async function handler(req, res) {
  applySecurityHeaders(req, res);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');

  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, error: 'Method Not Allowed' });
  }

  try {
    const rawBody = await readRawBody(req);
    let parsed;
    try {
      parsed = JSON.parse(rawBody);
    } catch {
      return res.status(400).json({ ok: false, error: 'Invalid JSON payload' });
    }

    const stripeSig = req.headers?.['stripe-signature'];
    const paddleSig = req.headers?.['paddle-signature'];
    const iyzSig = req.headers?.['x-iyz-signature-v3'];

    let provider = null;
    if (stripeSig) {
      const secret = (process.env.STRIPE_WEBHOOK_SECRET || '').trim();
      if (!secret) return res.status(503).json({ ok: false, error: 'Stripe webhook secret not configured' });
      const check = verifyStripeWebhookSignature(rawBody, stripeSig, secret);
      if (!check.ok) return res.status(401).json({ ok: false, error: `Invalid Stripe signature (${check.reason})` });
      provider = 'stripe';
    } else if (paddleSig) {
      const secret = (process.env.PADDLE_WEBHOOK_SECRET || '').trim();
      if (!secret) return res.status(503).json({ ok: false, error: 'Paddle webhook secret not configured' });
      const check = verifyPaddleWebhookSignature(rawBody, paddleSig, secret);
      if (!check.ok) return res.status(401).json({ ok: false, error: `Invalid Paddle signature (${check.reason})` });
      provider = 'paddle';
    } else if (iyzSig) {
      const secret = (process.env.IYZICO_SECRET_KEY || '').trim();
      if (!secret) return res.status(503).json({ ok: false, error: 'iyzico secret key not configured' });
      const check = verifyIyzicoWebhookSignature(parsed, iyzSig, secret);
      if (!check.ok) return res.status(401).json({ ok: false, error: `Invalid iyzico signature (${check.reason})` });
      provider = 'iyzico';
    } else {
      return res.status(401).json({ ok: false, error: 'Missing payment webhook signature header' });
    }

    const ent = normalizeWebhookEntitlement(provider, parsed);
    if (!ent) {
      return res.status(200).json({ ok: true, ignored: true, provider });
    }

    const dbRes = await persistEntitlementToPostgres(ent);
    return res.status(200).json({ ok: true, provider, entitlement: ent, db: dbRes });
  } catch (err) {
    return res.status(500).json({ ok: false, error: err?.message || 'Webhook processing error' });
  }
}
