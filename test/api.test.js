import test from 'node:test';
import assert from 'node:assert/strict';

import qrngHandler, { calculateShannonEntropy, fetchQuantumEntropy } from '../api/qrng.js';
import healthHandler from '../api/health.js';

function createMockRes() {
  const headers = {};
  return {
    statusCode: 200,
    headers,
    body: null,
    setHeader(k, v) { headers[k.toLowerCase()] = v; },
    status(code) { this.statusCode = code; return this; },
    json(data) { this.body = data; return this; },
  };
}

test('api/health returns 200 with QRSA1 crypto capabilities and rejects POST', () => {
  const resGet = createMockRes();
  healthHandler({ method: 'GET' }, resGet);
  assert.equal(resGet.statusCode, 200);
  assert.equal(resGet.body.ok, true);
  assert.equal(resGet.body.crypto.protocol, 'QRSA1');
  assert.equal(resGet.headers['cache-control'], 'no-store');

  const resPost = createMockRes();
  healthHandler({ method: 'POST' }, resPost);
  assert.equal(resPost.statusCode, 405);
});

test('api/qrng mixes ANU quantum bytes when upstream responds', async () => {
  const fakeFetch = async () => ({
    ok: true,
    json: async () => ({
      success: true,
      data: Array.from({ length: 32 }, (_, i) => (i * 7 + 13) & 0xff),
    }),
  });
  const out = await fetchQuantumEntropy(32, fakeFetch);
  assert.equal(out.source, 'anu-quantum-mixed');
  assert.equal(out.length, 32);
  assert.equal(out.hex.length, 64);
  assert.ok(out.shannon_entropy_bits_per_byte > 3.5);
});

test('api/qrng falls back cleanly to CSPRNG when ANU is unreachable', async () => {
  const failingFetch = async () => { throw new Error('network down'); };
  const out = await fetchQuantumEntropy(32, failingFetch);
  assert.equal(out.source, 'csprng-fallback');
  assert.equal(out.length, 32);
  assert.equal(out.hex.length, 64);
});

test('api/qrng HTTP handler validates length parameter and HTTP method', async () => {
  const badLen = createMockRes();
  await qrngHandler({ method: 'GET', query: { length: '5' } }, badLen);
  assert.equal(badLen.statusCode, 400);

  const badMethod = createMockRes();
  await qrngHandler({ method: 'DELETE', query: {} }, badMethod);
  assert.equal(badMethod.statusCode, 405);

  const good = createMockRes();
  await qrngHandler({ method: 'GET', query: { length: '32' } }, good);
  assert.equal(good.statusCode, 200);
  assert.equal(good.body.length, 32);
  assert.equal(good.headers['cache-control'], 'no-store');
});

test('calculateShannonEntropy returns 0 for constant array and > 4 for random', () => {
  assert.equal(calculateShannonEntropy(new Uint8Array(32)), 0);
  assert.ok(calculateShannonEntropy(Uint8Array.from({ length: 64 }, (_, i) => i)) === 6);
});
