#!/usr/bin/env node
/**
 * Quantro Messenger v17.0 — Zero-Dependency Concurrent Load & Latency Benchmark
 * Usage:
 *   node scripts/load-test.mjs http://127.0.0.1:3000 10 100
 *   (args: <baseUrl> <concurrency> <totalRequests>)
 */

if (!process.argv[2]) {
  console.error('Usage: node scripts/load-test.mjs <baseUrl> [concurrency] [totalRequests]');
  process.exit(1);
}
const baseUrl = process.argv[2].replace(/\/+$/, '');
const concurrency = Math.max(1, Math.min(200, Number(process.argv[3]) || 20));
const totalRequests = Math.max(1, Math.min(5000, Number(process.argv[4]) || 100));

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length));
  return sorted[idx];
}

async function runBenchmark() {
  const latencies = [];
  const statuses = {};
  let completed = 0;
  let errors = 0;
  const startedAt = Date.now();

  async function worker() {
    while (true) {
      const idx = completed++;
      if (idx >= totalRequests) break;
      const t0 = performance.now();
      try {
        const res = await fetch(`${baseUrl}/api/health`, { method: 'GET', redirect: 'error', signal: AbortSignal.timeout(10000) });
        await res.arrayBuffer();
        if (!res.ok) errors++;
        const dt = Math.round(performance.now() - t0);
        latencies.push(dt);
        statuses[res.status] = (statuses[res.status] || 0) + 1;
      } catch {
        errors++;
      }
    }
  }

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const elapsedSec = Math.max(0.001, (Date.now() - startedAt) / 1000);
  if (errors > 0) process.exitCode = 1;
  latencies.sort((a, b) => a - b);

  console.log(JSON.stringify({
    target: `${baseUrl}/api/health`,
    concurrency,
    totalRequests,
    elapsedSec: Number(elapsedSec.toFixed(2)),
    rps: Number((totalRequests / elapsedSec).toFixed(1)),
    errors,
    statuses,
    latencyMs: {
      p50: percentile(latencies, 50),
      p95: percentile(latencies, 95),
      p99: percentile(latencies, 99),
      max: latencies[latencies.length - 1] || 0,
    },
  }, null, 2));
}

runBenchmark().catch((err) => {
  console.error('[load-test] Fatal:', err?.message || err);
  process.exit(1);
});
