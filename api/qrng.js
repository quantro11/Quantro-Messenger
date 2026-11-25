import { randomBytes } from 'node:crypto';

const ANU_URL = 'https://qrng.anu.edu.au/API/jsonI.php';

export function calculateShannonEntropy(bytes) {
  if (!bytes || !bytes.length) return 0;
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]]++;
  }
  let entropy = 0;
  const len = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (counts[i] === 0) continue;
    const p = counts[i] / len;
    entropy -= p * Math.log2(p);
  }
  return Number(entropy.toFixed(4));
}

export async function fetchQuantumEntropy(byteLength = 32, fetchImpl = globalThis.fetch) {
  const safeLen = Math.max(16, Math.min(256, Number(byteLength) || 32));
  const localCsprng = randomBytes(safeLen);
  let source = 'csprng-fallback';
  let rawQuantum = null;

  if (typeof fetchImpl === 'function') {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const resp = await fetchImpl(`${ANU_URL}?length=${safeLen}&type=uint8`, {
        signal: controller.signal,
        headers: { Accept: 'application/json' },
      });
      if (resp.ok) {
        const json = await resp.json();
        if (json && json.success === true && Array.isArray(json.data) && json.data.length === safeLen) {
          rawQuantum = Uint8Array.from(json.data.map((n) => Number(n) & 0xff));
          source = 'anu-quantum-mixed';
        }
      }
    } catch {
      // Network timeout or ANU rate limit — fall back cleanly to OS CSPRNG
    } finally {
      clearTimeout(timer);
    }
  }

  // Always XOR with local OS CSPRNG so entropy is at least as strong as CSPRNG
  const mixed = new Uint8Array(safeLen);
  for (let i = 0; i < safeLen; i++) {
    mixed[i] = rawQuantum ? (rawQuantum[i] ^ localCsprng[i]) : localCsprng[i];
  }

  return {
    source,
    length: safeLen,
    hex: Buffer.from(mixed).toString('hex'),
    base64: Buffer.from(mixed).toString('base64'),
    shannon_entropy_bits_per_byte: calculateShannonEntropy(mixed),
    timestamp: new Date().toISOString(),
  };
}

export default async function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'POST') {
    res.setHeader('Allow', 'GET, POST');
    return res.status(405).json({ error: 'Method Not Allowed' });
  }

  const rawLen = req.query?.length ?? req.body?.length ?? 32;
  const parsed = Number.parseInt(String(rawLen), 10);
  if (Number.isNaN(parsed) || parsed < 16 || parsed > 256) {
    return res.status(400).json({ error: 'length must be an integer between 16 and 256' });
  }

  const payload = await fetchQuantumEntropy(parsed);
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  return res.status(200).json(payload);
}
