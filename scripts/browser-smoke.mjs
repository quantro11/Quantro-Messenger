// Run with playwright-core available and CHROME_PATH set for non-Windows hosts.
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
import path from 'node:path';
const { chromium } = createRequire(import.meta.url)('playwright-core');
const root = path.resolve(import.meta.dirname, '..');
let phase = 'launch';
const deadline = setTimeout(() => { console.error('Browser timeout: ' + phase); process.exit(1); }, 60000);
const browser = await chromium.launch({
  executablePath: process.env.CHROME_PATH || 'C:/Program Files/Google/Chrome/Application/chrome.exe',
  chromiumSandbox: true,
  args: ['--disable-gpu'],
});
try {
  phase = 'create page';
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  await context.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== 'https://quantro.test') return route.abort();
    if (url.pathname === '/fixture') return route.fulfill({ contentType: 'text/html', body: '<title>Storage</title>' });
    if (url.pathname.startsWith('/api/')) return route.fulfill({ status: 401, json: { ok: false } });
    const file = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    if (!/^(?:index[.]html|manifest[.]webmanifest|(?:js|assets|css)\/[a-zA-Z0-9_.-]+)$/.test(file)) return route.abort();
    try { await route.fulfill({ path: path.join(root, file) }); } catch { await route.abort(); }
  });
  phase = 'IndexedDB upgrade';
  await page.goto('https://quantro.test/fixture');
  await page.evaluate(async () => {
    const open = indexedDB.open('quantro_messenger_v5', 1);
    open.onupgradeneeded = () => {
      const db = open.result;
      db.createObjectStore('kv').put('keep', 'marker');
      db.createObjectStore('outbox', { keyPath: 'id' }).put({ id: 'legacy', plaintextPreview: 'private' });
    };
    await new Promise((resolve, reject) => {
      open.onsuccess = () => { open.result.close(); resolve(); };
      open.onerror = () => reject(open.error);
    });
    const store = await import('/js/storage.js');
    await store.enqueueOfflineMessage({ ownerId: 'alice', payload: { content: 'wire' } });
  });
  await page.reload();
  const result = await page.evaluate(async () => {
    const store = await import('/js/storage.js');
    const marker = await store.vaultGet('marker');
    const bob = await store.listOfflineMessages('bob');
    const alice = await store.listOfflineMessages('alice');
    const legacy = await new Promise((resolve, reject) => {
      const open = indexedDB.open('quantro_messenger_v5');
      open.onsuccess = () => {
        const req = open.result.transaction('outbox').objectStore('outbox').get('legacy');
        req.onsuccess = () => { open.result.close(); resolve(req.result); };
        req.onerror = () => reject(req.error);
      };
    });
    const ids = [];
    await store.flushOfflineOutbox(async row => { ids.push(row.payload.client_id); throw Error('lost response'); }, 'alice');
    await store.flushOfflineOutbox(async row => { ids.push(row.payload.client_id); }, 'alice');
    return [marker, bob.length, alice.length, legacy, Boolean(ids[0]) && ids[0] === ids[1], (await store.listOfflineMessages('alice')).length];
  });
  assert.deepEqual(result, ['keep', 0, 1, { id: 'legacy' }, true, 0]);
  console.log('IndexedDB migration, reload, account separation, retry and cleanup passed');
  phase = 'app startup';
  await page.goto('https://quantro.test/');
  await page.waitForLoadState('networkidle');
  await page.locator('#demo-submit').waitFor({ state: 'attached', timeout: 5000 });
  assert.deepEqual(errors, []);
  console.log('Browser entry point loaded');
} finally {
  await browser.close();
  clearTimeout(deadline);
}
