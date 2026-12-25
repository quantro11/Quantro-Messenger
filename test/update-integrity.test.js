import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { applyOtaInAppUpdate } from '../js/app-updater.js';
import { OTA_CORE_ASSETS } from '../api/updates.js';

test('all shell assets are included in the OTA download', () => {
  const shell = fs.readFileSync(new URL('../sw.js', import.meta.url), 'utf8');
  const assets = shell.split('const SHELL_ASSETS = [')[1].split('];')[0];
  const paths = Array.from(assets.matchAll(/'([^']+)'/g), match => match[1]);
  assert.deepEqual(OTA_CORE_ASSETS, [...paths, '/sw.js']);
  for (const asset of paths) assert.ok(fs.existsSync(new URL('..' + asset, import.meta.url)), asset);
});

for (const [label, status, body, type] of [
  ['HTTP error', 503, 'retry', 'text/plain'],
  ['HTML instead of JS', 200, '<html></html>', 'text/html'],
  ['empty response', 200, '', 'text/javascript'],
  ['partial response', 206, 'chunk', 'text/javascript'],
]) {
  test('OTA keeps current cache on ' + label, async t => {
    const original = globalThis.caches;
    const writes = [];
    globalThis.caches = { open: async () => ({ put: async key => writes.push(key) }) };
    t.after(() => { if (original) globalThis.caches = original; else delete globalThis.caches; });
    t.mock.method(globalThis, 'fetch', async url => url.startsWith('/index.html')
      ? new Response('index')
      : new Response(body, { status, headers: { 'Content-Type': type } }));
    const progress = [];
    await assert.rejects(applyOtaInAppUpdate({
      manifest: { ota: { assets: ['/index.html', '/js/app.js'] } },
      onProgress: e => progress.push(e.status),
    }), /Incomplete|Unexpected|Empty/);
    assert.deepEqual(writes, []);
    assert.ok(!progress.includes('done'));
  });
}

test('a complete OTA batch is written after all downloads and leaves previous caches intact', async t => {
  const original = globalThis.caches;
  const events = [];
  globalThis.caches = {
    open: async name => {
      assert.equal(name, 'quantro-messenger-v1');
      return { put: async (key, response) => events.push('put ' + key + ' ' + await response.text()) };
    },
    delete: async () => assert.fail('Only an activated worker may retire the previous cache'),
  };
  t.after(() => { if (original) globalThis.caches = original; else delete globalThis.caches; });
  t.mock.method(globalThis, 'fetch', async url => {
    const key = url.split('?')[0];
    events.push('get ' + key);
    return new Response('data');
  });
  const result = await applyOtaInAppUpdate({
    manifest: { web: { sw_cache: 'quantro-messenger-v1' }, ota: { assets: ['/index.html', '/js/app.js'] } },
  });
  assert.equal(result.fetchedCount, 2);
  assert.deepEqual(events, ['get /index.html', 'get /js/app.js', 'put /index.html data', 'put /js/app.js data']);
});
