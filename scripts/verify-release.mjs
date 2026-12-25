import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { APP_VERSION, APP_VERSION_CODE } from '../js/app-updater.js';

const root = path.resolve(import.meta.dirname, '..');
const text = name => fs.readFileSync(path.join(root, name), 'utf8');
const manifest = JSON.parse(text('releases/latest.json'));
assert.deepEqual(JSON.parse(text('tanitim/downloads/release-manifest.json')), manifest);
assert.equal(manifest.latest_version, APP_VERSION);
assert.equal(manifest.version_code, APP_VERSION_CODE);
assert.equal(manifest.web.sw_cache, text('sw.js').match(/const CACHE_NAME = '([^']+)'/)[1]);

for (const [type, ext, file] of [['apk', 'apk', 'SHA256SUMS.txt'], ['windows', 'exe', 'WINDOWS-SHA256SUMS.txt']]) {
  const release = manifest[type];
  const latest = 'quantro-messenger-latest.' + ext;
  assert.match(release.filename, /^quantro-messenger-v\d+\.\d+\.\d+\.(apk|exe)$/);
  assert.ok(release.filename.endsWith('.' + ext));
  assert.equal(release.url, '/downloads/' + release.filename);
  assert.equal(release.latest_url, '/downloads/' + latest);
  const sums = text('downloads/' + file).trim();
  assert.equal(sums, text('tanitim/downloads/' + file).trim());
  const entries = new Map();
  for (const line of sums.split(/\r?\n/)) {
    const match = /^([a-f0-9]{64})\s+([\w.-]+)$/.exec(line);
    assert.ok(match && !entries.has(match[2]), 'Invalid or duplicate checksum row');
    const [, expected, name] = match;
    entries.set(name, expected);
    assert.ok(name.endsWith('.' + ext));
    for (const dir of ['downloads', 'tanitim/downloads']) {
      // Promo site only serves the rolling Windows installer.
      if (type === 'windows' && dir === 'tanitim/downloads' && name !== latest) continue;
      const bytes = fs.readFileSync(path.join(root, dir, name));
      assert.equal(createHash('sha256').update(bytes).digest('hex'), expected, dir + '/' + name);
      if (name === release.filename || name === latest) assert.equal(bytes.length, release.size_bytes);
    }
  }
  assert.equal(entries.get(release.filename), release.sha256);
  assert.equal(entries.get(latest), release.sha256);
  assert.ok(release.sha256);
}
console.log('[release] Android, Windows and service worker metadata verified.');
