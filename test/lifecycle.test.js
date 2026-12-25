import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import { HighScaleRealtimeClient } from '../js/realtime-client.js';

function replace(t, key, value) {
  const original = Object.getOwnPropertyDescriptor(globalThis, key);
  Object.defineProperty(globalThis, key, { configurable: true, value });
  t.after(() => {
    if (original) Object.defineProperty(globalThis, key, original);
    else delete globalThis[key];
  });
}

test('late lock grant cannot restart a stopped client', t => {
  let grant;
  replace(t, 'navigator', { locks: { request: async (_, opts, cb) => { grant = cb; } } });
  replace(t, 'BroadcastChannel', undefined);
  const client = new HighScaleRealtimeClient({});
  client.start();
  client.stop();
  grant({});
  assert.equal(client.isLeader, false);
});

test('old SSE events cannot update or disconnect a replacement stream', t => {
  replace(t, 'navigator', {});
  replace(t, 'BroadcastChannel', undefined);
  replace(t, 'EventSource', class {
    addEventListener(name, cb) { this[name] = cb; }
    close() {}
  });
  const rooms = [];
  const client = new HighScaleRealtimeClient({ getStreamUrl: () => '/events', onRooms: r => rooms.push(r) });
  t.after(() => client.stop());
  client.start();
  const old = client.es;
  client.restart();
  const current = client.es;
  old.rooms({ data: '1' });
  old.onerror();
  current.rooms({ data: '2' });
  assert.equal(client.es, current);
  assert.deepEqual(rooms, [2]);
});

test('migration stops on SQL failure without retrying another database or reloading schema', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'quantro-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, 'scripts'));
  fs.cpSync(new URL('../sql/', import.meta.url), path.join(dir, 'sql'), { recursive: true });
  const script = path.join(dir, 'scripts/migrate.mjs');
  fs.copyFileSync(new URL('../scripts/migrate.mjs', import.meta.url), script);
  fs.mkdirSync(path.join(dir, 'node_modules/pg'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'node_modules/pg/index.js'), `
    exports.Client = class {
      constructor(options) {
        if (options.ssl.rejectUnauthorized !== true || /sslmode|ssl=false/.test(options.connectionString)) {
          throw new Error('Invalid TLS options');
        }
      }
      async connect() { console.log('CONNECTED'); }
      async query() { console.log('QUERY'); throw new Error('private details'); }
      async end() { console.log('CLOSED'); }
    };
  `);
  const env = { SystemRoot: process.env.SystemRoot || '', POSTGRES_URL: 'postgres://fake/a?sslmode=disable&ssl=false', DATABASE_URL: 'postgres://fake/b' };
  const run = (...args) => spawnSync(process.execPath, [script, ...args], { encoding: 'utf8', env });
  const result = run();
  assert.equal(result.status, 1);
  assert.match(result.stderr, /v7_whatsapp_parity.sql failed/);
  assert.doesNotMatch(result.stderr, /private details/);
  assert.deepEqual(result.stdout.match(/CONNECTED|QUERY|CLOSED/g), ['CONNECTED', 'QUERY', 'CLOSED']);
  const stage = run('--stage-only');
  assert.equal(stage.status, 0);
  assert.doesNotMatch(stage.stdout, /CONNECTED/);
});
