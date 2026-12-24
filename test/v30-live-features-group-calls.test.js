import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(import.meta.dirname, '..');

import {
  buildLiveLocationPayload,
  createLinkPreviewClient,
  extractFirstHttpsUrl,
  formatLiveLocationStatus,
} from '../js/live-features.js';
import { GROUP_CALL_MAX_PEERS, GroupCallManager } from '../js/group-call.js';

describe('Quantro v26.5 — Link Previews, Live Location & Group Conference Calls', () => {
  it('extractFirstHttpsUrl extracts only safe public HTTPS URLs and ignores HTTP/IP/localhost', () => {
    assert.equal(extractFirstHttpsUrl('Şuna bak: https://quantro-messenger.vercel.app/tanitim.'), 'https://quantro-messenger.vercel.app/tanitim');
    assert.equal(extractFirstHttpsUrl('http://insecure.example.com'), null);
    assert.equal(extractFirstHttpsUrl('https://127.0.0.1/secret'), null);
    assert.equal(extractFirstHttpsUrl('https://localhost/admin'), null);
    assert.equal(extractFirstHttpsUrl('Sadece düz metin'), null);
  });

  it('createLinkPreviewClient caches previews so each URL is fetched at most once', async () => {
    let calls = 0;
    const mockFetch = async (_path, opts) => {
      calls++;
      return { ok: true, preview: { url: opts.body.url, host: 'example.com', title: 'Example', description: 'Desc' } };
    };
    const getPreview = createLinkPreviewClient(mockFetch);
    const p1 = await getPreview('https://example.com/news');
    const p2 = await getPreview('https://example.com/news');
    assert.equal(calls, 1);
    assert.equal(p1.title, 'Example');
    assert.deepEqual(p1, p2);
  });

  it('buildLiveLocationPayload & formatLiveLocationStatus validate coordinates and track expiry accurately', () => {
    const now = Date.parse('2026-12-24T12:00:00Z');
    const raw = buildLiveLocationPayload({ label: 'Kadıköy', lat: 40.9909, lng: 29.0293, durationMin: 15, nowMs: now });
    const obj = JSON.parse(raw);
    assert.equal(obj.__qrsa_type, 'live_location');
    assert.equal(obj.durationMin, 15);
    assert.equal(obj.label, 'Kadıköy');

    const active = formatLiveLocationStatus(obj.expiresAt, now + 5 * 60_000);
    assert.equal(active.active, true);
    assert.match(active.label, /10 dk/);

    const expired = formatLiveLocationStatus(obj.expiresAt, now + 20 * 60_000);
    assert.equal(expired.active, false);

    assert.throws(() => buildLiveLocationPayload({ lat: 999, lng: 29, durationMin: 15 }));
  });

  it('GroupCallManager joins a group room, caps peers at 6, toggles mute/camera, and cleans up on leave', async () => {
    const signals = [];
    let lastList = [];
    const mgr = new GroupCallManager({
      sendSignal: async (s) => { signals.push(s); },
      fetchIceConfig: async () => ({ iceServers: [{ urls: 'stun:stun.cloudflare.com:3478' }] }),
      onParticipantsChange: (list) => { lastList = list; },
    });

    const members = Array.from({ length: 10 }, (_, i) => ({ user_id: `u-${i}`, display_name: `Üye ${i}` }));
    const res = await mgr.join({ roomId: 'room-1', myId: 'u-0', myName: 'Onur', callType: 'audio', memberPeers: members });
    assert.equal(res.joined, true);
    assert.equal(res.peerTargets, GROUP_CALL_MAX_PEERS - 1);
    assert.equal(mgr.active, true);
    assert.equal(lastList.length, GROUP_CALL_MAX_PEERS);

    assert.equal(mgr.toggleMute(), true);
    assert.equal(mgr.toggleCamera(), false);

    mgr.leave();
    assert.equal(mgr.active, false);
    assert.equal(lastList.length, 0);
    assert.ok(signals.some((s) => s.signal_type === 'hangup' && s.payload?.groupMesh === true));
  });

  it('Windows desktop .exe binary is a valid PE executable matching SHA-256 in releases/latest.json', () => {
    const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'releases', 'latest.json'), 'utf8'));
    assert.ok(manifest.windows?.sha256?.length === 64);
    const exePath = path.join(ROOT, 'downloads', 'quantro-messenger-latest.exe');
    const bytes = fs.readFileSync(exePath);
    assert.equal(bytes[0], 0x4d); // 'M'
    assert.equal(bytes[1], 0x5a); // 'Z'
    const actualSha = crypto.createHash('sha256').update(bytes).digest('hex');
    assert.equal(actualSha, manifest.windows.sha256);
    assert.equal(bytes.length, manifest.windows.size_bytes);
  });
});
