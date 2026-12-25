import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  STORY_PAYLOAD_PREFIX,
  decodeStoryPayload,
  encodeStoryPayload,
  formatVoiceDuration,
  isStoryOwnerMuted,
  summarizeStoryPayload,
  validateStoryMediaUrl,
} from '../js/story-studio.js';
import { validateStoryContent } from '../api/settings.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const SAMPLE_JPEG = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAA==';
const SAMPLE_WEBM = 'data:audio/webm;codecs=opus;base64,GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQRChYECGFOAZwH/';

test('Story Studio encodes & decodes text, photo, and voice payloads safely', () => {
  // Plain text with default sans font remains backward-compatible plain text
  const plain = encodeStoryPayload({ kind: 'text', text: 'Merhaba Quantro', font: 'sans' });
  assert.equal(plain, 'Merhaba Quantro');
  assert.deepEqual(decodeStoryPayload(plain), {
    kind: 'text',
    text: 'Merhaba Quantro',
    caption: '',
    font: 'sans',
    mediaDataUrl: null,
    durationSec: 0,
  });

  // Rich serif text uses QST1 prefix
  const serif = encodeStoryPayload({ kind: 'text', text: 'Editorial not', font: 'serif' });
  assert.ok(serif.startsWith(STORY_PAYLOAD_PREFIX));
  assert.equal(decodeStoryPayload(serif).font, 'serif');
  assert.equal(decodeStoryPayload(serif).text, 'Editorial not');

  // Photo status
  const photo = encodeStoryPayload({ kind: 'photo', mediaDataUrl: SAMPLE_JPEG, caption: 'Gün batımı' });
  assert.ok(photo.startsWith(STORY_PAYLOAD_PREFIX));
  const decPhoto = decodeStoryPayload(photo);
  assert.equal(decPhoto.kind, 'photo');
  assert.equal(decPhoto.mediaDataUrl, SAMPLE_JPEG);
  assert.equal(decPhoto.caption, 'Gün batımı');
  assert.equal(summarizeStoryPayload(decPhoto), '📷 Gün batımı');

  // Voice status
  const voice = encodeStoryPayload({ kind: 'voice', mediaDataUrl: SAMPLE_WEBM, durationSec: 18, caption: 'Kısa sesli not' });
  assert.ok(voice.startsWith(STORY_PAYLOAD_PREFIX));
  const decVoice = decodeStoryPayload(voice);
  assert.equal(decVoice.kind, 'voice');
  assert.equal(decVoice.mediaDataUrl, SAMPLE_WEBM);
  assert.equal(decVoice.durationSec, 18);
  assert.equal(formatVoiceDuration(18), '0:18');
  assert.ok(summarizeStoryPayload(decVoice).includes('0:18'));
});

test('Story Studio & API validateStoryContent block SVG/XSS/oversized media payloads', () => {
  const svgXss = 'data:image/svg+xml;base64,PHN2ZyBvbmxvYWQ9YWxlcnQoMSk+PC9zdmc+';
  const jsUri = 'javascript:alert(1)';
  assert.equal(validateStoryMediaUrl('photo', svgXss), null);
  assert.equal(validateStoryMediaUrl('photo', jsUri), null);
  assert.equal(validateStoryMediaUrl('voice', 'data:text/html;base64,PGh0bWw+'), null);
  assert.throws(() => encodeStoryPayload({ kind: 'photo', mediaDataUrl: svgXss }));

  // Defense-in-depth: even if tampered QST1 JSON reaches decodeStoryPayload, mediaDataUrl is stripped
  const tampered = STORY_PAYLOAD_PREFIX + JSON.stringify({ k: 'photo', c: 'test', m: svgXss });
  const dec = decodeStoryPayload(tampered);
  assert.equal(dec.mediaDataUrl, null);
  assert.equal(dec.kind, 'text');

  // Server-side API validation
  assert.equal(validateStoryContent(tampered), null);
  assert.equal(validateStoryContent(STORY_PAYLOAD_PREFIX + JSON.stringify({ k: 'voice', m: SAMPLE_WEBM, d: 99 })), null);
  assert.ok(validateStoryContent(encodeStoryPayload({ kind: 'photo', mediaDataUrl: SAMPLE_JPEG, caption: 'OK' })));
  assert.ok(validateStoryContent(encodeStoryPayload({ kind: 'voice', mediaDataUrl: SAMPLE_WEBM, durationSec: 12 })));
  assert.ok(validateStoryContent('Normal metin durumu'));
  assert.equal(validateStoryContent('x'.repeat(501)), null);
});

test('Story muting helper works cleanly', () => {
  assert.equal(isStoryOwnerMuted('uid-1', ['uid-1', 'uid-2']), true);
  assert.equal(isStoryOwnerMuted('uid-3', ['uid-1', 'uid-2']), false);
});

test('v33 SQL migration has FORCE RLS, auth.uid(), zero dynamic EXECUTE, and is registered in migrate.mjs', () => {
  const sqlPath = path.join(ROOT, 'sql', 'v33_rich_status_stories.sql');
  const sql = fs.readFileSync(sqlPath, 'utf8');
  assert.match(sql, /FORCE ROW LEVEL SECURITY/i);
  assert.match(sql, /auth\.uid\(\)/i);
  assert.match(sql, /record_status_view/i);
  assert.match(sql, /list_status_viewers/i);
  assert.match(sql, /150000/);
  assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);

  const migrate = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
  assert.ok(migrate.includes('v33_rich_status_stories.sql'));

  const sw = fs.readFileSync(path.join(ROOT, 'sw.js'), 'utf8');
  assert.ok(sw.includes('/js/story-studio.js'));
});
