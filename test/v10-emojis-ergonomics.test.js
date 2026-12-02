import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

import { validateEmoji } from '../api/_security.js';
import healthHandler from '../api/health.js';
import {
  ALL_EMOJI_CATEGORIES,
  SKIN_TONES,
  TOTAL_EMOJI_COUNT,
  applySkinTone,
  countStandaloneEmojis,
  matchEmojiShortcode,
  searchEmojis,
} from '../js/emoji-data.js';

const ROOT = path.resolve(import.meta.dirname, '..');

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

test('v10 Complete Offline Emoji Library provides 1,800+ emojis across all 9 categories and EVERY SINGLE ONE passes backend validateEmoji()', () => {
  assert.equal(ALL_EMOJI_CATEGORIES.length, 9);
  assert.ok(TOTAL_EMOJI_COUNT >= 1800, `Expected >= 1800 emojis, got ${TOTAL_EMOJI_COUNT}`);

  let invalid = 0;
  for (const cat of ALL_EMOJI_CATEGORIES) {
    assert.ok(cat.items.length >= 100, `Category ${cat.id} should have >= 100 emojis`);
    for (const emoji of cat.items) {
      if (!validateEmoji(emoji)) invalid++;
    }
  }
  assert.equal(invalid, 0, 'Every emoji in the picker must pass backend validateEmoji()');

  const flagsCat = ALL_EMOJI_CATEGORIES.find((c) => c.id === 'flags');
  assert.ok(flagsCat.items.includes('🇹🇷'));
  assert.ok(flagsCat.items.includes('🇦🇿'));
  assert.ok(flagsCat.items.length >= 200);
});

test('v10 validateEmoji() accepts arbitrary Unicode emojis (ZWJ, skin tones, flags, keycaps) and strictly blocks XSS, SQLi, text, and multi-emoji spam', () => {
  const valid = ['🔥', '🇹🇷', '❤️‍🔥', '👨‍👩‍👧‍👦', '👍🏽', '🫶🏻', '1️⃣', '🧿', '🏴󠁧󠁢󠁥󠁮󠁧󠁿', '🚀', '☕'];
  for (const e of valid) {
    assert.equal(validateEmoji(e), e, `Expected valid emoji: ${e}`);
  }

  const invalid = [
    '', ' ', 'abc', '123', '<img src=x>', "'; DROP TABLE--",
    '👍a', '👍👍', '🔥 ❤️', 'javascript:alert(1)',
  ];
  for (const bad of invalid) {
    assert.equal(validateEmoji(bad), null, `Expected invalid emoji rejection: ${bad}`);
  }
});

test('v10 Skin tone modifier, Turkish+English emoji search, :shortcode autocomplete, and Jumbo Emoji detector work accurately', () => {
  assert.equal(SKIN_TONES.length, 6);
  assert.equal(applySkinTone('👍', '\u{1F3FD}'), '👍🏽');
  assert.equal(applySkinTone('👍🏽', ''), '👍');
  // Non-skin-tone emojis stay untouched
  assert.equal(applySkinTone('🔥', '\u{1F3FD}'), '🔥');
  assert.equal(applySkinTone('👨‍👩‍👧‍👦', '\u{1F3FD}'), '👨‍👩‍👧‍👦');

  // Bilingual Turkish + English search
  assert.ok(searchEmojis('türkiye').includes('🇹🇷'));
  assert.ok(searchEmojis('kalp').includes('❤️'));
  assert.ok(searchEmojis('ateş').includes('🔥'));
  assert.ok(searchEmojis('fire').includes('🔥'));
  assert.ok(searchEmojis('nazar').includes('🧿'));

  // :shortcode autocomplete
  const ac = matchEmojiShortcode('Merhaba :kalp');
  assert.ok(ac);
  assert.equal(ac.replaceLength, 5);
  assert.ok(ac.matches.some((m) => m.emoji === '❤️'));
  assert.equal(matchEmojiShortcode('saat 12:30'), null);

  // Jumbo emoji detection (1..3 standalone emojis only)
  assert.equal(countStandaloneEmojis('🔥'), 1);
  assert.equal(countStandaloneEmojis('🇹🇷❤️'), 2);
  assert.equal(countStandaloneEmojis('😂🔥🚀'), 3);
  assert.equal(countStandaloneEmojis('😂😂😂😂'), 0);
  assert.equal(countStandaloneEmojis('Selam 🔥'), 0);
  assert.equal(countStandaloneEmojis('123'), 0);
});

test('v10 Health API reports version 10.0.0 + all_unicode_emoji_reactions and SQL migration enforces FORCE RLS + zero dynamic EXECUTE', () => {
  const res = createMockRes();
  healthHandler({ method: 'GET' }, res);
  assert.equal(res.statusCode, 200);
  assert.equal(res.body.version, '10.0.0');
  assert.equal(res.body.capabilities.all_unicode_emoji_reactions, true);

  const v10Sql = fs.readFileSync(path.join(ROOT, 'sql/v10_all_emojis_ergonomics.sql'), 'utf8');
  const fullSql = fs.readFileSync(path.join(ROOT, 'sql/full_bootstrap.sql'), 'utf8');
  for (const tok of ['FORCE ROW LEVEL SECURITY', 'message_reactions_emoji_safe_check', 'toggle_reaction', 'get_message_reaction_users']) {
    assert.ok(v10Sql.includes(tok), `sql/v10_all_emojis_ergonomics.sql missing ${tok}`);
    assert.ok(fullSql.includes(tok), `sql/full_bootstrap.sql missing ${tok}`);
  }
  assert.equal(/\bEXECUTE\s+'/i.test(v10Sql), false);
  assert.equal(/\bEXECUTE\s+format\s*\(/i.test(v10Sql), false);
});
