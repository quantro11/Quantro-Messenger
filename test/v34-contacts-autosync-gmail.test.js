import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_BULK_SYNC_CONTACTS,
  dedupeContactBatch,
  parseGoogleCsvContacts,
  parseVcardContacts,
} from '../js/contacts-sync.js';

const ROOT = path.resolve(import.meta.dirname, '..');

test('parseVcardContacts parses Turkish UTF-8 Quoted-Printable names, phones, and Gmail addresses', () => {
  const vcf = [
    'BEGIN:VCARD',
    'VERSION:3.0',
    'FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:Onur =C5=9Eahin',
    'TEL;TYPE=CELL:0532 111 22 33',
    'EMAIL;TYPE=INTERNET:onur.sahin@gmail.com',
    'END:VCARD',
    'BEGIN:VCARD',
    'VERSION:3.0',
    'FN:Ada Yılmaz',
    'TEL:+90 555 444 33 22',
    'END:VCARD',
  ].join('\r\n');

  const list = parseVcardContacts(vcf);
  assert.equal(list.length, 2);
  assert.equal(list[0].name, 'Onur Şahin');
  assert.equal(list[0].phone, '+905321112233');
  assert.equal(list[0].email, 'onur.sahin@gmail.com');
  assert.equal(list[1].name, 'Ada Yılmaz');
  assert.equal(list[1].phone, '+905554443322');
});

test('parseGoogleCsvContacts parses Google Contacts CSV exports with multi-number cells', () => {
  const csv = [
    'First Name,Last Name,E-mail 1 - Value,Phone 1 - Value',
    'Faruk,Hilmi,faruk@gmail.com,"0541 222 33 44 ::: +90 542 333 44 55"',
    'Invalid,User,bad@gmail.com,12345',
  ].join('\n');

  const list = parseGoogleCsvContacts(csv);
  assert.equal(list.length, 2);
  assert.equal(list[0].name, 'Faruk Hilmi');
  assert.equal(list[0].phone, '+905412223344');
  assert.equal(list[0].email, 'faruk@gmail.com');
  assert.equal(list[1].phone, '+905423334455');
});

test('dedupeContactBatch deduplicates phones and enforces 500-contact cap', () => {
  const many = [];
  for (let i = 0; i < 600; i++) {
    const suffix = String(100000000 + i).slice(-9);
    many.push({ name: `Kişi ${i}`, phone: `05${suffix}` });
  }
  const deduped = dedupeContactBatch([...many, { name: 'Dup', phone: many[0].phone }]);
  assert.equal(deduped.length, MAX_BULK_SYNC_CONTACTS);
});

test('v34 SQL migration wires bulk_sync_my_contacts, unified Google+Phone matching, and peer Gmail visibility', () => {
  const sql = fs.readFileSync(path.join(ROOT, 'sql', 'v34_contacts_autosync_and_gmail_visibility.sql'), 'utf8');
  assert.match(sql, /bulk_sync_my_contacts/i);
  assert.match(sql, /list_my_contacts/i);
  assert.match(sql, /list_my_rooms/i);
  assert.match(sql, /other_email text/i);
  assert.match(sql, /coalesce\(ou\.google_email, ou\.recovery_email\)/i);
  assert.match(sql, /auth\.uid\(\)/i);
  assert.doesNotMatch(sql, /\bEXECUTE\s+'/i);

  const migrate = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
  assert.ok(migrate.includes('v34_contacts_autosync_and_gmail_visibility.sql'));

  const sw = fs.readFileSync(path.join(ROOT, 'sw.js'), 'utf8');
  assert.ok(sw.includes('/js/contacts-sync.js'));
});

test('v36 FK cascade guard: every recent SQL migration referencing chat_users(id) includes ON UPDATE CASCADE', () => {
  for (const file of ['v29_cloud_key_vault.sql', 'v31_channels_and_rich_features.sql', 'v33_rich_status_stories.sql', 'v36_fix_fk_on_update_cascade.sql']) {
    const sql = fs.readFileSync(path.join(ROOT, 'sql', file), 'utf8');
    const lines = sql.split(/\r?\n/).filter((l) => /REFERENCES\s+public\.chat_users\(id\)/i.test(l));
    assert.ok(lines.length > 0, `${file} should reference chat_users(id)`);
    for (const line of lines) {
      assert.match(line, /ON UPDATE CASCADE/i, `Missing ON UPDATE CASCADE in ${file}: ${line.trim()}`);
    }
  }
  const migrate = fs.readFileSync(path.join(ROOT, 'scripts', 'migrate.mjs'), 'utf8');
  assert.ok(migrate.includes('v36_fix_fk_on_update_cascade.sql'));
});
