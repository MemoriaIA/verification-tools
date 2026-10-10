import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifySQLite } from '../verify-sqlite.mjs';

function records() {
  let prev = '0'.repeat(64);
  return [1, 2].map(sequence => {
    const r = { authority_source: 'synthetic', entity_type: 'example', payload: 'ciphertext-example-' + sequence,
      prev_hash: prev, sequence, timestamp: '2030-01-01T00:00:00Z' };
    const hash = createHash('sha256').update(JSON.stringify(r)).digest('hex');
    prev = hash; return { id: 'synthetic-' + sequence, ...r, hash };
  });
}

function fixture(t, rows = records(), columns = 'id, sequence, timestamp, authority_source, entity_type, payload, prev_hash, hash') {
  const dir = mkdtempSync(join(tmpdir(), 'public-sqlite-verifier-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'example.sqlite');
  const db = new DatabaseSync(path);
  // Synthetic fixture only: deliberately no application schema, indexes or triggers.
  db.exec('CREATE TABLE vault_entries (' + columns + ')');
  if (columns.includes('hash')) {
    const insert = db.prepare('INSERT INTO vault_entries VALUES (?, ?, ?, ?, ?, ?, ?, ?)');
    for (const r of rows) insert.run(r.id, r.sequence, r.timestamp, r.authority_source, r.entity_type, r.payload, r.prev_hash, r.hash);
  }
  db.close(); return path;
}

test('compatible legacy SQLite hashes verify without changing database bytes', t => {
  const path = fixture(t); const before = readFileSync(path);
  assert.equal(verifySQLite(path).code, 'VALID');
  assert.deepEqual(readFileSync(path), before);
});
test('empty legacy table fails closed', t => assert.equal(verifySQLite(fixture(t, [])).code, 'EMPTY_CHAIN'));
test('missing table and foreign native schema are rejected', t => {
  const dir = mkdtempSync(join(tmpdir(), 'public-sqlite-foreign-')); t.after(() => rmSync(dir, { recursive: true, force: true }));
  const path = join(dir, 'foreign.sqlite'); const db = new DatabaseSync(path); db.exec('CREATE TABLE native_records (id)'); db.close();
  assert.equal(verifySQLite(path).code, 'UNSUPPORTED_SQLITE_PROFILE');
});
test('legacy profile with extra columns is rejected', t => {
  const path = fixture(t, []); const db = new DatabaseSync(path); db.exec('ALTER TABLE vault_entries ADD COLUMN extra'); db.close();
  assert.equal(verifySQLite(path).code, 'UNSUPPORTED_SQLITE_PROFILE');
});
test('WAL-mode snapshot is rejected before SQLite can create sidecars', t => {
  const path = fixture(t); const db = new DatabaseSync(path); db.exec('PRAGMA journal_mode=WAL'); db.close();
  const before = readFileSync(path); const dir = join(path, '..');
  assert.equal(verifySQLite(path).code, 'UNSUPPORTED_SQLITE_JOURNAL_MODE');
  assert.deepEqual(readFileSync(path), before);
  assert.deepEqual(readdirSync(dir), ['example.sqlite']);
});
test('pre-existing sidecar is rejected without reading live state', t => {
  const path = fixture(t); writeFileSync(path + '-wal', 'synthetic-sidecar');
  assert.equal(verifySQLite(path).code, 'SQLITE_SIDECAR_PRESENT');
});
test('tampered payload fails closed', t => { const rows = records(); rows[0].payload = 'changed'; assert.equal(verifySQLite(fixture(t, rows)).code, 'HASH_MISMATCH'); });
test('sequence gap fails closed', t => assert.equal(verifySQLite(fixture(t, [records()[1]])).code, 'SEQUENCE_MISMATCH'));
test('bad predecessor fails closed', t => { const rows = records(); rows[1].prev_hash = '0'.repeat(64); assert.equal(verifySQLite(fixture(t, rows)).code, 'PREV_HASH_MISMATCH'); });
test('expected tip rejects self-consistent truncation', t => {
  const rows = records(); const path = fixture(t, [rows[0]]);
  assert.equal(verifySQLite(path).code, 'VALID');
  assert.equal(verifySQLite(path, { expectedTip: rows[1].hash }).code, 'EXPECTED_TIP_MISMATCH');
});
test('resource limits fail before records are admitted', t => {
  const path = fixture(t);
  assert.equal(verifySQLite(path, { maxFileBytes: 1 }).code, 'INPUT_TOO_LARGE');
  assert.equal(verifySQLite(path, { maxRows: 1 }).code, 'ROW_LIMIT_EXCEEDED');
  assert.equal(verifySQLite(path, { maxContentBytes: 1 }).code, 'CONTENT_LIMIT_EXCEEDED');
});
test('invalid limits and tip fail closed', t => {
  const path = fixture(t);
  assert.equal(verifySQLite(path, { maxRows: NaN }).code, 'OPTIONS_INVALID');
  assert.equal(verifySQLite(path, { expectedTip: 'invalid' }).code, 'OPTIONS_INVALID');
});
test('missing and malformed database fail closed', t => {
  const path = fixture(t); writeFileSync(path, 'not sqlite');
  assert.equal(verifySQLite(path).valid, false);
  assert.equal(verifySQLite(path + '.missing').code, 'INPUT_UNREADABLE');
});
test('CLI emits deterministic verdict without payload and nonzero for rejected chain', t => {
  const rows = records(); rows[0].payload = 'sensitive-no-output'; const path = fixture(t, rows);
  const result = spawnSync(process.execPath, ['verify-sqlite.mjs', path], { cwd: new URL('..', import.meta.url), encoding: 'utf8' });
  assert.equal(result.status, 1); assert.equal(JSON.parse(result.stdout).code, 'HASH_MISMATCH');
  assert.equal(result.stdout.includes(rows[0].payload), false);
});
