import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifySnapshot, parseSnapshotBytes } from '../verify.mjs';

const root = new URL('../', import.meta.url);
const fixture = name => JSON.parse(readFileSync(new URL(`fixtures/${name}.json`, root), 'utf8'));
// Independent fixed six-field preimage: no call to the verifier's hashing helper.
function hash(r) {
  const fields = ['authority_source', 'entity_type', 'payload', 'prev_hash', 'sequence', 'timestamp'];
  if (Object.hasOwn(r, 'encryption_version')) fields.push('encryption_version');
  fields.sort();
  const s = '{' + fields.map(k => JSON.stringify(k) + ':' + JSON.stringify(typeof r[k] === 'string' ? r[k].normalize('NFC') : r[k])).join(',') + '}';
  return createHash('sha256').update(s, 'utf8').digest('hex');
}
function rehash(s) {
  let prev = '0'.repeat(64);
  for (const r of s.records) { r.prev_hash = prev; r.record_hash = hash(r); prev = r.record_hash; }
  s.tip_hash = prev;
  return s;
}
const code = s => verifySnapshot(s).code;
test('synthetic genesis chain passes', () => assert.equal(code(fixture('valid-chain')), 'VALID'));
test('every fixed fixture has independently reproducible expected hashes', () => {
  const s = fixture('valid-chain');
  for (const r of s.records) assert.equal(hash(r), r.record_hash);
});
test('altered payload fails record hash', () => assert.equal(code(fixture('tampered-record')), 'HASH_MISMATCH'));
test('rehashed broken predecessor fails linkage', () => assert.equal(code(fixture('broken-link')), 'PREV_HASH_MISMATCH'));
test('genesis requires zero predecessor', () => {
  const s = fixture('valid-chain'); s.records[0].prev_hash = 'a'.repeat(64); s.records[0].record_hash = hash(s.records[0]);
  assert.equal(code(s), 'PREV_HASH_MISMATCH');
});
for (const [name, seq] of [['duplicate', 1], ['gap', 3], ['fraction', 1.5], ['string', '2'], ['unsafe', 9007199254740992]]) {
  test(`${name} sequence is rejected`, () => {
    const s = fixture('valid-chain'); s.records[1].sequence = seq;
    assert.equal(code(s), typeof seq !== 'number' || !Number.isSafeInteger(seq) ? 'SCHEMA_INVALID' : 'SEQUENCE_MISMATCH');
  });
}
test('missing middle record rejected before hashes', () => {
  const s = fixture('valid-chain'); s.records.splice(1, 1); assert.equal(code(s), 'SEQUENCE_MISMATCH');
});
test('truncated tail rejected against declared end', () => {
  const s = fixture('valid-chain'); s.records.pop(); assert.equal(code(s), 'END_SEQUENCE_MISMATCH');
});
test('self-consistent prefix requires independent expected tip to expose truncation', () => {
  const s = fixture('valid-chain'); const originalTip = s.tip_hash;
  s.records.pop(); s.end_sequence = 2; s.tip_hash = s.records.at(-1).record_hash;
  assert.equal(code(s), 'VALID');
  assert.equal(verifySnapshot(s, { expectedTip: originalTip }).code, 'EXPECTED_TIP_MISMATCH');
});
test('empty chain is not success', () => {
  const s = fixture('valid-chain'); s.records = []; assert.equal(code(s), 'SCHEMA_INVALID');
});
test('wrong tip and uppercase hash rejected', () => {
  const s = fixture('valid-chain'); s.tip_hash = 'a'.repeat(64); assert.equal(code(s), 'TIP_HASH_MISMATCH');
  s.records[0].record_hash = 'A'.repeat(64); assert.equal(code(s), 'SCHEMA_INVALID');
});
test('unknown envelope/record fields rejected', () => {
  const s = fixture('valid-chain'); s.extra = true; assert.equal(code(s), 'SCHEMA_INVALID');
  delete s.extra; s.records[0].extra = true; assert.equal(code(s), 'SCHEMA_INVALID');
});
test('payload must remain a string', () => {
  const s = fixture('valid-chain'); s.records[0].payload = {}; assert.equal(code(s), 'SCHEMA_INVALID');
});
test('NFC, escaped controls and non-ASCII hashing', () => {
  const s = fixture('valid-chain'); s.records[1].payload = 'Cafe\u0301\n\\" fictitious'; rehash(s);
  assert.equal(code(s), 'VALID');
});
test('encrypted profile hashes encryption_version and persisted ciphertext', () => {
  const s = fixture('valid-chain');
  s.records[1].encryption_version = 1;
  s.records[1].payload = 'fictional-ciphertext-not-a-real-secret';
  rehash(s); assert.equal(code(s), 'VALID');
  s.records[1].encryption_version = 2; assert.equal(code(s), 'HASH_MISMATCH');
});
test('reject ill-formed Unicode, BOM, excessive depth, oversized input', () => {
  for (const text of ['{"x":"\\ud800"}', '\ufeff{}', '['.repeat(66) + '0' + ']'.repeat(66)]) {
    assert.throws(() => parseSnapshotBytes(Buffer.from(text)));
  }
  assert.throws(() => parseSnapshotBytes(Buffer.alloc(16 * 1024 * 1024 + 1)));
});
test('malformed UTF8, duplicate keys, malformed JSON rejected', () => {
  for (const bytes of [Buffer.from([0xff]), Buffer.from('{"x":1,"x":2}'), Buffer.from('{"x":1,"\\u0078":2}'), Buffer.from('{')]) {
    assert.throws(() => parseSnapshotBytes(bytes));
  }
});
test('CLI exit codes and deterministic report', () => {
  for (const [name, status, expected] of [['valid-chain', 0, 'VALID'], ['tampered-record', 1, 'HASH_MISMATCH'], ['broken-link', 1, 'PREV_HASH_MISMATCH']]) {
    const args = [new URL('verify.mjs', root).pathname.replace(/^\/(\w:)/, '$1'), new URL(`fixtures/${name}.json`, root).pathname.replace(/^\/(\w:)/, '$1')];
    const a = spawnSync(process.execPath, args, { encoding: 'utf8' });
    const b = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.equal(a.status, status); assert.equal(JSON.parse(a.stdout).code, expected); assert.equal(a.stdout, b.stdout);
  }
  const run = args => spawnSync(process.execPath, [new URL('verify.mjs', root).pathname.replace(/^\/(\w:)/, '$1'), ...args], { encoding: 'utf8' });
  assert.equal(run([]).status, 2); assert.equal(run(['absent.json']).status, 2);
  const dir = mkdtempSync(join(tmpdir(), 'memoriaia-verifier-'));
  try {
    const p = join(dir, 'bad.json'); writeFileSync(p, Buffer.from([0xff]));
    const a = run([p]); assert.equal(a.status, 2); assert.equal(JSON.parse(a.stdout).code, 'INPUT_INVALID');
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
