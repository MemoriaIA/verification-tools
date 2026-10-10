import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { verifyBundle, compareBundles, verifyNativeRecords } from '../verify-bundle.mjs';
import { canonicalize } from '../canonical.mjs';

const fixture = () => JSON.parse(readFileSync(new URL('../fixtures/valid-bundle.json', import.meta.url)));
const hash = s => createHash('sha256').update(s).digest('hex');
function rebind(b) {
  let prev = '0'.repeat(64);
  for (const r of b.memoryCore) {
    r.prevHash = prev;
    if (!r.encryptionVersion && r.rawPayload!=null) r.rawPayload=canonicalize(r.payload);
    const input = { sequence:r.sequence, timestamp:r.timestamp, authority_source:r.authoritySource,
      entity_type:r.entityType, payload:r.encryptionVersion ? r.rawPayload : canonicalize(r.payload), prev_hash:r.prevHash };
    if (r.encryptionVersion) input.encryption_version = r.encryptionVersion;
    prev = r.recordHash = hash(canonicalize(input));
  }
  let level = b.memoryCore.map(r => r.recordHash).sort().map(h => Buffer.from(hash(Buffer.concat([Buffer.from([0]), Buffer.from(h,'hex')])), 'hex'));
  while (level.length > 1) {
    if (level.length % 2) level.push(level.at(-1));
    const next = [];
    for(let i=0;i<level.length;i+=2) next.push(Buffer.from(hash(Buffer.concat([Buffer.from([1]),level[i],level[i+1]])), 'hex'));
    level = next;
  }
  b.merkleRoot = level[0].toString('hex'); b.merkleLeafCount = b.memoryCore.length;
  b.recordCount = b.memoryCore.length; return b;
}
test('application bundle origin zero hashes and Merkle match independent calculation', () => {
  const b = fixture(); assert.deepEqual(rebind(structuredClone(b)), b); assert.equal(verifyBundle(b).code,'VALID');
});
test('changed plaintext rejected', () => {const b=fixture(); b.memoryCore[1].payload.text='changed'; b.memoryCore[1].rawPayload=canonicalize(b.memoryCore[1].payload); assert.equal(verifyBundle(b).code,'HASH_MISMATCH');});
test('unsupported unbound envelope and record metadata rejected', () => {
  const b=fixture(); b.verified=true; assert.equal(verifyBundle(b).code,'SCHEMA_INVALID');
  const c=fixture(); c.memoryCore[1].unbound_metadata='unverified';
  assert.equal(verifyBundle(c).code,'RECORD_SCHEMA_INVALID');
});
test('ciphertext binding and encryption version binding rejected on tamper', () => {
  const b=fixture(); b.memoryCore[2].rawPayload+='A'; assert.equal(verifyBundle(b).code,'HASH_MISMATCH');
  const c=fixture(); c.memoryCore[2].encryptionVersion=2; assert.equal(verifyBundle(c).code,'HASH_MISMATCH');
});
test('encrypted record cannot expose plaintext or silently fall back', () => {
  const b=fixture(); b.memoryCore[2].payload={text:'secret'}; assert.equal(verifyBundle(b).code,'ENCRYPTED_PAYLOAD_INVALID');
  b.memoryCore[2].payload={}; delete b.memoryCore[2].rawPayload; assert.equal(verifyBundle(b).code,'ENCRYPTED_PAYLOAD_INVALID');
});
test('zero genesis, sequence and predecessor are independently enforced', () => {
  const b=fixture(); b.memoryCore[0].sequence=1; assert.equal(verifyBundle(b).code,'SEQUENCE_MISMATCH');
  const c=fixture(); c.memoryCore[1].sequence=0; assert.equal(verifyBundle(c).code,'SEQUENCE_MISMATCH');
  const d=fixture(); d.memoryCore[1].prevHash='a'.repeat(64); assert.equal(verifyBundle(d).code,'PREV_HASH_MISMATCH');
  const e=fixture(); e.memoryCore[0].prevHash='a'.repeat(64); assert.equal(verifyBundle(e).code,'PREV_HASH_MISMATCH');
});
test('genesis semantic marker required even with all hashes recomputed', () => {
  const b=fixture(); b.memoryCore[0].payload.event='OTHER'; rebind(b); assert.equal(verifyBundle(b).code,'GENESIS_INVALID');
});
test('native genesis fixed ID and complete payload required after rehashing', () => {
  const b=fixture(); b.memoryCore[0].id='substituted'; assert.equal(verifyBundle(b).code,'GENESIS_INVALID');
  for(const change of [p=>delete p.created_by,p=>p.version='2.0.0',p=>p.extra=true]) {
    const c=fixture(); change(c.memoryCore[0].payload); rebind(c); assert.equal(verifyBundle(c).code,'GENESIS_INVALID');
  }
});
test('native raw record adapter accepts epoch metadata without claiming it is hash-bound', () => {
  const b=fixture(); assert.equal(verifyNativeRecords(b.memoryCore).code,'VALID');
  b.memoryCore[2].keyEpoch=7; assert.equal(verifyNativeRecords(b.memoryCore).code,'VALID');
  b.memoryCore[1].keyEpoch=7; assert.equal(verifyNativeRecords(b.memoryCore).code,'RECORD_SCHEMA_INVALID');
  const c=fixture(); assert.equal(verifyNativeRecords(c.memoryCore,{expectedTip:'a'.repeat(64)}).code,'EXPECTED_TIP_MISMATCH');
});
test('alias mismatch, ID collision, counts and Merkle mismatch fail', () => {
  const b=fixture(); b.records=structuredClone(b.memoryCore); b.records[1].id='other'; assert.equal(verifyBundle(b).code,'ALIAS_MISMATCH');
  const c=fixture(); c.memoryCore[1].id=c.memoryCore[0].id; assert.equal(verifyBundle(c).code,'DUPLICATE_ID');
  const d=fixture(); d.merkleLeafCount--; assert.equal(verifyBundle(d).code,'COUNT_MISMATCH');
  const e=fixture(); e.merkleRoot='a'.repeat(64); assert.equal(verifyBundle(e).code,'MERKLE_ROOT_MISMATCH');
});
test('unknown version, malformed hash, payload, empty chain rejected', () => {
  const b=fixture(); b.version='3.0.0'; assert.equal(verifyBundle(b).code,'SCHEMA_INVALID');
  const c=fixture(); c.memoryCore[1].recordHash='A'.repeat(64); assert.equal(verifyBundle(c).code,'RECORD_SCHEMA_INVALID');
  const d=fixture(); d.memoryCore[1].payload=null; assert.equal(verifyBundle(d).code,'PLAINTEXT_PAYLOAD_INVALID');
  const e=fixture(); e.memoryCore=[]; assert.equal(verifyBundle(e).code,'SCHEMA_INVALID');
});
test('self-consistent truncated bundle needs independently pinned root', () => {
  const b=fixture(); const root=b.merkleRoot; b.memoryCore.pop(); rebind(b); assert.equal(verifyBundle(b).code,'VALID');
  assert.equal(verifyBundle(b,{expectedRoot:root}).code,'EXPECTED_ROOT_MISMATCH');
});
test('append-only comparison rejects truncation, rehashed rewrite and ID-only alteration', () => {
  const original=fixture(); const prefix=fixture(); prefix.memoryCore.pop(); rebind(prefix);
  assert.equal(compareBundles(prefix,original).code,'VALID');
  assert.equal(compareBundles(original,prefix).code,'PREFIX_TRUNCATED');
  const changed=fixture(); changed.memoryCore[1].payload.text='rewrite'; rebind(changed);
  assert.equal(compareBundles(original,changed).code,'PREFIX_CHANGED');
  const id=fixture(); id.memoryCore[1].id='substitution'; assert.equal(compareBundles(original,id).code,'PREFIX_CHANGED');
});
test('canonicalization sorts normalized keys, rejects collisions and unsafe API objects', () => {
  assert.equal(canonicalize({z:-0,a:'Cafe\u0301'}),'{"a":"Café","z":0}');
  assert.throws(()=>canonicalize({'é':1,'e\u0301':2}));
  assert.throws(()=>canonicalize({x:NaN})); assert.throws(()=>canonicalize({x:undefined}));
  assert.throws(()=>canonicalize({get x(){throw Error('never read getter');}}));
  assert.throws(()=>canonicalize(new Array(1)));
  const array=[1]; array.extra=2; assert.throws(()=>canonicalize(array));
});
test('bundle CLI rejects tampering and rewritten historical prefix with nonzero exits', () => {
  const dir=mkdtempSync(join(tmpdir(),'memoriaia-bundle-'));
  const cli=fileURLToPath(new URL('../verify-bundle.mjs',import.meta.url));
  const run=args=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
  try {
    const before=join(dir,'before.json'), after=join(dir,'after.json');
    writeFileSync(before,JSON.stringify(fixture()));
    const good=run([before]); assert.equal(good.status,0);
    assert.deepEqual(JSON.parse(good.stdout),{valid:true,code:'VALID',index:null});
    assert.equal(run([before]).stdout,good.stdout);
    const changed=fixture(); changed.memoryCore[1].payload.text='changed';
    changed.memoryCore[1].rawPayload=canonicalize(changed.memoryCore[1].payload);
    writeFileSync(after,JSON.stringify(changed));
    const bad=run([after]); assert.equal(bad.status,1); assert.equal(JSON.parse(bad.stdout).code,'HASH_MISMATCH');
    rebind(changed); writeFileSync(after,JSON.stringify(changed));
    const rewrite=run(['--compare',before,after]); assert.equal(rewrite.status,1);
    assert.equal(JSON.parse(rewrite.stdout).code,'PREFIX_CHANGED');
    writeFileSync(after,'{"version":"2.0.0","version":"2.0.0"}');
    assert.equal(run([after]).status,2); assert.equal(run([]).status,2);
  } finally {rmSync(dir,{recursive:true,force:true});}
});
