import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { verifyEncryption } from '../verify-encryption.mjs';

function vector() {
  // Only transient synthetic key material, never saved in the repository.
  const key=randomBytes(32), iv=randomBytes(12), aad=Buffer.from('fictional-owner|fictional-note|2026-01');
  const plaintext=Buffer.from('Entirely fictional private text.');
  const cipher=createCipheriv('aes-256-gcm',key,iv); cipher.setAAD(aad);
  const ciphertext=Buffer.concat([cipher.update(plaintext),cipher.final(),cipher.getAuthTag()]);
  const record={iv:iv.toString('base64url'),aad:aad.toString('base64url'),ciphertext:ciphertext.toString('base64url')};
  return {key,packet:{format:'memoriaia-aes-gcm-inspection-v1',records:[record]},expected:[createHash('sha256').update(plaintext).digest('hex')]};
}
test('AES-256-GCM authenticates bytes and independently expected plaintext hash without exposing plaintext',()=>{
  const {key,packet,expected}=vector(); assert.deepEqual(verifyEncryption(packet,key,expected),{valid:true,code:'VALID',index:null});
});
for(const component of ['key','iv','aad','ciphertext']) test(`AES authentication rejects altered ${component} without fallback`,()=>{
  const {key,packet,expected}=vector();
  if(component==='key')key[0]^=1;
  else {const b=Buffer.from(packet.records[0][component],'base64url'); b[0]^=1;packet.records[0][component]=b.toString('base64url');}
  assert.equal(verifyEncryption(packet,key,expected).code,'AUTHENTICATION_FAILED');
});
test('changed authentication tag rejected even when decrypted content would have the expected hash',()=>{
  const v=vector(); const b=Buffer.from(v.packet.records[0].ciphertext,'base64url'); b[b.length-1]^=1;
  v.packet.records[0].ciphertext=b.toString('base64url');
  assert.equal(verifyEncryption(v.packet,v.key,v.expected).code,'AUTHENTICATION_FAILED');
});
test('wrong plaintext digest, truncation, missing AAD, nonce reuse are consequential',()=>{
  const v=vector(); assert.equal(verifyEncryption(v.packet,v.key,['a'.repeat(64)]).code,'PLAINTEXT_HASH_MISMATCH');
  const t=vector(); t.packet.records[0].ciphertext='AA';assert.equal(verifyEncryption(t.packet,t.key,t.expected).code,'SCHEMA_INVALID');
  const a=vector();delete a.packet.records[0].aad;assert.equal(verifyEncryption(a.packet,a.key,a.expected).code,'SCHEMA_INVALID');
  const n=vector();n.packet.records.push(structuredClone(n.packet.records[0]));n.expected.push(n.expected[0]);assert.equal(verifyEncryption(n.packet,n.key,n.expected).code,'NONCE_REUSE');
});
test('missing trusted digest/key and noncanonical encodings rejected',()=>{
  const v=vector(); assert.equal(verifyEncryption(v.packet,v.key,[]).code,'SCHEMA_INVALID');
  assert.equal(verifyEncryption(v.packet,Buffer.alloc(31),v.expected).code,'SCHEMA_INVALID');
  v.packet.records[0].iv+='=';assert.equal(verifyEncryption(v.packet,v.key,v.expected).code,'SCHEMA_INVALID');
});
test('encryption CLI authenticates, refuses changed tag and never prints plaintext or key',()=>{
  const v=vector(), dir=mkdtempSync(join(tmpdir(),'memoriaia-crypto-'));
  const cli=fileURLToPath(new URL('../verify-encryption.mjs',import.meta.url));
  const run=args=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8'});
  try {
    const packet=join(dir,'ciphertext.json'), key=join(dir,'key.bin'), expected=join(dir,'digests.json');
    writeFileSync(packet,JSON.stringify(v.packet)); writeFileSync(key,v.key); writeFileSync(expected,JSON.stringify(v.expected));
    const a=run([packet,key,expected]), b=run([packet,key,expected]);
    assert.equal(a.status,0); assert.equal(a.stdout,b.stdout); assert.equal(a.stderr,'');
    assert.deepEqual(JSON.parse(a.stdout),{valid:true,code:'VALID',index:null});
    assert.ok(!a.stdout.includes('fictional private')); assert.ok(!a.stdout.includes(v.key.toString('hex')));
    const changed=Buffer.from(v.packet.records[0].ciphertext,'base64url'); changed[changed.length-1]^=1;
    v.packet.records[0].ciphertext=changed.toString('base64url');writeFileSync(packet,JSON.stringify(v.packet));
    const bad=run([packet,key,expected]);assert.equal(bad.status,1);assert.equal(JSON.parse(bad.stdout).code,'AUTHENTICATION_FAILED');
    assert.equal(run([]).status,2); assert.equal(run(['absent','absent','absent']).status,2);
  } finally {v.key.fill(0);rmSync(dir,{recursive:true,force:true});}
});
