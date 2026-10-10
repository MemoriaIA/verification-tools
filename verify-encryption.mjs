import { createDecipheriv, createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { parseSnapshotBytes } from './verify.mjs';
import { canonicalize } from './canonical.mjs';

const result=(code,index=null)=>({valid:code==='VALID',code,index});
const exact=(v,keys)=>v && typeof v==='object' && !Array.isArray(v) && keys.every(k=>Object.hasOwn(v,k)) && Object.keys(v).length===keys.length;
function decode(s) {
  if(typeof s!=='string'||!/^[A-Za-z0-9_-]*$/.test(s)) throw Error('BASE64URL');
  const bytes=Buffer.from(s,'base64url');
  if(bytes.toString('base64url')!==s) throw Error('BASE64URL');
  return bytes;
}
export function verifyEncryption(packet,key,expectedHashes) {
  try {canonicalize(packet); canonicalize(expectedHashes);} catch {return result('SCHEMA_INVALID');}
  if(!exact(packet,['format','records'])||packet.format!=='memoriaia-aes-gcm-inspection-v1'
    ||!Buffer.isBuffer(key)||key.length!==32||!Array.isArray(packet.records)||!packet.records.length
    ||!Array.isArray(expectedHashes)||expectedHashes.length!==packet.records.length
    ||!expectedHashes.every(h=>typeof h==='string'&&/^[0-9a-f]{64}$/.test(h))) return result('SCHEMA_INVALID');
  const seen=new Set();
  for(let i=0;i<packet.records.length;i++) {
    const r=packet.records[i]; let iv,aad,ciphertext;
    try {
      if(!exact(r,['iv','aad','ciphertext'])) throw Error('SCHEMA');
      iv=decode(r.iv); aad=decode(r.aad); ciphertext=decode(r.ciphertext);
      if(iv.length!==12||ciphertext.length<16) throw Error('SCHEMA');
    } catch {return result('SCHEMA_INVALID',i);}
    if(seen.has(r.iv)) return result('NONCE_REUSE',i); seen.add(r.iv);
    let parts=[],plain;
    try {
      const decipher=createDecipheriv('aes-256-gcm',key,iv,{authTagLength:16});
      decipher.setAAD(aad); decipher.setAuthTag(ciphertext.subarray(-16));
      parts.push(decipher.update(ciphertext.subarray(0,-16)));
      parts.push(decipher.final()); // No plaintext reaches output before authentication.
      plain=Buffer.concat(parts);
      if(createHash('sha256').update(plain).digest('hex')!==expectedHashes[i]) return result('PLAINTEXT_HASH_MISMATCH',i);
    } catch {return result('AUTHENTICATION_FAILED',i);}
    finally {for(const b of parts)b.fill(0); if(plain)plain.fill(0);}
  }
  return result('VALID');
}
function main(args) {
  if(args.length!==3)return {verdict:result('USAGE_ERROR'),exit:2};
  let packet,key,expected;
  try {
    packet=parseSnapshotBytes(readFileSync(args[0])); key=readFileSync(args[1]);
    expected=parseSnapshotBytes(readFileSync(args[2]));
  } catch {if(key)key.fill(0);return {verdict:result('INPUT_INVALID'),exit:2};}
  try {const verdict=verifyEncryption(packet,key,expected);return {verdict,exit:verdict.valid?0:1};}
  finally {key.fill(0);}
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  try {const r=main(process.argv.slice(2));console.log(JSON.stringify(r.verdict));process.exitCode=r.exit;}
  catch {console.log(JSON.stringify(result('RUNTIME_ERROR')));process.exitCode=3;}
}
