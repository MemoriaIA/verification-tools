import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonicalize } from './canonical.mjs';
import { parseSnapshotBytes } from './verify.mjs';

const HEX = /^[0-9a-f]{64}$/;
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const hash = b => createHash('sha256').update(b).digest();
const result = (code,index=null) => ({valid:code==='VALID',code,index});
const fields = (v, required, optional=[]) => object(v)
  && required.every(k=>Object.hasOwn(v,k))
  && Object.keys(v).every(k=>required.includes(k)||optional.includes(k));
function recordsOf(b) {
  if (!fields(b,['version','merkleRoot','merkleLeafCount'],['memoryCore','records','recordCount']) || b.version!=='2.0.0' || typeof b.merkleRoot!=='string' || !HEX.test(b.merkleRoot)
    || !Number.isSafeInteger(b.merkleLeafCount) || b.merkleLeafCount<1) throw Error('SCHEMA_INVALID');
  const records = Object.hasOwn(b,'memoryCore') ? b.memoryCore : b.records;
  if (!Array.isArray(records) || !records.length) throw Error('SCHEMA_INVALID');
  if (Object.hasOwn(b,'memoryCore') && Object.hasOwn(b,'records') && canonicalize(b.memoryCore)!==canonicalize(b.records)) throw Error('ALIAS_MISMATCH');
  if (b.merkleLeafCount!==records.length || (Object.hasOwn(b,'recordCount') && b.recordCount!==records.length)) throw Error('COUNT_MISMATCH');
  return records;
}
function root(hashes) {
  let level = hashes.slice().sort().map(h => hash(Buffer.concat([Buffer.from([0]),Buffer.from(h,'hex')])));
  while (level.length>1) {
    if (level.length%2) level.push(level.at(-1));
    const next=[];
    for (let i=0;i<level.length;i+=2) next.push(hash(Buffer.concat([Buffer.from([1]),level[i],level[i+1]])));
    level=next;
  }
  return level[0].toString('hex');
}
export function verifyNativeRecords(records,{expectedTip}={}) {
  try { canonicalize(records); } catch { return result('RECORD_SCHEMA_INVALID'); }
  if (!Array.isArray(records)||!records.length||records.length>100000
    ||(expectedTip!==undefined&&(typeof expectedTip!=='string'||!HEX.test(expectedTip)))) return result('SCHEMA_INVALID');
  const ids=new Set(), hashes=new Set(); let prev='0'.repeat(64);
  for(let i=0;i<records.length;i++) {
    const r=records[i];
    if(!fields(r,['id','sequence','timestamp','authoritySource','entityType','payload','prevHash','recordHash'],['rawPayload','encryptionVersion','keyEpoch'])||!['id','timestamp','authoritySource','entityType'].every(k=>typeof r[k]==='string' && r[k].isWellFormed())
      ||!r.id||!Number.isSafeInteger(r.sequence)||r.sequence<0||typeof r.prevHash!=='string'||!HEX.test(r.prevHash)
      ||typeof r.recordHash!=='string'||!HEX.test(r.recordHash)
      ||(r.encryptionVersion!=null&&(!Number.isSafeInteger(r.encryptionVersion)||r.encryptionVersion<1))
      ||(r.keyEpoch!=null&&(!Number.isSafeInteger(r.keyEpoch)||r.keyEpoch<0))
      ||(r.encryptionVersion==null&&r.keyEpoch!=null)) return result('RECORD_SCHEMA_INVALID',i);
    if(ids.has(r.id)) return result('DUPLICATE_ID',i); ids.add(r.id);
    if(r.sequence!==i) return result('SEQUENCE_MISMATCH',i);
    if(r.prevHash!==prev) return result('PREV_HASH_MISMATCH',i);
    const encrypted=r.encryptionVersion!=null;
    let payload;
    if(encrypted) {
      if(!object(r.payload)||Object.keys(r.payload).length||typeof r.rawPayload!=='string'||!r.rawPayload) return result('ENCRYPTED_PAYLOAD_INVALID',i);
      payload=r.rawPayload;
    } else {
      if(!object(r.payload)) return result('PLAINTEXT_PAYLOAD_INVALID',i);
      payload=canonicalize(r.payload);
      if(r.rawPayload!=null && r.rawPayload!==payload) return result('PLAINTEXT_PAYLOAD_INVALID',i);
    }
    if(i===0 && (encrypted||r.id!=='MEMORIAIA_GENESIS_V1'||r.entityType!=='system_init'||r.authoritySource!=='passive_system_process'
      ||canonicalize(r.payload)!==canonicalize({created_by:'system',event:'GENESIS',version:'1.0.0'}))) return result('GENESIS_INVALID',i);
    const input={authority_source:r.authoritySource,entity_type:r.entityType,payload,prev_hash:r.prevHash,sequence:r.sequence,timestamp:r.timestamp};
    if(encrypted) input.encryption_version=r.encryptionVersion;
    if(hash(canonicalize(input)).toString('hex')!==r.recordHash) return result('HASH_MISMATCH',i);
    if(hashes.has(r.recordHash)) return result('DUPLICATE_HASH',i); hashes.add(r.recordHash); prev=r.recordHash;
  }
  if(expectedTip!==undefined&&prev!==expectedTip) return result('EXPECTED_TIP_MISMATCH');
  return result('VALID');
}
export function verifyBundle(b,{expectedRoot}={}) {
  let records;
  try { canonicalize(b); records=recordsOf(b); }
  catch(e) { return result(['SCHEMA_INVALID','ALIAS_MISMATCH','COUNT_MISMATCH'].includes(e.message)?e.message:'SCHEMA_INVALID'); }
  if (expectedRoot!==undefined && (typeof expectedRoot!=='string'||!HEX.test(expectedRoot))) return result('SCHEMA_INVALID');
  const chain=verifyNativeRecords(records);
  if(!chain.valid) return chain;
  if(root(records.map(r=>r.recordHash))!==b.merkleRoot) return result('MERKLE_ROOT_MISMATCH');
  if(expectedRoot!==undefined && expectedRoot!==b.merkleRoot) return result('EXPECTED_ROOT_MISMATCH');
  return result('VALID');
}
export function compareBundles(previous,current) {
  const before=verifyBundle(previous), after=verifyBundle(current);
  if(!before.valid) return result('PREVIOUS_'+before.code,before.index);
  if(!after.valid) return result('CURRENT_'+after.code,after.index);
  const p=recordsOf(previous), c=recordsOf(current);
  if(c.length<p.length) return result('PREFIX_TRUNCATED');
  for(let i=0;i<p.length;i++) if(canonicalize(p[i])!==canonicalize(c[i])) return result('PREFIX_CHANGED',i);
  return result('VALID');
}
function main(args) {
  const compare=args.length===3&&args[0]==='--compare';
  if(!compare && !(args.length===1||(args.length===3&&args[1]==='--expected-root'&&HEX.test(args[2])))) return {verdict:result('USAGE_ERROR'),exit:2};
  let b,c;
  try {
    const load=p=>parseSnapshotBytes(readFileSync(p));
    b=load(compare?args[1]:args[0]); if(compare)c=load(args[2]);
  } catch {return {verdict:result('INPUT_INVALID'),exit:2};}
  const verdict=compare?compareBundles(b,c):verifyBundle(b,{expectedRoot:args[2]});
  return {verdict,exit:verdict.valid?0:1};
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  try {const r=main(process.argv.slice(2)); console.log(JSON.stringify(r.verdict)); process.exitCode=r.exit;}
  catch {console.log(JSON.stringify(result('RUNTIME_ERROR'))); process.exitCode=3;}
}
