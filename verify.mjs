import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const HEX = /^[0-9a-f]{64}$/;
const FIELDS = ['authority_source', 'entity_type', 'payload', 'prev_hash', 'sequence', 'timestamp'];
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const keysEqual = (v, required, optional = []) => isObject(v)
  && required.every(k => Object.hasOwn(v, k))
  && Object.keys(v).every(k => required.includes(k) || optional.includes(k));
const validString = v => typeof v === 'string' && v.isWellFormed();
const result = (code, index = null) => ({ valid: code === 'VALID', code, index });

function recordHash(record) {
  const keys = Object.hasOwn(record, 'encryption_version')
    ? [...FIELDS, 'encryption_version'].sort() : FIELDS;
  const preimage = '{' + keys.map(k => JSON.stringify(k) + ':'
    + JSON.stringify(typeof record[k] === 'string' ? record[k].normalize('NFC') : record[k])).join(',') + '}';
  return createHash('sha256').update(preimage, 'utf8').digest('hex');
}

export function verifySnapshot(snapshot, { expectedTip } = {}) {
  if (!keysEqual(snapshot, ['format', 'end_sequence', 'tip_hash', 'records'])
      || snapshot.format !== 'memoriaia-chain-snapshot-v1'
      || !Number.isSafeInteger(snapshot.end_sequence) || snapshot.end_sequence < 1
      || typeof snapshot.tip_hash !== 'string' || !HEX.test(snapshot.tip_hash)
      || !Array.isArray(snapshot.records) || snapshot.records.length === 0
      || (expectedTip !== undefined && (typeof expectedTip !== 'string' || !HEX.test(expectedTip)))) {
    return result('SCHEMA_INVALID');
  }
  let previous = '0'.repeat(64);
  for (let i = 0; i < snapshot.records.length; i++) {
    const r = snapshot.records[i];
    if (!keysEqual(r, [...FIELDS, 'record_hash'], ['encryption_version'])
        || !Number.isSafeInteger(r.sequence) || r.sequence < 1
        || !['timestamp', 'authority_source', 'entity_type', 'payload'].every(k => validString(r[k]))
        || typeof r.prev_hash !== 'string' || !HEX.test(r.prev_hash)
        || typeof r.record_hash !== 'string' || !HEX.test(r.record_hash)
        || (Object.hasOwn(r, 'encryption_version') && (!Number.isSafeInteger(r.encryption_version) || r.encryption_version < 1))) {
      return result('SCHEMA_INVALID', i);
    }
    // Do not sort: reordered and missing records must remain observable.
    if (r.sequence !== i + 1) return result('SEQUENCE_MISMATCH', i);
    if (r.prev_hash !== previous) return result('PREV_HASH_MISMATCH', i);
    if (recordHash(r) !== r.record_hash) return result('HASH_MISMATCH', i);
    previous = r.record_hash;
  }
  if (snapshot.records.length !== snapshot.end_sequence) return result('END_SEQUENCE_MISMATCH');
  if (previous !== snapshot.tip_hash) return result('TIP_HASH_MISMATCH');
  if (expectedTip !== undefined && previous !== expectedTip) return result('EXPECTED_TIP_MISMATCH');
  return result('VALID');
}

// Strict JSON grammar scan rejects duplicate names before JSON.parse can erase them.
// Bounded depth and input size are resource limits, not statements about chain integrity.
export function parseSnapshotBytes(bytes) {
  if (bytes.length > 16 * 1024 * 1024) throw new Error('INPUT_TOO_LARGE');
  const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  let p = 0;
  const ws = () => { while (/[\t\n\r ]/.test(text[p] ?? '\0')) p++; };
  const string = () => {
    const start = p++;
    while (p < text.length) {
      const c = text[p++];
      if (c === '"') {
        const value = JSON.parse(text.slice(start, p));
        if (!value.isWellFormed()) throw new Error('INVALID_STRING');
        return value;
      }
      if (c === '\\') p++;
    }
    throw new Error('INVALID_JSON');
  };
  const value = depth => {
    if (depth > 64) throw new Error('INPUT_TOO_DEEP');
    ws(); const c = text[p];
    if (c === '"') { string(); return; }
    if (c === '{' || c === '[') {
      p++; ws(); const end = c === '{' ? '}' : ']'; const names = new Set();
      if (text[p] === end) { p++; return; }
      while (true) {
        if (c === '{') {
          ws(); if (text[p] !== '"') throw new Error('INVALID_JSON');
          const key = string(); if (names.has(key)) throw new Error('DUPLICATE_KEY'); names.add(key);
          ws(); if (text[p++] !== ':') throw new Error('INVALID_JSON');
        }
        value(depth + 1); ws(); const separator = text[p++];
        if (separator === end) return;
        if (separator !== ',') throw new Error('INVALID_JSON');
      }
    }
    const token = /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(text.slice(p));
    if (!token) throw new Error('INVALID_JSON'); p += token[0].length;
  };
  value(0); ws(); if (p !== text.length) throw new Error('INVALID_JSON');
  return JSON.parse(text);
}

function main(args) {
  if (args.length !== 1 && !(args.length === 3 && args[1] === '--expected-tip' && HEX.test(args[2]))) {
    console.log(JSON.stringify(result('USAGE_ERROR'))); return 2;
  }
  let bytes;
  try { bytes = readFileSync(args[0]); }
  catch { console.log(JSON.stringify(result('INPUT_UNREADABLE'))); return 2; }
  let snapshot;
  try { snapshot = parseSnapshotBytes(bytes); }
  catch { console.log(JSON.stringify(result('INPUT_INVALID'))); return 2; }
  const verdict = verifySnapshot(snapshot, { expectedTip: args[2] });
  console.log(JSON.stringify(verdict));
  return verdict.valid ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch { console.log(JSON.stringify(result('RUNTIME_ERROR'))); process.exitCode = 3; }
}
