import { createHash } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonicalize } from './canonical.mjs';
import { parseSnapshotBytes } from './verify.mjs';
import { verifyNativeRecords } from './verify-bundle.mjs';

const HEX = /^[0-9a-f]{64}$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const IV_BYTES = 12;
const TAG_BYTES = 16;
const PAC_SALT_BYTES = 32;
const PAC_ITERATIONS = 600_000;
const MAX_INPUT_BYTES = 16 * 1024 * 1024;
const ZERO_HASH = '0'.repeat(64);
const AUTHORITY_SOURCES = new Set(['explicit_user_action', 'implicit_user_flow', 'passive_system_process', 'kill_switch']);
const ENTITY_TYPES = new Set(['person', 'memory', 'decision', 'event', 'task', 'system_init', 'reversal_marker', 'system_halt_event', 'device_identity', 'device_cert', 'device_revocation']);
const TEXT = new TextEncoder();
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (v, k) => Object.hasOwn(v, k);
const utf8 = s => TEXT.encode(s);

function result(code, extra = {}) {
  return { valid: code === 'VALID', code, ...extra };
}

function keys(v, required, optional = []) {
  return object(v)
    && required.every(k => own(v, k))
    && Object.keys(v).every(k => required.includes(k) || optional.includes(k));
}

function okString(v) {
  return typeof v === 'string' && v.isWellFormed();
}

function strictIso(v) {
  if (!okString(v) || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(v)) return false;
  const d = new Date(v);
  return !Number.isNaN(d.getTime()) && d.toISOString() === v;
}

function decodeBase64Url(value) {
  if (!okString(value) || !B64URL.test(value)) return null;
  try {
    const bytes = Buffer.from(value, 'base64url');
    return bytes.length > 0 && bytes.toString('base64url') === value ? new Uint8Array(bytes) : null;
  } catch {
    return null;
  }
}

function sha256Hex(data) {
  return createHash('sha256').update(data).digest('hex');
}

async function importRawAes256(keyBytes) {
  if (!(keyBytes instanceof Uint8Array) && !Buffer.isBuffer(keyBytes)) throw new Error('KEY_INVALID');
  if (keyBytes.length !== 32) throw new Error('KEY_INVALID');
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, ['decrypt']);
}

async function decryptAesGcmRawKey(keyBytes, iv, ciphertextWithTag, aadBytes) {
  const key = await importRawAes256(keyBytes);
  return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 }, key, ciphertextWithTag));
}

async function derivePacKey(passphrase, salt) {
  if (!okString(passphrase) || passphrase.length === 0) throw new Error('PASSPHRASE_INVALID');
  if (!(salt instanceof Uint8Array) || salt.length !== PAC_SALT_BYTES) throw new Error('SALT_INVALID');
  const material = await crypto.subtle.importKey('raw', utf8(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PAC_ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
}
export async function derivePbkdf2Aes256Key(passphraseBytes, saltBytes, { iterations = PAC_ITERATIONS } = {}) {
  if (!(passphraseBytes instanceof Uint8Array) || passphraseBytes.length === 0) throw new Error('KDF_PARAMS_INVALID');
  if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 16) throw new Error('KDF_SALT_INVALID');
  if (!Number.isSafeInteger(iterations) || iterations < 100_000) throw new Error('KDF_PARAMS_INVALID');
  const material = await crypto.subtle.importKey('raw', passphraseBytes, 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: saltBytes, iterations, hash: 'SHA-256' }, material, 256);
  return new Uint8Array(bits);
}

async function decryptPacPayload(ciphertext, passphrase, aad) {
  const bytes = decodeBase64Url(ciphertext);
  if (!bytes || bytes.length < PAC_SALT_BYTES + IV_BYTES + TAG_BYTES + 1) throw new Error('SCHEMA_INVALID');
  const salt = bytes.slice(0, PAC_SALT_BYTES);
  const iv = bytes.slice(PAC_SALT_BYTES, PAC_SALT_BYTES + IV_BYTES);
  const encrypted = bytes.slice(PAC_SALT_BYTES + IV_BYTES);
  try {
    const key = await derivePacKey(passphrase, salt);
    return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv, additionalData: utf8(aad), tagLength: 128 }, key, encrypted));
  } finally {
    bytes.fill(0); salt.fill(0); iv.fill(0); encrypted.fill(0);
  }
}

export function buildNativeRecordAad(entityType, sequence) {
  if (!okString(entityType) || entityType.length === 0) throw new Error('AAD_INVALID');
  if (!Number.isSafeInteger(sequence) || sequence < 0 || sequence > 0xffffffff) throw new Error('AAD_INVALID');
  const prefix = utf8('MemoriaIA-record-v1');
  const entity = utf8(entityType);
  const aad = new Uint8Array(prefix.length + 4 + entity.length + 8);
  let offset = 0;
  aad.set(prefix, offset); offset += prefix.length;
  new DataView(aad.buffer, aad.byteOffset + offset, 4).setUint32(0, entity.length, false); offset += 4;
  aad.set(entity, offset); offset += entity.length;
  const view = new DataView(aad.buffer, aad.byteOffset + offset, 8);
  view.setUint32(0, 0, false);
  view.setUint32(4, sequence, false);
  return aad;
}

export function buildAad2Bytes(aad) {
  if (!keys(aad, ['ownerId', 'entityType', 'timeBucket'])) throw new Error('AAD_INVALID');
  const parts = [aad.ownerId, aad.entityType, aad.timeBucket];
  const encoded = parts.map(v => {
    if (!okString(v) || v.trim() === '') throw new Error('AAD_INVALID');
    const bytes = utf8(v);
    if (bytes.length > 0xffff) throw new Error('AAD_INVALID');
    return bytes;
  });
  const total = 1 + encoded.reduce((n, b) => n + 2 + b.length, 0);
  const out = new Uint8Array(total);
  out[0] = 1;
  let offset = 1;
  for (const bytes of encoded) {
    out[offset++] = (bytes.length >> 8) & 0xff;
    out[offset++] = bytes.length & 0xff;
    out.set(bytes, offset);
    offset += bytes.length;
  }
  return out;
}

function validatePlaintextJson(bytes, expectedHash) {
  if (bytes.length > MAX_INPUT_BYTES) return 'PLAINTEXT_INVALID';
  let parsed;
  try { parsed = parseSnapshotBytes(bytes); }
  catch { return 'PLAINTEXT_INVALID'; }
  let canonical;
  try { canonical = canonicalize(parsed); }
  catch { return 'PLAINTEXT_INVALID'; }
  const textValue = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  if (textValue !== canonical) return 'PLAINTEXT_INVALID';
  if (expectedHash !== undefined && (!okString(expectedHash) || !HEX.test(expectedHash) || sha256Hex(canonical) !== expectedHash)) {
    return 'PLAINTEXT_HASH_MISMATCH';
  }
  return 'VALID';
}
function validatePlaintextHash(bytes, expectedHash) {
  if (bytes.length > MAX_INPUT_BYTES) return 'PLAINTEXT_INVALID';
  if (expectedHash !== undefined && (!okString(expectedHash) || !HEX.test(expectedHash) || sha256Hex(bytes) !== expectedHash)) {
    return 'PLAINTEXT_HASH_MISMATCH';
  }
  return 'VALID';
}

export async function verifyNativeRecord(packet, keyBytes) {
  let combined;
  let plaintext;
  try {
    if (!keys(packet, ['format', 'entityType', 'sequence', 'encryptionVersion', 'rawPayload'], ['expectedPlaintextSha256'])
      || packet.format !== 'memoriaia-native-record-v1'
      || !okString(packet.entityType)
      || !Number.isSafeInteger(packet.sequence) || packet.sequence < 0 || packet.sequence > 0xffffffff
      || packet.encryptionVersion !== 1) return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
    combined = decodeBase64Url(packet.rawPayload);
    if (!combined || combined.length < IV_BYTES + TAG_BYTES + 1) return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
    try {
      plaintext = await decryptAesGcmRawKey(keyBytes, combined.slice(0, IV_BYTES), combined.slice(IV_BYTES), buildNativeRecordAad(packet.entityType, packet.sequence));
    } catch {
      return result('AUTHENTICATION_FAILED', { auth: 'FAIL' });
    }
    const code = validatePlaintextJson(plaintext, packet.expectedPlaintextSha256);
    return result(code, { auth: 'VALID' });
  } catch {
    return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
  } finally {
    if (combined) combined.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

export async function verifyAad2Envelope(packet, keyBytes) {
  let envelope;
  let plaintext;
  try {
    if (!keys(packet, ['format', 'aad', 'envelope'], ['expectedPlaintextSha256']) || packet.format !== 'memoriaia-aad2-envelope-v1') return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
    envelope = decodeBase64Url(packet.envelope);
    if (!envelope || envelope.length < 4) return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
    const header = envelope.slice(0, 4);
    const headerIs = value => header.length === 4 && value.every((b, i) => header[i] === b);
    if (headerIs([0x4c, 0x45, 0x47, 0x30]) || headerIs([0x45, 0x4e, 0x43, 0x31])) return result('LEGACY_BLOCKED', { auth: 'NOT_RUN' });
    if (!headerIs([0x41, 0x41, 0x44, 0x32])) return result('UNKNOWN_HEADER', { auth: 'NOT_RUN' });
    const body = envelope.slice(4);
    if (body.length < IV_BYTES + TAG_BYTES) return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
    let aad;
    try { aad = buildAad2Bytes(packet.aad); }
    catch { return result('SCHEMA_INVALID', { auth: 'NOT_RUN' }); }
    try { plaintext = await decryptAesGcmRawKey(keyBytes, body.slice(0, IV_BYTES), body.slice(IV_BYTES), aad); }
    catch { return result('AUTHENTICATION_FAILED', { auth: 'FAIL' }); }
    const code = validatePlaintextHash(plaintext, packet.expectedPlaintextSha256);
    return result(code, { auth: 'VALID' });
  } catch {
    return result('SCHEMA_INVALID', { auth: 'NOT_RUN' });
  } finally {
    if (envelope) envelope.fill(0);
    if (plaintext) plaintext.fill(0);
  }
}

function pacMajor(version) {
  if (!okString(version)) return null;
  const m = /^(\d+)\.\d+\.\d+$/.exec(version);
  return m ? Number(m[1]) : null;
}

function validPacHeader(a) {
  if (!keys(a, ['artifact', 'version', 'schemaVersion', 'createdAt', 'ownerFingerprint', 'integrityStatus', 'chainLength', 'chainHeadHash', 'encryption', 'mml', 'd2ExtensionSlot', 'payload'])
    || a.artifact !== 'memoriaia-portability'
    || pacMajor(a.version) !== 1
    || !Number.isSafeInteger(a.schemaVersion) || a.schemaVersion < 0
    || !strictIso(a.createdAt)
    || !okString(a.ownerFingerprint) || !HEX.test(a.ownerFingerprint)
    || !['VALID', 'CORRUPTED', 'UNCHECKED'].includes(a.integrityStatus)
    || !Number.isSafeInteger(a.chainLength) || a.chainLength <= 0
    || !okString(a.chainHeadHash) || !HEX.test(a.chainHeadHash)
    || !keys(a.encryption, ['artifactEncrypted', 'exportKeyDerivation', 'algorithm', 'sourceEpochCount'])
    || !Number.isSafeInteger(a.encryption.sourceEpochCount) || a.encryption.sourceEpochCount < 0
    || !keys(a.mml, ['blobTransport', 'attachmentCount', 'totalBlobSize'])
    || a.mml.blobTransport !== 'pointers-only'
    || !Number.isSafeInteger(a.mml.attachmentCount) || a.mml.attachmentCount < 0
    || a.mml.totalBlobSize !== null
    || a.d2ExtensionSlot !== null) return false;
  const encrypted = a.encryption.artifactEncrypted === true
    && a.encryption.exportKeyDerivation === 'PBKDF2-passphrase'
    && a.encryption.algorithm === 'AES-256-GCM'
    && okString(a.payload)
    && B64URL.test(a.payload);
  const plaintext = a.encryption.artifactEncrypted === false
    && a.encryption.exportKeyDerivation === 'none'
    && a.encryption.algorithm === 'none'
    && object(a.payload);
  return encrypted || plaintext;
}

export function canonicalizePacAad(artifact) {
  if (artifact.d2ExtensionSlot !== null) throw new Error('AAD_INVALID');
  return canonicalize({
    artifact: artifact.artifact,
    chainHeadHash: artifact.chainHeadHash,
    chainLength: artifact.chainLength,
    createdAt: artifact.createdAt,
    d2ExtensionSlot: null,
    encryption: {
      algorithm: artifact.encryption.algorithm,
      artifactEncrypted: artifact.encryption.artifactEncrypted,
      exportKeyDerivation: artifact.encryption.exportKeyDerivation,
      sourceEpochCount: artifact.encryption.sourceEpochCount,
    },
    integrityStatus: artifact.integrityStatus,
    mml: {
      attachmentCount: artifact.mml.attachmentCount,
      blobTransport: artifact.mml.blobTransport,
      totalBlobSize: artifact.mml.totalBlobSize,
    },
    ownerFingerprint: artifact.ownerFingerprint,
    schemaVersion: artifact.schemaVersion,
    version: artifact.version,
  });
}

function validateNativePacPayload(payload, artifact) {
  if (!keys(payload, ['memoryCore', 'ledgerAudit', 'systemMeta'])) return result('PAYLOAD_INVALID');
  if (!Array.isArray(payload.memoryCore) || !Array.isArray(payload.ledgerAudit) || !object(payload.systemMeta) || payload.memoryCore.length === 0) return result('PAYLOAD_INVALID');
  if (!Object.values(payload.systemMeta).every(okString)) return result('PAYLOAD_INVALID');
  for (let i = 0; i < payload.memoryCore.length; i++) {
    const r = payload.memoryCore[i];
    if (!strictIso(r?.timestamp) || !AUTHORITY_SOURCES.has(r?.authoritySource) || !ENTITY_TYPES.has(r?.entityType) || !Number.isSafeInteger(r?.sequence) || r.sequence < 0 || r.sequence > 0xffffffff) return result('RECORD_SCHEMA_INVALID', { index: i });
    if (r?.encryptionVersion !== null && r?.encryptionVersion !== undefined && r.encryptionVersion !== 1) return result('RECORD_SCHEMA_INVALID', { index: i });
    if (r?.encryptionVersion === 1) {
      const raw = decodeBase64Url(r.rawPayload);
      if (!raw || raw.length < IV_BYTES + TAG_BYTES + 1) return result('RECORD_SCHEMA_INVALID', { index: i });
    }
  }
  const chain = verifyNativeRecords(payload.memoryCore, { expectedTip: artifact.chainHeadHash });
  if (!chain.valid) return chain;
  if (artifact.chainLength !== payload.memoryCore.length) return result('CHAIN_LENGTH_MISMATCH');
  const genesis = payload.memoryCore[0];
  if (artifact.ownerFingerprint !== sha256Hex(genesis.recordHash)) return result('OWNER_FINGERPRINT_MISMATCH');
  return result('VALID');
}

function validateAuditRows(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return 'NO_AUDIT_DATA';
  const required = ['audit_id', 'timestamp', 'agent', 'action', 'contract', 'entity_id', 'authority_source', 'changes_hash', 'prev_audit_hash', 'audit_hash'];
  const actions = new Set(['create', 'read', 'verify_fail', 'integrity_check', 'export', 'context_purge']);
  const contracts = new Set(['MemoryCore', 'ExternalContext', 'SystemMeta']);
  const sources = new Set(['explicit_user_action', 'implicit_user_flow', 'passive_system_process', 'kill_switch']);
  let prev = ZERO_HASH;
  for (let i = 0; i < rows.length; i++) {
    const r = rows[i];
    if (!keys(r, required)
      || r.audit_id !== i + 1
      || !strictIso(r.timestamp)
      || !okString(r.agent) || r.agent.length === 0
      || !actions.has(r.action)
      || !contracts.has(r.contract)
      || !okString(r.entity_id) || r.entity_id.length === 0
      || !sources.has(r.authority_source)
      || !(r.changes_hash === null || (okString(r.changes_hash) && HEX.test(r.changes_hash)))
      || !okString(r.prev_audit_hash) || !HEX.test(r.prev_audit_hash)
      || !okString(r.audit_hash) || !HEX.test(r.audit_hash)
      || r.prev_audit_hash !== prev) return 'AUDIT_INVALID';
    const input = {
      audit_id: r.audit_id,
      timestamp: r.timestamp,
      agent: r.agent,
      action: r.action,
      contract: r.contract,
      entity_id: r.entity_id,
      authority_source: r.authority_source,
      changes_hash: r.changes_hash,
      prev_audit_hash: r.prev_audit_hash,
    };
    if (sha256Hex(canonicalize(input)) !== r.audit_hash) return 'AUDIT_INVALID';
    prev = r.audit_hash;
  }
  return 'VALID';
}

export async function verifyNativePac(artifact, passphrase) {
  const base = { auth: 'NOT_RUN', recordChain: 'NOT_RUN', audit: 'NOT_RUN' };
  let plaintext;
  try {
    if (!validPacHeader(artifact)) return result('SCHEMA_INVALID', base);
    const encrypted = artifact.encryption.artifactEncrypted === true;
    let payload;
    const authStatus = encrypted ? 'VALID' : 'NOT_APPLICABLE';
    if (encrypted) {
      try { plaintext = await decryptPacPayload(artifact.payload, passphrase, canonicalizePacAad(artifact)); }
      catch (e) { return result(e.message === 'SCHEMA_INVALID' ? 'SCHEMA_INVALID' : 'AUTHENTICATION_FAILED', { ...base, auth: e.message === 'SCHEMA_INVALID' ? 'NOT_RUN' : 'FAIL' }); }
      try { payload = parseSnapshotBytes(plaintext); }
      catch { return result('PAYLOAD_INVALID', { ...base, auth: authStatus, recordChain: 'PAYLOAD_INVALID' }); }
      let canonical;
      try { canonical = canonicalize(payload); }
      catch { return result('PAYLOAD_INVALID', { ...base, auth: authStatus, recordChain: 'PAYLOAD_INVALID' }); }
      const decoded = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(plaintext);
      if (decoded !== canonical) return result('PAYLOAD_INVALID', { ...base, auth: authStatus, recordChain: 'PAYLOAD_INVALID' });
    } else {
      payload = artifact.payload;
      try { canonicalize(payload); }
      catch { return result('PAYLOAD_INVALID', { ...base, auth: authStatus, recordChain: 'PAYLOAD_INVALID' }); }
    }
    const chain = validateNativePacPayload(payload, artifact);
    if (!chain.valid) return result(chain.code, { ...base, auth: authStatus, recordChain: chain.code, index: chain.index });
    const audit = validateAuditRows(payload.ledgerAudit);
    if (audit === 'AUDIT_INVALID') return result('AUDIT_INVALID', { auth: authStatus, recordChain: 'VALID', audit });
    return result('VALID', { auth: authStatus, recordChain: 'VALID', audit });
  } catch {
    return result('SCHEMA_INVALID', base);
  } finally {
    if (plaintext) plaintext.fill(0);
  }
}

function readJsonFile(path) {
  if (statSync(path).size > MAX_INPUT_BYTES) throw new Error('INPUT_TOO_LARGE');
  return parseSnapshotBytes(readFileSync(path));
}

async function main(args) {
  if (args.length !== 3 || !['record', 'aad2', 'pac'].includes(args[0])) return { verdict: result('USAGE_ERROR'), exit: 2 };
  let packet;
  try { packet = readJsonFile(args[1]); }
  catch { return { verdict: result('INPUT_INVALID'), exit: 2 }; }
  try {
    if (args[0] === 'pac') {
      if (statSync(args[2]).size > MAX_INPUT_BYTES) return { verdict: result('INPUT_INVALID'), exit: 2 };
      const passphrase = readFileSync(args[2], 'utf8');
      const verdict = await verifyNativePac(packet, passphrase);
      return { verdict, exit: verdict.valid ? 0 : 1 };
    }
    if (statSync(args[2]).size !== 32) return { verdict: result('KEY_INVALID'), exit: 2 };
    const key = readFileSync(args[2]);
    try {
      const verdict = args[0] === 'record' ? await verifyNativeRecord(packet, key) : await verifyAad2Envelope(packet, key);
      return { verdict, exit: verdict.valid ? 0 : 1 };
    } finally {
      key.fill(0);
    }
  } catch {
    return { verdict: result('RUNTIME_ERROR'), exit: 3 };
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const r = await main(process.argv.slice(2));
    console.log(JSON.stringify(r.verdict));
    process.exitCode = r.exit;
  } catch {
    console.log(JSON.stringify(result('RUNTIME_ERROR')));
    process.exitCode = 3;
  }
}