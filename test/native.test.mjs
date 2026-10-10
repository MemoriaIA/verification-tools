import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { canonicalize } from '../canonical.mjs';
import {
  buildNativeRecordAad,
  buildAad2Bytes,
  verifyAad2Envelope,
  verifyNativePac,
  derivePbkdf2Aes256Key,
  verifyNativeRecord,
} from '../verify-native.mjs';

const text = new TextEncoder();
const HEX_ZERO = '0'.repeat(64);
const PASS = 'correct horse battery staple';
const RECORD_KEY = randomBytes(32);
const AAD2_KEY = randomBytes(32);

const b64u = bytes => Buffer.from(bytes).toString('base64url');
const sha256Hex = input => createHash('sha256').update(input).digest('hex');
const mutateB64u = value => {
  const bytes = Buffer.from(value, 'base64url');
  bytes[Math.min(12, bytes.length - 1)] ^= 1;
  return bytes.toString('base64url');
};

async function importAes(keyBytes, usages = ['encrypt', 'decrypt']) {
  return crypto.subtle.importKey('raw', keyBytes, { name: 'AES-GCM' }, false, usages);
}

async function aesGcm(keyBytes, plaintextBytes, aadBytes) {
  const key = await importAes(keyBytes);
  const iv = randomBytes(12);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadBytes, tagLength: 128 }, key, plaintextBytes));
  const combined = new Uint8Array(iv.length + encrypted.length);
  combined.set(iv, 0);
  combined.set(encrypted, iv.length);
  return b64u(combined);
}

function hashRecord(record) {
  const input = {
    authority_source: record.authoritySource,
    entity_type: record.entityType,
    payload: record.encryptionVersion === 1 ? record.rawPayload : canonicalize(record.payload),
    prev_hash: record.prevHash,
    sequence: record.sequence,
    timestamp: record.timestamp,
  };
  if (record.encryptionVersion === 1) input.encryption_version = 1;
  return sha256Hex(canonicalize(input));
}

async function encryptedRecordPayload(keyBytes, entityType, sequence, value) {
  const plaintext = canonicalize(value);
  return aesGcm(keyBytes, text.encode(plaintext), buildNativeRecordAad(entityType, sequence));
}

function genesisRecord() {
  const record = {
    id: 'MEMORIAIA_GENESIS_V1',
    sequence: 0,
    timestamp: '2026-01-01T00:00:00.000Z',
    authoritySource: 'passive_system_process',
    entityType: 'system_init',
    payload: { created_by: 'system', event: 'GENESIS', version: '1.0.0' },
    prevHash: HEX_ZERO,
    encryptionVersion: null,
    keyEpoch: null,
  };
  record.rawPayload = canonicalize(record.payload);
  record.recordHash = hashRecord(record);
  return record;
}

async function memoryCore() {
  const genesis = genesisRecord();
  const payload = await encryptedRecordPayload(RECORD_KEY, 'memory', 1, { body: 'encrypted memory' });
  const second = {
    id: 'mem-1',
    sequence: 1,
    timestamp: '2026-01-01T00:01:00.000Z',
    authoritySource: 'explicit_user_action',
    entityType: 'memory',
    payload: {},
    prevHash: genesis.recordHash,
    encryptionVersion: 1,
    keyEpoch: 0,
    rawPayload: payload,
  };
  second.recordHash = hashRecord(second);
  return [genesis, second];
}

function pacAad(artifact) {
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

async function derivePacKey(passphrase, salt) {
  const material = await crypto.subtle.importKey('raw', text.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 600_000, hash: 'SHA-256' }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function encryptPacPayload(plaintext, passphrase, aad) {
  const salt = randomBytes(32);
  const iv = randomBytes(12);
  const key = await derivePacKey(passphrase, salt);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: text.encode(aad), tagLength: 128 }, key, text.encode(plaintext)));
  const combined = new Uint8Array(salt.length + iv.length + encrypted.length);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(encrypted, salt.length + iv.length);
  return b64u(combined);
}

function auditRows(records) {
  const firstInput = { audit_id: 1, timestamp: records[0].timestamp, agent: 'LocalProducerA', action: 'create', contract: 'MemoryCore', entity_id: records[0].id, authority_source: 'passive_system_process', changes_hash: sha256Hex(records[0].rawPayload), prev_audit_hash: HEX_ZERO };
  const first = { ...firstInput, audit_hash: sha256Hex(canonicalize(firstInput)) };
  const secondInput = { audit_id: 2, timestamp: records[1].timestamp, agent: 'LocalProducerB', action: 'create', contract: 'MemoryCore', entity_id: records[1].id, authority_source: 'explicit_user_action', changes_hash: records[1].recordHash, prev_audit_hash: first.audit_hash };
  const second = { ...secondInput, audit_hash: sha256Hex(canonicalize(secondInput)) };
  return [first, second];
}

async function encryptedPac(overrides = {}, payloadOverride) {
  const records = await memoryCore();
  const payload = payloadOverride ?? { memoryCore: records, ledgerAudit: auditRows(records), systemMeta: { schema: '1' } };
  const base = {
    artifact: 'memoriaia-portability',
    version: '1.0.0',
    schemaVersion: 1,
    createdAt: '2026-01-01T00:02:00.000Z',
    ownerFingerprint: sha256Hex(records[0].recordHash),
    integrityStatus: 'VALID',
    chainLength: records.length,
    chainHeadHash: records.at(-1).recordHash,
    encryption: {
      artifactEncrypted: true,
      exportKeyDerivation: 'PBKDF2-passphrase',
      algorithm: 'AES-256-GCM',
      sourceEpochCount: 1,
    },
    mml: { blobTransport: 'pointers-only', attachmentCount: 0, totalBlobSize: null },
    d2ExtensionSlot: null,
  };
  Object.assign(base, overrides);
  base.payload = await encryptPacPayload(canonicalize(payload), PASS, pacAad(base));
  return base;
}

async function plaintextPac() {
  const records = await memoryCore();
  return {
    artifact: 'memoriaia-portability',
    version: '1.0.0',
    schemaVersion: 1,
    createdAt: '2026-01-01T00:02:00.000Z',
    ownerFingerprint: sha256Hex(records[0].recordHash),
    integrityStatus: 'VALID',
    chainLength: records.length,
    chainHeadHash: records.at(-1).recordHash,
    encryption: {
      artifactEncrypted: false,
      exportKeyDerivation: 'none',
      algorithm: 'none',
      sourceEpochCount: 1,
    },
    mml: { blobTransport: 'pointers-only', attachmentCount: 0, totalBlobSize: null },
    d2ExtensionSlot: null,
    payload: { memoryCore: records, ledgerAudit: auditRows(records), systemMeta: { schema: '1' } },
  };
}
test('native record inspection authenticates exact persisted bytes and parses canonical plaintext', async () => {
  const rawPayload = await encryptedRecordPayload(RECORD_KEY, 'memory', 1, { body: 'encrypted memory' });
  const packet = {
    format: 'memoriaia-native-record-v1',
    entityType: 'memory',
    sequence: 1,
    encryptionVersion: 1,
    rawPayload,
    expectedPlaintextSha256: sha256Hex(canonicalize({ body: 'encrypted memory' })),
  };

  assert.deepEqual(await verifyNativeRecord(packet, RECORD_KEY), { valid: true, code: 'VALID', auth: 'VALID' });

  assert.equal((await verifyNativeRecord({ ...packet, entityType: 'person' }, RECORD_KEY)).code, 'AUTHENTICATION_FAILED');
  assert.equal((await verifyNativeRecord({ ...packet, sequence: 2 }, RECORD_KEY)).code, 'AUTHENTICATION_FAILED');
  assert.equal((await verifyNativeRecord(packet, randomBytes(32))).code, 'AUTHENTICATION_FAILED');
  assert.equal((await verifyNativeRecord({ ...packet, encryptionVersion: 2 }, RECORD_KEY)).code, 'SCHEMA_INVALID');
  assert.equal((await verifyNativeRecord({ ...packet, sequence: 2 ** 32 }, RECORD_KEY)).code, 'SCHEMA_INVALID');
  assert.equal((await verifyNativeRecord({ ...packet, rawPayload: mutateB64u(rawPayload) }, RECORD_KEY)).code, 'AUTHENTICATION_FAILED');
  assert.equal((await verifyNativeRecord({ ...packet, rawPayload: rawPayload + '=' }, RECORD_KEY)).code, 'SCHEMA_INVALID');
});

test('AAD2 inspection accepts only AAD2 and rejects legacy, unknown, malformed AAD, and wrong key', async () => {
  const aad = { ownerId: 'owner-1', entityType: 'memory', timeBucket: '2026-01' };
  const key = await importAes(AAD2_KEY);
  const iv = randomBytes(12);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: buildAad2Bytes(aad), tagLength: 128 }, key, text.encode(canonicalize({ ok: true }))));
  const body = Buffer.concat([iv, encrypted]);
  const envelope = b64u(Buffer.concat([Buffer.from('AAD2', 'ascii'), body]));
  const packet = { format: 'memoriaia-aad2-envelope-v1', aad, envelope, expectedPlaintextSha256: sha256Hex(canonicalize({ ok: true })) };

  assert.deepEqual(await verifyAad2Envelope(packet, AAD2_KEY), { valid: true, code: 'VALID', auth: 'VALID' });
  const binaryIv = randomBytes(12);
  const binaryPlain = Buffer.from([0, 255, 1, 2, 3, 128, 10]);
  const binaryEncrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: binaryIv, additionalData: buildAad2Bytes(aad), tagLength: 128 }, key, binaryPlain));
  const binaryPacket = { format: 'memoriaia-aad2-envelope-v1', aad, envelope: b64u(Buffer.concat([Buffer.from('AAD2', 'ascii'), binaryIv, binaryEncrypted])), expectedPlaintextSha256: sha256Hex(binaryPlain) };
  assert.deepEqual(await verifyAad2Envelope(binaryPacket, AAD2_KEY), { valid: true, code: 'VALID', auth: 'VALID' });
  const emptyIv = randomBytes(12);
  const emptyEncrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: emptyIv, additionalData: buildAad2Bytes(aad), tagLength: 128 }, key, new Uint8Array()));
  const emptyPacket = { format: 'memoriaia-aad2-envelope-v1', aad, envelope: b64u(Buffer.concat([Buffer.from('AAD2', 'ascii'), emptyIv, emptyEncrypted])), expectedPlaintextSha256: sha256Hex(new Uint8Array()) };
  assert.deepEqual(await verifyAad2Envelope(emptyPacket, AAD2_KEY), { valid: true, code: 'VALID', auth: 'VALID' });
  assert.equal((await verifyAad2Envelope({ ...binaryPacket, expectedPlaintextSha256: 'a'.repeat(64) }, AAD2_KEY)).code, 'PLAINTEXT_HASH_MISMATCH');
  assert.equal((await verifyAad2Envelope({ ...packet, envelope: b64u(Buffer.concat([Buffer.from('LEG0', 'ascii'), text.encode('x')])) }, AAD2_KEY)).code, 'LEGACY_BLOCKED');
  assert.equal((await verifyAad2Envelope({ ...packet, envelope: b64u(Buffer.concat([Buffer.from('ENC1', 'ascii'), body])) }, AAD2_KEY)).code, 'LEGACY_BLOCKED');
  assert.equal((await verifyAad2Envelope({ ...packet, envelope: b64u(Buffer.concat([Buffer.from('BAD!', 'ascii'), body])) }, AAD2_KEY)).code, 'UNKNOWN_HEADER');
  assert.equal((await verifyAad2Envelope({ ...packet, envelope: b64u(Buffer.concat([Buffer.from([0xc1, 0xc1, 0xc4, 0xb2]), body])) }, AAD2_KEY)).code, 'UNKNOWN_HEADER');
  assert.equal((await verifyAad2Envelope({ ...packet, aad: { ...aad, ownerId: 'x'.repeat(65536) } }, AAD2_KEY)).code, 'SCHEMA_INVALID');
  assert.equal((await verifyAad2Envelope(packet, randomBytes(32))).code, 'AUTHENTICATION_FAILED');
});

test('encrypted PAC validates transport auth, native payload schema, chain hashes, and owner fingerprint', async () => {
  const artifact = await encryptedPac();
  assert.deepEqual(await verifyNativePac(artifact, PASS), { valid: true, code: 'VALID', auth: 'VALID', recordChain: 'VALID', audit: 'VALID' });
  assert.deepEqual(await verifyNativePac(await plaintextPac()), { valid: true, code: 'VALID', auth: 'NOT_APPLICABLE', recordChain: 'VALID', audit: 'VALID' });
  const noAuditRecords = await memoryCore();
  const noAudit = await encryptedPac({ chainLength: noAuditRecords.length, chainHeadHash: noAuditRecords.at(-1).recordHash, ownerFingerprint: sha256Hex(noAuditRecords[0].recordHash) }, { memoryCore: noAuditRecords, ledgerAudit: [], systemMeta: { schema: '1' } });
  assert.equal((await verifyNativePac(noAudit, PASS)).audit, 'NO_AUDIT_DATA');

  const wrongPassphrase = await verifyNativePac(artifact, 'wrong passphrase');
  assert.equal(wrongPassphrase.code, 'AUTHENTICATION_FAILED');

  const tamperedPayload = { ...artifact, payload: mutateB64u(artifact.payload) };
  assert.equal((await verifyNativePac(tamperedPayload, PASS)).code, 'AUTHENTICATION_FAILED');

  const aadChanged = { ...artifact, chainLength: artifact.chainLength + 1 };
  assert.equal((await verifyNativePac(aadChanged, PASS)).code, 'AUTHENTICATION_FAILED');

  const future = await encryptedPac({ version: '2.0.0' });
  assert.equal((await verifyNativePac(future, PASS)).code, 'SCHEMA_INVALID');

  const shortSalt = { ...artifact, payload: b64u(Buffer.concat([randomBytes(31), randomBytes(12), randomBytes(16)])) };
  assert.equal((await verifyNativePac(shortSalt, PASS)).code, 'SCHEMA_INVALID');

  const malformedPlain = await encryptedPac({}, { memoryCore: [], ledgerAudit: [], systemMeta: {} });
  assert.equal((await verifyNativePac(malformedPlain, PASS)).code, 'PAYLOAD_INVALID');
});

test('PAC rejects decrypted records with invalid genesis, hash, version, or key epoch metadata', async () => {
  const records = await memoryCore();
  const badGenesis = structuredClone(records);
  badGenesis[0].id = 'not-genesis';
  assert.equal((await verifyNativePac(await encryptedPac({}, { memoryCore: badGenesis, ledgerAudit: [], systemMeta: {} }), PASS)).code, 'GENESIS_INVALID');

  const badHash = structuredClone(records);
  badHash[1].recordHash = 'a'.repeat(64);
  assert.equal((await verifyNativePac(await encryptedPac({}, { memoryCore: badHash, ledgerAudit: [], systemMeta: {} }), PASS)).code, 'HASH_MISMATCH');


  const badNativeField = structuredClone(records);
  badNativeField[1].authoritySource = 'unknown_source';
  assert.equal((await verifyNativePac(await encryptedPac({}, { memoryCore: badNativeField, ledgerAudit: [], systemMeta: {} }), PASS)).code, 'RECORD_SCHEMA_INVALID');
  const badRecordVersion = structuredClone(records);
  badRecordVersion[1].encryptionVersion = 2;
  assert.equal((await verifyNativePac(await encryptedPac({}, { memoryCore: badRecordVersion, ledgerAudit: [], systemMeta: {} }), PASS)).code, 'RECORD_SCHEMA_INVALID');

  const badKeyEpoch = structuredClone(records);
  badKeyEpoch[1].keyEpoch = -1;
  assert.equal((await verifyNativePac(await encryptedPac({}, { memoryCore: badKeyEpoch, ledgerAudit: [], systemMeta: {} }), PASS)).code, 'RECORD_SCHEMA_INVALID');
});

test('PBKDF2 helper uses native salt floor and default iteration profile', async () => {
  const derived = await derivePbkdf2Aes256Key(text.encode(PASS), randomBytes(16));
  assert.equal(derived.length, 32);
  await assert.rejects(() => derivePbkdf2Aes256Key(text.encode(PASS), randomBytes(15)), /KDF_SALT_INVALID/);
  await assert.rejects(() => derivePbkdf2Aes256Key(text.encode(PASS), randomBytes(16), { iterations: 99_999 }), /KDF_PARAMS_INVALID/);
});
test('CLI returns deterministic verdict JSON and exit codes without emitting plaintext', async () => {
  const artifact = await encryptedPac();
  const recordPayload = await encryptedRecordPayload(RECORD_KEY, 'memory', 1, { body: 'cli record' });
  const recordPacket = {
    format: 'memoriaia-native-record-v1',
    entityType: 'memory',
    sequence: 1,
    encryptionVersion: 1,
    rawPayload: recordPayload,
    expectedPlaintextSha256: sha256Hex(canonicalize({ body: 'cli record' })),
  };
  const aad = { ownerId: 'owner-cli', entityType: 'memory', timeBucket: '2026-01' };
  const aadKey = await importAes(AAD2_KEY);
  const aadIv = randomBytes(12);
  const aadEncrypted = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: aadIv, additionalData: buildAad2Bytes(aad), tagLength: 128 }, aadKey, text.encode(canonicalize({ body: 'cli aad2' }))));
  const aadPacket = {
    format: 'memoriaia-aad2-envelope-v1',
    aad,
    envelope: b64u(Buffer.concat([Buffer.from('AAD2', 'ascii'), aadIv, aadEncrypted])),
    expectedPlaintextSha256: sha256Hex(canonicalize({ body: 'cli aad2' })),
  };
  const dir = mkdtempSync(join(tmpdir(), 'native-verifier-'));
  try {
    const artifactPath = join(dir, 'artifact.json');
    const passPath = join(dir, 'passphrase.txt');
    const wrongPassPath = join(dir, 'wrong-passphrase.txt');
    const recordPath = join(dir, 'record.json');
    const aadPath = join(dir, 'aad2.json');
    const recordKeyPath = join(dir, 'record.key');
    const aadKeyPath = join(dir, 'aad2.key');
    writeFileSync(artifactPath, JSON.stringify(artifact), 'utf8');
    writeFileSync(passPath, PASS, 'utf8');
    writeFileSync(wrongPassPath, 'wrong passphrase', 'utf8');
    writeFileSync(recordPath, JSON.stringify(recordPacket), 'utf8');
    writeFileSync(aadPath, JSON.stringify(aadPacket), 'utf8');
    writeFileSync(recordKeyPath, RECORD_KEY);
    writeFileSync(aadKeyPath, AAD2_KEY);
    const script = fileURLToPath(new URL('../verify-native.mjs', import.meta.url));

    const pacRun = spawnSync(process.execPath, [script, 'pac', artifactPath, passPath], { encoding: 'utf8' });
    assert.equal(pacRun.status, 0);
    assert.equal(pacRun.stderr, '');
    assert.deepEqual(JSON.parse(pacRun.stdout), { valid: true, code: 'VALID', auth: 'VALID', recordChain: 'VALID', audit: 'VALID' });
    assert.equal(pacRun.stdout.includes('encrypted memory'), false);

    const recordRun = spawnSync(process.execPath, [script, 'record', recordPath, recordKeyPath], { encoding: 'utf8' });
    assert.equal(recordRun.status, 0);
    assert.deepEqual(JSON.parse(recordRun.stdout), { valid: true, code: 'VALID', auth: 'VALID' });
    assert.equal(recordRun.stdout.includes('cli record'), false);

    const aadRun = spawnSync(process.execPath, [script, 'aad2', aadPath, aadKeyPath], { encoding: 'utf8' });
    assert.equal(aadRun.status, 0);
    assert.deepEqual(JSON.parse(aadRun.stdout), { valid: true, code: 'VALID', auth: 'VALID' });
    assert.equal(aadRun.stdout.includes('cli aad2'), false);

    const wrongRun = spawnSync(process.execPath, [script, 'pac', artifactPath, wrongPassPath], { encoding: 'utf8' });
    assert.equal(wrongRun.status, 1);
    assert.equal(JSON.parse(wrongRun.stdout).code, 'AUTHENTICATION_FAILED');

    const usageRun = spawnSync(process.execPath, [script, 'pac', artifactPath], { encoding: 'utf8' });
    assert.equal(usageRun.status, 2);
    assert.equal(JSON.parse(usageRun.stdout).code, 'USAGE_ERROR');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});