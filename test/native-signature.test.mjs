import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, webcrypto } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { canonicalize } from '../canonical.mjs';
import { verifyNativeSignature } from '../verify-native-signature.mjs';

const DOMAIN = 'memoria:device_cert:v1';
const ZERO_HASH = '0'.repeat(64);
const ONE_HASH = '1'.repeat(64);
const TWO_HASH = '2'.repeat(64);

const b64u = bytes => Buffer.from(bytes).toString('base64url');
const envelope = canonicalPayload => Buffer.concat([
  Buffer.from(DOMAIN, 'utf8'),
  Buffer.from([0]),
  Buffer.from(canonicalPayload, 'utf8')
]);
const deviceIdFromJwk = jwk => createHash('sha256')
  .update(Buffer.concat([
    Buffer.from([4]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url')
  ]))
  .digest('hex');

async function keyPair() {
  return webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
}

async function nativePacket(overrides = {}) {
  const issuer = await keyPair();
  const other = await keyPair();
  const issuerPublic = await webcrypto.subtle.exportKey('jwk', issuer.publicKey);
  const otherPublic = await webcrypto.subtle.exportKey('jwk', other.publicKey);
  const issuerId = deviceIdFromJwk(issuerPublic);
  const subjectId = TWO_HASH;
  const unsignedRecord = {
    entity_type: 'device_cert',
    data: {
      cert_id: '11111111-1111-4111-8111-111111111111',
      subject_device_id: subjectId,
      issuer_device_id: issuerId,
      signature: '',
      issued_at: '2026-10-10T00:00:00.000Z',
      prev_hash: ZERO_HASH
    }
  };
  const canonicalPayload = canonicalize(unsignedRecord);
  const signature = await webcrypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    issuer.privateKey,
    envelope(canonicalPayload)
  );
  const packet = {
    format: 'memoriaia-native-device-cert-signature-v1',
    record: {
      entity_type: 'device_cert',
      data: { ...unsignedRecord.data, signature: b64u(new Uint8Array(signature)) }
    },
    issuer_public_key: {
      kty: issuerPublic.kty,
      crv: issuerPublic.crv,
      x: issuerPublic.x,
      y: issuerPublic.y
    }
  };
  return { packet: structuredClone(packet), issuerId, otherPublic, ...overrides };
}

test('accepts native device_cert signature over full sigchain wrapper with blank signature field', async () => {
  const { packet, issuerId } = await nativePacket();
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: true, code: 'VALID' });
});

test('rejects when external trust pin does not match the issuer key before trusting packet key material', async () => {
  const { packet } = await nativePacket();
  assert.deepEqual(verifyNativeSignature(packet, ONE_HASH), { valid: false, code: 'UNTRUSTED_KEY' });
});

test('rejects public key substitution even when the packet still carries a valid original signature', async () => {
  const { packet, issuerId, otherPublic } = await nativePacket();
  packet.issuer_public_key = { kty: otherPublic.kty, crv: otherPublic.crv, x: otherPublic.x, y: otherPublic.y };
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'UNTRUSTED_KEY' });
});

test('rejects mutation of signed certificate fields', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.record.data.subject_device_id = ONE_HASH;
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'SIGNATURE_INVALID' });
});

test('rejects mutation of prev_hash inside the signed wrapper', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.record.data.prev_hash = ONE_HASH;
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'SIGNATURE_INVALID' });
});

test('rejects malformed native hash fields and uppercase hashes', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.record.data.issuer_device_id = issuerId.toUpperCase();
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'SCHEMA_INVALID' });
});

test('rejects wrong native format and domain projection packets', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.format = 'memoriaia-signature-envelope-v1';
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'SCHEMA_INVALID' });
});

test('rejects unsupported revocation-shaped native records rather than inventing a revocation signature contract', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.record = {
    entity_type: 'device_revocation',
    data: {
      revocation_id: '22222222-2222-4222-8222-222222222222',
      target_device_id: TWO_HASH,
      revoked_by_device_id: issuerId,
      reason: 'MANUAL',
      revoked_at: '2026-10-10T00:00:00.000Z',
      prev_hash: ZERO_HASH
    }
  };
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'UNSUPPORTED_NATIVE_RECORD_TYPE' });
});

test('rejects non-P1363 signature encodings and padded base64', async () => {
  const { packet, issuerId } = await nativePacket();
  packet.record.data.signature = packet.record.data.signature + '=';
  assert.deepEqual(verifyNativeSignature(packet, issuerId), { valid: false, code: 'SIGNATURE_INVALID' });
});

test('CLI returns deterministic exit codes and JSON for valid and invalid packets', async () => {
  const { packet, issuerId } = await nativePacket();
  const dir = mkdtempSync(join(tmpdir(), 'memoria-native-signature-'));
  try {
    const validPath = join(dir, 'valid.json');
    const invalidPath = join(dir, 'invalid.json');
    writeFileSync(validPath, JSON.stringify(packet), 'utf8');
    const invalid = structuredClone(packet);
    invalid.record.data.issued_at = '2026-10-10T00:00:01.000Z';
    writeFileSync(invalidPath, JSON.stringify(invalid), 'utf8');

    const ok = spawnSync(process.execPath, ['verify-native-signature.mjs', validPath, '--expected-issuer-sha256', issuerId], { cwd: process.cwd(), encoding: 'utf8' });
    assert.equal(ok.status, 0);
    assert.match(ok.stdout, /"code":"VALID"/);

    const bad = spawnSync(process.execPath, ['verify-native-signature.mjs', invalidPath, '--expected-issuer-sha256', issuerId], { cwd: process.cwd(), encoding: 'utf8' });
    assert.equal(bad.status, 1);
    assert.match(bad.stdout, /"code":"SIGNATURE_INVALID"/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});