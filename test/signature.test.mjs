import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { verifySignature } from '../verify-signature.mjs';
import { canonicalize } from '../canonical.mjs';

const root = new URL('../', import.meta.url);
const verifierPath = new URL('verify-signature.mjs', root).pathname.replace(/^\/(\w:)/, '$1');

function keyHash(jwk) {
  return createHash('sha256').update(Buffer.concat([
    Buffer.from([4]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url')
  ])).digest('hex');
}

function payloadForDomain(domain, signerId) {
  if (domain === 'memoria:chain_tip:v1') {
    return canonicalize({ chain_tip_hash: 'a'.repeat(64), sequence: 1 });
  }
  if (domain === 'memoria:device_cert:v1') {
    return canonicalize({
      cert_id: 'cert-1',
      issued_at: '2026-01-01T00:00:00.000Z',
      issuer_device_id: signerId,
      prev_hash: '0'.repeat(64),
      subject_device_id: 'b'.repeat(64)
    });
  }
  if (domain === 'memoria:device_revocation:v1') {
    return canonicalize({
      prev_hash: '0'.repeat(64),
      reason: 'MANUAL',
      revoked_at: '2026-01-01T00:00:00.000Z',
      revoked_by_device_id: signerId,
      revocation_id: 'revocation-1',
      target_device_id: 'b'.repeat(64)
    });
  }
  throw new Error('unknown test domain');
}

function mutateSignature(signature) {
  const bytes = Buffer.from(signature, 'base64url');
  bytes[0] ^= 1;
  return bytes.toString('base64url');
}

function makePacket({ domain = 'memoria:chain_tip:v1', payload } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync('ec', {
    namedCurve: 'P-256',
    publicKeyEncoding: { format: 'jwk' }
  });
  const publicJwk = publicKey;
  const expectedKeyHash = keyHash(publicJwk);
  const signedPayload = payload ?? payloadForDomain(domain, expectedKeyHash);
  const message = Buffer.concat([Buffer.from(domain), Buffer.from([0]), Buffer.from(signedPayload)]);
  const signature = sign('sha256', message, { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  return {
    packet: {
      format: 'memoriaia-signature-envelope-v1',
      domain,
      payload: signedPayload,
      public_key: publicJwk,
      signature
    },
    expectedKeyHash
  };
}

const clone = v => JSON.parse(JSON.stringify(v));
const code = (packet, expectedKeyHash) => verifySignature(packet, expectedKeyHash).code;

test('valid P-256 signature envelope passes with explicit key pin', () => {
  const { packet, expectedKeyHash } = makePacket();
  assert.deepEqual(verifySignature(packet, expectedKeyHash), { valid: true, code: 'VALID' });
});

test('all admitted domains verify when signed over domain separator and payload', () => {
  for (const domain of ['memoria:device_cert:v1', 'memoria:device_revocation:v1', 'memoria:chain_tip:v1']) {
    const { packet, expectedKeyHash } = makePacket({ domain });
    assert.equal(code(packet, expectedKeyHash), 'VALID');
  }
});

test('absent, malformed, or mismatched signer pin is untrusted', () => {
  const { packet, expectedKeyHash } = makePacket();
  assert.equal(code(packet), 'UNTRUSTED_KEY');
  assert.equal(code(packet, expectedKeyHash.toUpperCase()), 'UNTRUSTED_KEY');
  assert.equal(code(packet, '0'.repeat(64)), 'UNTRUSTED_KEY');
});

test('tampered signature, domain, and payload fail closed', () => {
  const { packet, expectedKeyHash } = makePacket();
  const badSignature = clone(packet);
  badSignature.signature = mutateSignature(badSignature.signature);
  assert.equal(code(badSignature, expectedKeyHash), 'SIGNATURE_INVALID');
  const badDomain = clone(packet);
  badDomain.domain = 'memoria:device_cert:v1';
  assert.equal(code(badDomain, expectedKeyHash), 'SCHEMA_INVALID');
  const badPayload = clone(packet);
  badPayload.payload = canonicalize({ chain_tip_hash: 'a'.repeat(64), sequence: 2 });
  assert.equal(code(badPayload, expectedKeyHash), 'SIGNATURE_INVALID');
});

test('unknown domain, non-canonical payload, null and arrays are schema invalid', () => {
  const { packet, expectedKeyHash } = makePacket();
  const unknownDomain = clone(packet);
  unknownDomain.domain = 'memoria:unknown:v1';
  assert.equal(code(unknownDomain, expectedKeyHash), 'SCHEMA_INVALID');
  for (const payload of [
    '{"sequence":1,"chain_tip_hash":"' + 'a'.repeat(64) + '"}',
    '{"text":"Cafe\u0301"}',
    '{ "chain_tip_hash":"' + 'a'.repeat(64) + '","sequence":1 }',
    'null',
    '[]'
  ]) {
    const bad = clone(packet);
    bad.payload = payload;
    assert.equal(code(bad, expectedKeyHash), 'SCHEMA_INVALID');
  }
});

test('chain tip schema accepts only hash and non-negative safe sequence', () => {
  const { packet, expectedKeyHash } = makePacket();
  for (const payload of [
    canonicalize({ chain_tip_hash: 'A'.repeat(64), sequence: 1 }),
    canonicalize({ chain_tip_hash: 'a'.repeat(64), sequence: -1 }),
    canonicalize({ chain_tip_hash: 'a'.repeat(64), sequence: 1.5 }),
    canonicalize({ chain_tip_hash: 'a'.repeat(64), extra: true, sequence: 1 })
  ]) {
    const bad = clone(packet);
    bad.payload = payload;
    assert.equal(code(bad, expectedKeyHash), 'SCHEMA_INVALID');
  }
});

test('certificate schema binds issuer_device_id to the expected key hash', () => {
  const { packet, expectedKeyHash } = makePacket({ domain: 'memoria:device_cert:v1' });
  for (const payload of [
    canonicalize({ cert_id: 'cert-1', issued_at: '2026-01-01T00:00:00.000Z', issuer_device_id: 'c'.repeat(64), prev_hash: '0'.repeat(64), subject_device_id: 'b'.repeat(64) }),
    canonicalize({ cert_id: 'cert-1', issued_at: '2026-01-01T00:00:00.000Z', issuer_device_id: expectedKeyHash, prev_hash: '0'.repeat(64), subject_device_id: 'B'.repeat(64) }),
    canonicalize({ cert_id: 'cert-1', issuer_device_id: expectedKeyHash, prev_hash: '0'.repeat(64), subject_device_id: 'b'.repeat(64) }),
    canonicalize({ cert_id: 'cert-1', issued_at: '2026-01-01T00:00:00.000Z', issuer_device_id: expectedKeyHash, prev_hash: '0'.repeat(64), subject_device_id: 'b'.repeat(64), signature: packet.signature })
  ]) {
    const bad = clone(packet);
    bad.payload = payload;
    assert.equal(code(bad, expectedKeyHash), 'SCHEMA_INVALID');
  }
});

test('revocation schema binds revoked_by_device_id to the expected key hash', () => {
  const { packet, expectedKeyHash } = makePacket({ domain: 'memoria:device_revocation:v1' });
  for (const payload of [
    canonicalize({ prev_hash: '0'.repeat(64), reason: 'MANUAL', revoked_at: '2026-01-01T00:00:00.000Z', revoked_by_device_id: 'c'.repeat(64), revocation_id: 'revocation-1', target_device_id: 'b'.repeat(64) }),
    canonicalize({ prev_hash: '0'.repeat(64), reason: '', revoked_at: '2026-01-01T00:00:00.000Z', revoked_by_device_id: expectedKeyHash, revocation_id: 'revocation-1', target_device_id: 'b'.repeat(64) }),
    canonicalize({ prev_hash: '0'.repeat(64), reason: 'MANUAL', revoked_by_device_id: expectedKeyHash, revocation_id: 'revocation-1', target_device_id: 'b'.repeat(64) }),
    canonicalize({ prev_hash: '0'.repeat(64), reason: 'MANUAL', revoked_at: '2026-01-01T00:00:00.000Z', revoked_by_device_id: expectedKeyHash, revocation_id: 'revocation-1', target_device_id: 'b'.repeat(64), ignored: true })
  ]) {
    const bad = clone(packet);
    bad.payload = payload;
    assert.equal(code(bad, expectedKeyHash), 'SCHEMA_INVALID');
  }
});

test('public JWK is exact P-256 public material only', () => {
  const { packet, expectedKeyHash } = makePacket();
  for (const mutate of [
    jwk => { jwk.d = 'a'.repeat(43); },
    jwk => { jwk.alg = 'ES256'; },
    jwk => { jwk.kty = 'RSA'; },
    jwk => { jwk.crv = 'P-384'; },
    jwk => { jwk.x += '='; },
    jwk => { jwk.y = jwk.y.slice(1); }
  ]) {
    const bad = clone(packet);
    mutate(bad.public_key);
    assert.equal(code(bad, expectedKeyHash), 'KEY_INVALID');
  }
});

test('signature encoding is strict base64url P1363 64-byte material', () => {
  const { packet, expectedKeyHash } = makePacket();
  for (const signature of [
    packet.signature + '=',
    '+' + packet.signature.slice(1),
    '/' + packet.signature.slice(1),
    packet.signature.slice(1),
    packet.signature + 'A'
  ]) {
    const bad = clone(packet);
    bad.signature = signature;
    assert.equal(code(bad, expectedKeyHash), 'SIGNATURE_INVALID');
  }
});

test('envelope rejects missing and extra fields', () => {
  const { packet, expectedKeyHash } = makePacket();
  const extra = clone(packet);
  extra.payload_type = 'chain_tip';
  assert.equal(code(extra, expectedKeyHash), 'SCHEMA_INVALID');
  const missing = clone(packet);
  delete missing.signature;
  assert.equal(code(missing, expectedKeyHash), 'SCHEMA_INVALID');
});

test('CLI requires expected key pin and emits deterministic JSON without payload', () => {
  const { packet, expectedKeyHash } = makePacket();
  const dir = mkdtempSync(join(tmpdir(), 'memoriaia-signature-'));
  try {
    const packetPath = join(dir, 'packet.json');
    writeFileSync(packetPath, JSON.stringify(packet));
    const a = spawnSync(process.execPath, [verifierPath, packetPath, '--expected-key-sha256', expectedKeyHash], { encoding: 'utf8' });
    const b = spawnSync(process.execPath, [verifierPath, packetPath, '--expected-key-sha256', expectedKeyHash], { encoding: 'utf8' });
    assert.equal(a.status, 0);
    assert.equal(a.stdout, b.stdout);
    assert.deepEqual(JSON.parse(a.stdout), { valid: true, code: 'VALID' });
    assert.equal(a.stdout.includes(packet.payload), false);
    const unpinned = spawnSync(process.execPath, [verifierPath, packetPath], { encoding: 'utf8' });
    assert.equal(unpinned.status, 1);
    assert.deepEqual(JSON.parse(unpinned.stdout), { valid: false, code: 'UNTRUSTED_KEY' });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
