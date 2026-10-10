import { createHash, createPublicKey, createVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonicalize } from './canonical.mjs';
import { parseSnapshotBytes } from './verify.mjs';

const HEX = /^[0-9a-f]{64}$/;
const DEVICE_ID = HEX;
const B64URL32 = /^[A-Za-z0-9_-]{43}$/;
const B64URL64 = /^[A-Za-z0-9_-]{86}$/;
const FORMAT = 'memoriaia-signature-envelope-v1';
const DOMAINS = new Set([
  'memoria:device_cert:v1',
  'memoria:device_revocation:v1',
  'memoria:chain_tip:v1'
]);

const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const keysEqual = (v, keys) => isObject(v)
  && keys.every(k => Object.hasOwn(v, k))
  && Object.keys(v).every(k => keys.includes(k));
const result = code => ({ valid: code === 'VALID', code });

function b64urlBytes(value, size, pattern) {
  if (typeof value !== 'string' || !pattern.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === size && bytes.toString('base64url') === value ? bytes : null;
}

function payloadIsCanonical(payload) {
  if (typeof payload !== 'string' || !payload.isWellFormed()) return false;
  let parsed;
  try { parsed = parseSnapshotBytes(Buffer.from(payload, 'utf8')); }
  catch { return false; }
  try { return canonicalize(parsed) === payload; }
  catch { return false; }
}

function validString(v) {
  return typeof v === 'string' && v.isWellFormed() && v.length > 0;
}

function payloadObject(payload) {
  let parsed;
  try { parsed = parseSnapshotBytes(Buffer.from(payload, 'utf8')); }
  catch { return null; }
  return payloadIsCanonical(payload) && isObject(parsed) ? parsed : null;
}

function validPayload(domain, payload, expectedKeyHash) {
  const parsed = payloadObject(payload);
  if (!parsed) return false;
  if (domain === 'memoria:chain_tip:v1') {
    return keysEqual(parsed, ['chain_tip_hash', 'sequence'])
      && typeof parsed.chain_tip_hash === 'string' && HEX.test(parsed.chain_tip_hash)
      && Number.isSafeInteger(parsed.sequence) && parsed.sequence >= 0;
  }
  if (domain === 'memoria:device_cert:v1') {
    return keysEqual(parsed, ['cert_id', 'issued_at', 'issuer_device_id', 'prev_hash', 'subject_device_id'])
      && validString(parsed.cert_id)
      && validString(parsed.issued_at)
      && typeof parsed.issuer_device_id === 'string' && DEVICE_ID.test(parsed.issuer_device_id)
      && parsed.issuer_device_id === expectedKeyHash
      && typeof parsed.prev_hash === 'string' && HEX.test(parsed.prev_hash)
      && typeof parsed.subject_device_id === 'string' && DEVICE_ID.test(parsed.subject_device_id);
  }
  if (domain === 'memoria:device_revocation:v1') {
    return keysEqual(parsed, ['revocation_id', 'target_device_id', 'revoked_by_device_id', 'reason', 'revoked_at', 'prev_hash'])
      && validString(parsed.revocation_id)
      && typeof parsed.target_device_id === 'string' && DEVICE_ID.test(parsed.target_device_id)
      && typeof parsed.revoked_by_device_id === 'string' && DEVICE_ID.test(parsed.revoked_by_device_id)
      && parsed.revoked_by_device_id === expectedKeyHash
      && validString(parsed.reason)
      && validString(parsed.revoked_at)
      && typeof parsed.prev_hash === 'string' && HEX.test(parsed.prev_hash);
  }
  return false;
}

function publicKeyMaterial(jwk) {
  if (!keysEqual(jwk, ['kty', 'crv', 'x', 'y'])
      || jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  const x = b64urlBytes(jwk.x, 32, B64URL32);
  const y = b64urlBytes(jwk.y, 32, B64URL32);
  if (!x || !y) return null;
  return { x, y };
}

function messageBytes(domain, payload) {
  const domainBytes = Buffer.from(domain, 'utf8');
  const payloadBytes = Buffer.from(payload, 'utf8');
  return Buffer.concat([domainBytes, Buffer.from([0]), payloadBytes]);
}

export function verifySignature(packet, expectedKeyHash) {
  if (typeof expectedKeyHash !== 'string' || !HEX.test(expectedKeyHash)) {
    return result('UNTRUSTED_KEY');
  }
  try { canonicalize(packet); } catch { return result('SCHEMA_INVALID'); }
  if (!keysEqual(packet, ['format', 'domain', 'payload', 'public_key', 'signature'])
      || packet.format !== FORMAT
      || typeof packet.domain !== 'string' || !DOMAINS.has(packet.domain)
      || typeof packet.signature !== 'string'
      || !validPayload(packet.domain, packet.payload, expectedKeyHash)) {
    return result('SCHEMA_INVALID');
  }
  const keyMaterial = publicKeyMaterial(packet.public_key);
  if (!keyMaterial) return result('KEY_INVALID');
  const keyHash = createHash('sha256')
    .update(Buffer.concat([Buffer.from([4]), keyMaterial.x, keyMaterial.y]))
    .digest('hex');
  if (keyHash !== expectedKeyHash) return result('UNTRUSTED_KEY');
  const signature = b64urlBytes(packet.signature, 64, B64URL64);
  if (!signature) return result('SIGNATURE_INVALID');
  let key;
  try { key = createPublicKey({ key: packet.public_key, format: 'jwk' }); }
  catch { return result('KEY_INVALID'); }
  try {
    const verifier = createVerify('sha256');
    verifier.update(messageBytes(packet.domain, packet.payload));
    verifier.end();
    return verifier.verify({ key, dsaEncoding: 'ieee-p1363' }, signature)
      ? result('VALID') : result('SIGNATURE_INVALID');
  } catch {
    return result('SIGNATURE_INVALID');
  }
}

function main(args) {
  if (args.length !== 3 || args[1] !== '--expected-key-sha256') {
    console.log(JSON.stringify(result(args.length === 1 ? 'UNTRUSTED_KEY' : 'USAGE_ERROR')));
    return args.length === 1 ? 1 : 2;
  }
  let packet;
  try { packet = parseSnapshotBytes(readFileSync(args[0])); }
  catch { console.log(JSON.stringify(result('INPUT_INVALID'))); return 2; }
  const verdict = verifySignature(packet, args[2]);
  console.log(JSON.stringify(verdict));
  return verdict.valid ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch { console.log(JSON.stringify(result('RUNTIME_ERROR'))); process.exitCode = 3; }
}
