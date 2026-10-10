import { createHash, createPublicKey, createVerify } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { canonicalize } from './canonical.mjs';
import { parseSnapshotBytes } from './verify.mjs';

const HEX = /^[0-9a-f]{64}$/;
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const ISO8601_UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$/;
const B64URL32 = /^[A-Za-z0-9_-]{43}$/;
const B64URL64 = /^[A-Za-z0-9_-]{86}$/;
const FORMAT = 'memoriaia-native-device-cert-signature-v1';
const DOMAIN = 'memoria:device_cert:v1';

const result = code => ({ valid: code === 'VALID', code });
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const keysEqual = (value, keys) => isObject(value)
  && keys.every(key => Object.hasOwn(value, key))
  && Object.keys(value).every(key => keys.includes(key));

function bytesFromBase64url(value, size, pattern) {
  if (typeof value !== 'string' || !pattern.test(value)) return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === size && bytes.toString('base64url') === value ? bytes : null;
}

function validNonemptyString(value) {
  return typeof value === 'string' && value.isWellFormed() && value.length > 0;
}

function validNativeCertData(data) {
  return keysEqual(data, ['cert_id', 'subject_device_id', 'issuer_device_id', 'signature', 'issued_at', 'prev_hash'])
    && typeof data.cert_id === 'string' && UUID_V4.test(data.cert_id)
    && typeof data.subject_device_id === 'string' && HEX.test(data.subject_device_id)
    && typeof data.issuer_device_id === 'string' && HEX.test(data.issuer_device_id)
    && typeof data.signature === 'string'
    && typeof data.issued_at === 'string' && ISO8601_UTC.test(data.issued_at)
    && typeof data.prev_hash === 'string' && (data.prev_hash === '' || HEX.test(data.prev_hash));
}

function publicKeyMaterial(jwk) {
  if (!keysEqual(jwk, ['kty', 'crv', 'x', 'y']) || jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
  const x = bytesFromBase64url(jwk.x, 32, B64URL32);
  const y = bytesFromBase64url(jwk.y, 32, B64URL32);
  if (!x || !y) return null;
  return { x, y };
}

function nativeEnvelopeBytes(record) {
  const unsignedRecord = {
    entity_type: 'device_cert',
    data: {
      cert_id: record.data.cert_id,
      subject_device_id: record.data.subject_device_id,
      issuer_device_id: record.data.issuer_device_id,
      signature: '',
      issued_at: record.data.issued_at,
      prev_hash: record.data.prev_hash
    }
  };
  const canonicalPayload = canonicalize(unsignedRecord);
  return Buffer.concat([
    Buffer.from(DOMAIN, 'utf8'),
    Buffer.from([0]),
    Buffer.from(canonicalPayload, 'utf8')
  ]);
}

export function verifyNativeSignature(packet, expectedIssuerSha256) {
  if (typeof expectedIssuerSha256 !== 'string' || !HEX.test(expectedIssuerSha256)) {
    return result('UNTRUSTED_KEY');
  }
  try { canonicalize(packet); } catch { return result('SCHEMA_INVALID'); }
  if (!keysEqual(packet, ['format', 'record', 'issuer_public_key']) || packet.format !== FORMAT) {
    return result('SCHEMA_INVALID');
  }
  if (!isObject(packet.record) || typeof packet.record.entity_type !== 'string') {
    return result('SCHEMA_INVALID');
  }
  if (packet.record.entity_type !== 'device_cert') {
    return result('UNSUPPORTED_NATIVE_RECORD_TYPE');
  }
  if (!keysEqual(packet.record, ['entity_type', 'data']) || !validNativeCertData(packet.record.data)) {
    return result('SCHEMA_INVALID');
  }
  if (!validNonemptyString(packet.record.data.cert_id)) {
    return result('SCHEMA_INVALID');
  }
  const keyMaterial = publicKeyMaterial(packet.issuer_public_key);
  if (!keyMaterial) return result('KEY_INVALID');
  const keyHash = createHash('sha256')
    .update(Buffer.concat([Buffer.from([4]), keyMaterial.x, keyMaterial.y]))
    .digest('hex');
  if (keyHash !== expectedIssuerSha256 || packet.record.data.issuer_device_id !== expectedIssuerSha256) {
    return result('UNTRUSTED_KEY');
  }
  const signature = bytesFromBase64url(packet.record.data.signature, 64, B64URL64);
  if (!signature) return result('SIGNATURE_INVALID');
  let key;
  try { key = createPublicKey({ key: packet.issuer_public_key, format: 'jwk' }); }
  catch { return result('KEY_INVALID'); }
  try {
    const verifier = createVerify('sha256');
    verifier.update(nativeEnvelopeBytes(packet.record));
    verifier.end();
    return verifier.verify({ key, dsaEncoding: 'ieee-p1363' }, signature)
      ? result('VALID') : result('SIGNATURE_INVALID');
  } catch {
    return result('SIGNATURE_INVALID');
  }
}

function main(args) {
  if (args.length !== 3 || args[1] !== '--expected-issuer-sha256') {
    console.log(JSON.stringify(result(args.length === 1 ? 'UNTRUSTED_KEY' : 'USAGE_ERROR')));
    return args.length === 1 ? 1 : 2;
  }
  let packet;
  try { packet = parseSnapshotBytes(readFileSync(args[0])); }
  catch { console.log(JSON.stringify(result('INPUT_INVALID'))); return 2; }
  const verdict = verifyNativeSignature(packet, args[2]);
  console.log(JSON.stringify(verdict));
  return verdict.valid ? 0 : 1;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch { console.log(JSON.stringify(result('RUNTIME_ERROR'))); process.exitCode = 3; }
}