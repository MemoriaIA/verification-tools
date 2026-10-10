# Cryptographic formats / Formatos criptográficos

## English

JSON uses the strict UTF-8 parser and 16 MiB/depth-64 bounds in FORMAT.md.
Base64url is canonical, URL-safe, unpadded. SHA-256 pins are lowercase 64-hex.
Native AES-GCM uses key32, IV12 and tag16. Supply keys/anchors independently;
a value provided by the artifact itself is not a trust anchor.

### Native persisted record, version 1

`node verify-native.mjs record record.json local-key.bin`

Closed packet: format `memoriaia-native-record-v1`, entityType, sequence,
encryptionVersion:1, rawPayload; optional expectedPlaintextSha256.
local-key.bin contains exactly 32 raw bytes. rawPayload is
`base64url(IV12 || ciphertext || tag16)`; there is no AAD2 header here.
AAD is `UTF8("MemoriaIA-record-v1") || u32be(entityUtf8Length) ||
entityUtf8 || u32be(0) || u32be(sequence)`. Entity bytes are not NFC-normalized.
Sequence is restricted to 0..4294967295: values outside the unaliased native
encoding reject. Decryption must authenticate and yield exactly canonical JSON;
an optional expected digest checks those plaintext bytes. This is a per-record
inspection, not key-epoch selection or complete chain verification.

### Native AAD2

`node verify-native.mjs aad2 envelope.json local-key.bin`

Closed packet: format `memoriaia-aad2-envelope-v1`, aad, envelope;
optional expectedPlaintextSha256. aad is exactly {ownerId,entityType,timeBucket}.
Envelope is base64url of `ASCII("AAD2") || IV12 || ciphertext || tag16`.
AAD: byte 0x01 followed by ownerId, entityType, timeBucket, each as
`u16be(UTF8byteLength) || UTF8(field)`. Nonblank fields, maximum 65535 bytes;
no NFC conversion. Empty or binary plaintext is supported. The optional digest
hashes raw authenticated bytes. Exact header bytes matter; LEG0, ENC1 and unknown
headers reject. No legacy/plaintext fallback is attempted.

The exported helper derivePbkdf2Aes256Key(passphraseBytes,saltBytes,{iterations})
uses PBKDF2-SHA256, default 600000 iterations, floor 100000, salt minimum 16,
and 32-byte output. It covers the AES-256 profile, not every possible provider
key length. PAC transport has its separate fixed salt32 format.

### Native portability artifact (PAC 1.x)

`node verify-native.mjs pac export.json passphrase.txt`

Input is the actual artifact, not an inspection wrapper. Closed outer fields:
artifact:"memoriaia-portability", version with major 1, schemaVersion,
createdAt, ownerFingerprint, integrityStatus, chainLength, chainHeadHash,
encryption, mml, d2ExtensionSlot:null, payload. Dates use exact UTC milliseconds.
encryption: artifactEncrypted,exportKeyDerivation,algorithm,sourceEpochCount.
mml: blobTransport:"pointers-only",attachmentCount,totalBlobSize:null.

Encrypted tuple: true / "PBKDF2-passphrase" / "AES-256-GCM".
Payload: `base64url(salt32 || IV12 || ciphertext || tag16)`.
KDF: PBKDF2-SHA256, **600000 iterations**, AES-256 key. The UTF-8 passphrase
file is used exactly; no trimming or Unicode normalization. Do not add a newline.
AAD is compact sorted/NFC JSON of all specified header fields except payload,
with the complete specified encryption and mml objects and null d2ExtensionSlot.
Unsupported outer fields reject rather than being silently ignored.

Plaintext tuple: false / "none" / "none"; payload is the native object and
auth is NOT_APPLICABLE. The CLI still takes a passphrase-file argument; use an
empty file for plaintext. Authentication failure never selects plaintext.

Decrypted encrypted payload must equal canonical JSON. Both modes validate
{memoryCore,ledgerAudit,systemMeta}; systemMeta values are strings. Memory records
must satisfy native entity/authority enums and UTC dates, genesis/hash/link/order,
head and count. ownerFingerprint equals SHA256(UTF8(genesisRecordHashHexText)).
The record hash preimage is defined in FORMAT.md. Record encryption version 1
is recognized; inner ciphertext is not decrypted by the PAC command.

Present audit rows have audit_id 1..N, zero initial prev_audit_hash and a SHA-256
chain of canonical {audit_id,timestamp,agent,action,contract,entity_id,
authority_source,changes_hash,prev_audit_hash}; audit_hash itself is excluded.
Supported action/contract/authority enum values are validated. Empty audit rows
produce NO_AUDIT_DATA, not an assertion about complete activity history.
Audit hashes do not prove semantic correspondence of entity_id/changes_hash
to a memory record. Attachment counts/pointers are metadata, not blob content
verification. The exported library APIs expect ordinary JSON data objects;
the CLI parser is the boundary for untrusted serialized input.
Output: valid,code,auth,recordChain,audit and index on applicable failure.

### Native device certificate

`node verify-native-signature.mjs cert.json --expected-issuer-sha256 HASH`

Closed packet: format:"memoriaia-native-device-cert-signature-v1", record,
issuer_public_key. record is {entity_type:"device_cert",data}, where data has
cert_id (UUID v4), subject_device_id, issuer_device_id, signature, issued_at,
prev_hash (empty or lowercase hash). issuer_public_key is closed EC/P-256 JWK
with kty,crv,x,y; each coordinate decodes to 32 bytes.

Reconstruct the **entire wrapper**, replacing signature with ""; recursively
canonicalize it. Message is `UTF8("memoria:device_cert:v1") || 0x00 ||
UTF8(canonicalWrapper)`. ECDSA P-256/SHA256 signature is raw P1363 r32||s32,
64 bytes in unpadded base64url. Expected issuer hash is SHA256(0x04||X32||Y32),
and must also equal issuer_device_id. No private key is accepted.
This checks native signing bytes, not issuer authorization, revocation or expiry.
ECDSA can have multiple valid byte encodings for one message.

### Additional explicit inspection profiles

`verify-encryption.mjs packet.json local-key.bin expected-digests.json` accepts
{format:"memoriaia-aes-gcm-inspection-v1",records:[{iv,aad,ciphertext}]}.
All three values are base64url; aad may be empty, ciphertext includes tag16.
All rows use one key; duplicate IVs reject. Expected digests are an ordered
nonempty array. Authentication precedes accepting plaintext hashes.

`verify-signature.mjs envelope.json --expected-key-sha256 HASH` accepts exactly
format:"memoriaia-signature-envelope-v1", domain, payload, public_key, signature.
Payload is a canonical JSON string. Message is UTF8(domain)||0||UTF8(payload).
Domains are memoria:device_cert:v1, memoria:device_revocation:v1 and
memoria:chain_tip:v1. Their closed payloads are respectively certificate fields
without signature; revocation_id,target_device_id,revoked_by_device_id,reason,
revoked_at,prev_hash; and chain_tip_hash,sequence. The signer/revoker matches the
external raw-public-key hash. These are **separate inspection formats** with the
explicit signing preimages above. Native certificate verification uses the
full-wrapper command described earlier.

All verification failures return nonzero; no plaintext or secrets are printed.
Codes include SCHEMA_INVALID, AUTHENTICATION_FAILED, PLAINTEXT_INVALID,
PLAINTEXT_HASH_MISMATCH, UNKNOWN_HEADER, LEGACY_BLOCKED, AUDIT_INVALID,
UNTRUSTED_KEY and SIGNATURE_INVALID. CLI exits follow FORMAT.md.
Best-effort wiping is not secure erasure; JavaScript strings may remain in memory.

## Español

Los perfiles anteriores definen los bytes exactos y sus comandos. JSON es UTF-8
estricto; base64url no lleva padding; claves/pins deben proceder de una fuente
independiente. Registros nativos v1 usan IV12+ciphertext+tag16 y AAD de entidad/
secuencia. AAD2 añade su encabezado exacto y contexto binario owner/entity/time;
admite plaintext vacío o binario. No se acepta LEG0/ENC1 ni fallback plaintext.

PBKDF2-SHA256 para AES-256 usa 600000 iteraciones por defecto, mínimo 100000 y
salt mínimo 16. El sobre PAC usa su contrato distinto: salt32+IV12+ciphertext+
tag16, 600000 iteraciones y AAD del encabezado canonicalizado. La contraseña
UTF-8 se usa exactamente, sin quitar saltos ni normalizar Unicode.

PAC plaintext usa false/none/none y auth NOT_APPLICABLE. PAC cifrado autentica
antes de interpretar datos. Ambos comprueban cadena nativa, fechas/enums,
génesis, punta, cantidad y fingerprint (hash del texto hexadecimal de génesis).
Audit presente tiene su propia cadena y secuencia 1..N; vacío se informa como
NO_AUDIT_DATA. No se descifran registros interiores ni se prueba toda la historia.

La firma nativa de certificado usa el wrapper completo con signature:"", dominio
memoria:device_cert:v1 y separador cero, P-256/SHA256 y firma raw de 64 bytes.
El hash independiente de la clave pública coincide con issuer_device_id.
Eso no establece autorización, revocación o vigencia.

Los perfiles adicionales de inspección AES/firma tienen wrappers explícitos
distintos y los preimages de firma explícitos descritos arriba. ECDSA no garantiza
una única representación de firma. No se imprimen
payloads o secretos; cualquier fallo termina con rechazo. Borrar buffers es un
esfuerzo limitado y no garantiza borrado seguro de memoria.
