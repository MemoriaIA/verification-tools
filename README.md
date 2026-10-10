# MemoriaIA Verification Tools

Independent offline verification of MemoriaIA snapshots, native encrypted records,
portability exports and device-certificate signatures. Node.js **22.22.2 or newer**;
built-in modules only. No installation, network calls or external packages.
All shipped fixtures are fictional; private application code and keys are absent.

## English

Verify the supplied compatible chain in one command:

```sh
node verify.mjs fixtures/valid-chain.json
```

Run the reproducible positive and negative tests in one command:

```sh
node --test
```

| Command | Checks |
|---|---|
| `node verify.mjs snapshot.json [--expected-tip HASH]` | Legacy projected chain: SHA-256, links, origin 1, continuity and declared end |
| `node verify-sqlite.mjs snapshot.sqlite [--expected-tip HASH]` | Read-only historical public eight-column vault snapshot; same chain checks |
| `node verify-bundle.mjs bundle.json [--expected-root HASH]` | Native origin 0/genesis, record hashes, links, continuity, unique IDs and Merkle root/count |
| `node verify-bundle.mjs --compare previous.json current.json` | Both valid; complete prior canonical records retained as an identical prefix |
| `node verify-native.mjs record record.json local-key.bin` | Native version-1 record AES-GCM framing, entity/sequence AAD and canonical plaintext |
| `node verify-native.mjs aad2 envelope.json local-key.bin` | Exact native AAD2 header and owner/entity/time AAD; arbitrary authenticated bytes |
| `node verify-native.mjs pac export.json passphrase.txt` | Native plaintext/encrypted PAC, PBKDF2, authenticated header, chain/head/count/fingerprint and supplied audit rows |
| `node verify-native-signature.mjs cert.json --expected-issuer-sha256 HASH` | Native full-wrapper P-256/SHA-256 device certificate with externally pinned issuer |
| `node verify-append-only.mjs` | Synthetic SQLite insertion, update/delete rejection and rollback row equality |
| `node verify-encryption.mjs packet.json local-key.bin expected-digests.json` | Additional explicit AES-GCM inspection profile and same-key packet nonce reuse |
| `node verify-signature.mjs envelope.json --expected-key-sha256 HASH` | Additional explicit detached-signature inspection profile; distinct from native certificates |

The native cryptographic contracts were checked against their byte definitions
and interoperated with native functions producing synthetic inputs: record
encryption, AAD2, default PBKDF2, plaintext/encrypted PAC and certificate signing.
These tools perform standalone offline cryptographic and structural verification
on supplied files.
The historical public SQLite verifier and append-only trigger demonstration are
retained as independent tools; no private application schema is distributed.

Read [FORMAT.md](FORMAT.md), [CRYPTO_FORMATS.md](CRYPTO_FORMATS.md) and
[INVARIANTS.md](INVARIANTS.md) before supplying data. Profiles are explicit and
closed: unsupported schemas/versions reject. Preserve original hashes, sequences
and payload bytes; never rewrite input to obtain a passing result.

Output is deterministic JSON without decrypted payload, keys or passphrases.
Exit 0 means the requested checks passed; 1 verification rejection; 2 usage or
JSON input error; 3 unexpected runtime error. SQLite admission errors are explicit
exit-1 rejections. Strict JSON parsing rejects duplicate keys, malformed UTF-8,
lone surrogates, excessive depth and oversized input. SQLite requires a stable
standalone rollback-journal snapshot and rejects WAL/sidecars.

### Technical limits

Hashes prove byte consistency, not semantic truth. A self-consistent rewritten
or shortened chain can pass without an independently trusted tip/root/previous
snapshot. The native record hash preimage is defined in FORMAT.md.
The native chain starts at 0;
the separate historical projection starts at 1.

Outer PAC authentication does not decrypt each inner encrypted record or prove
key-epoch selection. Inspect inner records separately with their appropriate keys.
Empty audit data is reported as `NO_AUDIT_DATA`, not proof of no prior activity.
A signature proves message/key mathematics with a pinned key, not issuer
authorization, revocation, freshness or ownership.

An offline snapshot alone cannot demonstrate that the running application blocks
writes. Prefix comparison detects observed changes; the trigger demo operates on
an isolated in-memory example. This suite does
not establish all historical data, secure erasure, replay protection, global nonce
uniqueness, application enforcement or verification of any other product.
Crypto tests generate transient fictional keys. Keep real data/key/passphrase
files outside the repository. Buffer wiping is best effort, not secure erasure.

## Español

Verificación independiente offline de snapshots, registros cifrados nativos,
exports de portabilidad y firmas de certificados de MemoriaIA. Node.js
**22.22.2 o posterior**, sin instalación, red ni paquetes externos.

Un comando verifica el ejemplo: `node verify.mjs fixtures/valid-chain.json`.
Un comando ejecuta todas las pruebas: `node --test`.
La tabla anterior contiene los comandos exactos de cada herramienta.

Se comprueban SHA-256, enlaces anteriores, génesis, secuencias, IDs únicos,
Merkle y conservación del prefijo. El perfil nativo comienza en 0; el perfil
histórico comienza en 1. El lector SQLite conserva la interfaz pública histórica
de ocho columnas en solo lectura, con límites y rechazo de WAL/sidecars.

El cifrado nativo comprueba framing, versión, AES-GCM, AAD y PBKDF2. Se verificó
interoperabilidad con funciones nativas que produjeron datos ficticios, incluidos
PAC cifrado/plaintext y la firma nativa de certificado. Estas herramientas realizan
verificación criptográfica y estructural independiente offline sobre los archivos
suministrados. La firma exige una clave
del emisor fijada externamente. Los formatos exactos están en los documentos
enlazados, con secciones en ambos idiomas.

JSON determinista sin plaintext ni secretos: 0 checks positivos; 1 rechazo;
2 error de uso/entrada JSON; 3 fallo inesperado. No hay reparación silenciosa,
renumeración ni fallback a plaintext después de fallar autenticación.

**Límites técnicos:** no prueba veracidad semántica ni toda la historia fuera
del snapshot. Sin ancla externa puede pasar una cadena reescrita autoconsistente.
El preimage del hash nativo se define en FORMAT.md. Autenticar el sobre PAC no
descifra cada registro interior ni autentica su selección de epoch. Audit vacío
se declara NO_AUDIT_DATA. La firma no demuestra autorización, revocación o
vigencia.

Un snapshot no demuestra bloqueo de escrituras de la aplicación en ejecución.
Comparar snapshots detecta cambios observados; la demostración de triggers y
rollback usa un ejemplo aislado en memoria. No establece
borrado seguro, replay, unicidad global de nonces ni verifica otros productos.
Los fixtures y claves de tests son ficticios. Conserva bytes originales y mantén
datos, claves y contraseñas reales fuera del repositorio.
