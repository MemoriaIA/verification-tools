# Executable invariants / Invariantes ejecutables

## English

| Invariant | Independent check and falsifier | Boundary |
|---|---|---|
| Content binding | Canonical SHA-256; changed payload/version rejects | Format-specific preimage defined in FORMAT.md; no semantic truth |
| Ordered history | Genesis, continuity and predecessor links; gaps/duplicates reject | Explicit legacy origin 1 and native origin 0 |
| Merkle commitment | Domain-separated root/count; altered commitment rejects | Independent root/tip needed for history anchoring |
| Identity consistency | Duplicate IDs reject; prefix comparison detects ID-only changes | No ownership proof from record hash |
| Ciphertext binding | Hash exact stored ciphertext and version | Hashing ciphertext is not decryption/authentication |
| Native record authentication | Native AES-GCM framing/entity-sequence AAD; substitution rejects | No key provenance, epoch or live isolation proof |
| AAD2 context | Native owner/entity/time binary AAD; substitutions/legacy headers reject | Supplied context needs independent trust |
| PAC transport | Native PBKDF2/header AAD/framing; wrong passphrase/header rejects | Authentication proves bytes, not semantic truth |
| Device certificate | Native wrapper, empty signature preimage, pinned issuer key and P-256/SHA-256 | Mathematical verification relative to the externally pinned issuer key |
| Nonce reuse | Same-key inspection packet repeats reject | No global lifetime uniqueness claim |
| Observed append-only | Two valid bundles preserve entire prior canonical prefix | No live application write enforcement |
| Trigger consequence | Synthetic INSERT works; UPDATE/DELETE/REPLACE/UPSERT overwrite tests reject | Generic example, not private app schema or historical policy |
| Rollback | Synthetic canonical SELECT bytes remain equal | Not physical database-file byte equality |
| Fail-closed verifier | Invalid input, bad anchor or failed authentication exits nonzero | Verifier behavior, not app boot/import/storage enforcement |

`node --test` executes the negative controls. `node verify-append-only.mjs`
demonstrates INSERT, UPDATE/DELETE rejection and rollback row equality, with
explicit scope `synthetic-sqlite-trigger-mechanism`, using an isolated in-memory
example.

Record encryption, AAD2 and PAC are different native byte contracts. Device
certificate verification uses the actual full-wrapper signing preimage.

These tools perform standalone offline cryptographic and structural verification
on supplied files. An offline snapshot alone does not demonstrate application
write enforcement, historical write policy, replay protection, secure erasure
or key-management correctness.

Without independently trusted roots/tips/earlier snapshots, self-consistent
rewritten or shortened histories can pass. Passphrase authentication does not
identify the artifact's creator. ECDSA allows multiple valid signature byte
strings for one message; preserve original bytes and an independent digest
when exact artifact identity matters.

## Español

Los checks y controles negativos de la tabla prueban integridad de registros,
génesis, secuencias, enlaces, Merkle, ciphertext, AAD, transporte PAC y firma
nativa de certificado con clave fijada externamente. Cada inconsistencia causa
rechazo. No establecen veracidad semántica. El preimage de cada hash se define
en FORMAT.md.

Los tres contratos de cifrado tienen distintos bytes y AAD. La matemática de una firma no
prueba autorización o revocación. La autenticación con contraseña no identifica
al creador; ECDSA tampoco garantiza representación única de bytes.

Comparar snapshots detecta modificación de un prefijo observado y fiable.
La demostración SQLite es sintética: permite INSERT, bloquea UPDATE/DELETE,
y los tests también atacan REPLACE y UPSERT. Igualdad tras rollback significa
bytes canonicalizados de filas SELECT, no igualdad del archivo físico.
La demostración usa un ejemplo aislado en memoria.

`node --test` ejecuta los controles. `node verify-append-only.mjs` declara su
alcance sintético. Estas herramientas realizan verificación criptográfica y
estructural independiente offline sobre los archivos suministrados. Un snapshot
por sí solo no demuestra bloqueo de escrituras, política histórica, protección
contra replay, borrado seguro ni gestión de claves. Sin ancla externa una historia autoconsistente recortada
o reescrita puede pasar.
