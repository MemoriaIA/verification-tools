# Record formats / Formatos de registros

## English

All JSON inputs are UTF-8 without BOM, bounded to 16 MiB and nesting depth 64.
Duplicate names, malformed UTF-8, lone surrogates and unsupported fields reject.
Inputs must remain stable. Profiles are explicit; no renumbering, rehashing or
silent repair occurs.

### Legacy projected chain

`node verify.mjs snapshot.json [--expected-tip LOWERCASE_SHA256]`

Exactly `{format,end_sequence,tip_hash,records}`, with format
`memoriaia-chain-snapshot-v1`. Nonempty records begin at sequence **1**;
end_sequence is the final positive safe integer, tip_hash its lowercase 64-hex.
Records contain `sequence,timestamp,authority_source,entity_type,payload,prev_hash,
record_hash` and optionally positive safe-integer `encryption_version`.
Strings must be well-formed; timestamp semantics are outside this legacy profile.
Sequence equals array index plus one. The first predecessor is 64 zeroes.

Payload is the original persisted **string**, including serialized JSON or
ciphertext. SHA-256 hashes UTF-8 compact sorted-key JSON of the six fields other
than record_hash, adding encryption_version when present. Strings normalize NFC.
The six-field order is:

```text
{"authority_source":STRING,"entity_type":STRING,"payload":STRING,"prev_hash":STRING,"sequence":INTEGER,"timestamp":STRING}
```

encryption_version sorts between authority_source and entity_type.
The declared end is self-reported; --expected-tip adds an external trust anchor.

### Native record chain and Merkle bundle

`node verify-bundle.mjs bundle.json [--expected-root LOWERCASE_SHA256]`

Closed wrapper: `version:"2.0.0",merkleRoot,merkleLeafCount`, and `memoryCore`
or `records`; optional recordCount. Both aliases must agree canonically.
Counts equal the nonempty array length. Other wrapper fields reject. This is
distinct from PAC and raw application exportAll output.

Records use `id,sequence,timestamp,authoritySource,entityType,payload,prevHash,
recordHash`; optional `encryptionVersion,keyEpoch,rawPayload`. IDs are nonempty
and unique. Sequence equals array index, starting at **0**. Genesis requires
ID `MEMORIAIA_GENESIS_V1`, zero predecessor, entity `system_init`, authority
`passive_system_process`, and exactly:

```json
{"created_by":"system","event":"GENESIS","version":"1.0.0"}
```

Plaintext payload objects serialize recursively with NFC and sorted keys;
supplied non-null rawPayload must equal that serialization. Null/absent
encryptionVersion omits encryption_version from the hash. Encrypted records
require positive version, payload:{} and nonempty ciphertext rawPayload.
Hash field names remain snake-case; hash the ciphertext string and version.

The native hash preimage contains `sequence,timestamp,authority_source,entity_type,
payload,prev_hash`, plus `encryption_version` when present. keyEpoch is null or a
nonnegative safe integer for encrypted records; plaintext records cannot claim
a non-null epoch. Native crypto version 1 has a separate authentication profile.
The API `verifyNativeRecords(records,{expectedTip})` checks a chain without a
Merkle wrapper; PAC adds its own metadata and transport validation.

Merkle sorts lowercase record hashes, rejects duplicate leaves, hashes leaves
as SHA256(0x00 || decodedHash32) and nodes as SHA256(0x01 || left32 || right32).
Duplicate the final node at odd levels; one leaf terminates immediately.
Recomputed root and count must match. --expected-root adds an external anchor.
This domain-separated Merkle profile belongs to this explicit inspection wrapper;
it is not a decoder for a different native Merkle algorithm or raw app export.

`node verify-bundle.mjs --compare previous.json current.json` validates both,
then requires every old canonical record to remain an identical prefix.
Truncation, rehashed rewrite and ID/metadata replacement reject. Equal snapshots
are allowed. The previous snapshot must itself be independently trusted.

### Historical public SQLite interface

`node verify-sqlite.mjs snapshot.sqlite [--expected-tip LOWERCASE_SHA256]`

Profile `legacy-vault-entries-v1`: a real vault_entries table with exactly
`id,sequence,timestamp,authority_source,entity_type,payload,prev_hash,hash`.
Read rows in sequence order; map hash to record_hash and use the legacy checker.
id is not hashed. Empty chains reject. Defaults: 16 MiB file, 100,000 rows,
16 MiB decoded content. No extension loading or writes enabled.
Only stable standalone rollback-journal files are supported: symlinks, WAL mode,
-wal/-shm/-journal sidecars reject before SQLite opens. Live databases and hostile
concurrent path replacement are outside supported input conditions. The private
native application schema is not shipped.

### Results

Deterministic JSON: record tools return `{valid,code,index}`; SQLite adds profile.
Parsing precedes schema, then each record's sequence, predecessor and hash;
commitments and external anchors follow. Only the first failure is reported;
its code does not identify an actor or cause. Successful code: VALID.

Exit 0: requested checks passed; 1: verification rejected; 2: usage or JSON
input/parsing failure; 3: unexpected runtime failure. SQLite admission/read
errors are explicit rejections (exit 1). Common codes include SCHEMA_INVALID,
GENESIS_INVALID, SEQUENCE_MISMATCH, PREV_HASH_MISMATCH, HASH_MISMATCH,
COUNT_MISMATCH, MERKLE_ROOT_MISMATCH, EXPECTED_TIP_MISMATCH,
EXPECTED_ROOT_MISMATCH, PREFIX_TRUNCATED and PREFIX_CHANGED.

## Español

Cada JSON usa UTF-8 sin BOM, máximo 16 MiB y profundidad 64. Se rechazan claves
duplicadas, Unicode inválido y campos no admitidos. Los archivos deben permanecer
estables. No se renumeran ni recalculan registros para obtener un resultado positivo.

El perfil histórico `memoriaia-chain-snapshot-v1` comienza en **1** y usa
end_sequence, tip_hash y los campos snake-case anteriores. Payload es la cadena
persistida original. SHA-256 usa JSON compacto ordenado y normalizado NFC,
incluyendo encryption_version cuando existe. --expected-tip fija una punta
externa fiable; el cierre declarado por el propio snapshot no es autoridad.

El bundle cerrado `2.0.0` usa raíz/cantidad Merkle y memoryCore o records; no es
PAC. La cadena nativa comienza en **0**, exige el ID MEMORIAIA_GENESIS_V1 y el
génesis completo mostrado arriba, verifica hashes, enlaces, secuencias e IDs.
Payload plaintext se canonicaliza; rawPayload debe coincidir cuando existe.
Registros cifrados conservan ciphertext y versión. El preimage del hash nativo
contiene `sequence,timestamp,authority_source,entity_type,payload,prev_hash` y
`encryption_version` cuando existe. Los bytes y reglas Merkle son los descritos arriba.
--expected-root fija una raíz fiable independiente.

--compare anterior.json actual.json exige un prefijo completo idéntico después
de verificar ambos bundles. Detecta cambios observados; no demuestra bloqueo
de escrituras en la aplicación. Una cadena reescrita o recortada autoconsistente
puede pasar sin un ancla externa.

El lector SQLite conserva el perfil público histórico de ocho columnas,
incluido hash. Abre en solo lectura, sin extensiones, con límites de tamaño/filas.
Rechaza WAL y sidecars; no admite bases activas ni sustitución hostil concurrente.
No contiene el esquema privado nativo.

Salida JSON determinista sin payload; primer fallo sin atribución de causa.
Exit 0 checks positivos, 1 rechazo, 2 error de uso/entrada JSON, 3 fallo inesperado.
Los errores de lectura/admisión SQLite son rechazos con código 1.
