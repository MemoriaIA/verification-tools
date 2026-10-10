import { DatabaseSync } from 'node:sqlite';
import { closeSync, fstatSync, lstatSync, openSync, readSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { verifySnapshot } from './verify.mjs';

const HEX = /^[0-9a-f]{64}$/;
const COLUMNS = ['id', 'sequence', 'timestamp', 'authority_source', 'entity_type', 'payload', 'prev_hash', 'hash'];
const PROFILE = 'legacy-vault-entries-v1';
const verdict = code => ({ valid: false, code, index: null, profile: PROFILE });
const boundedInteger = n => Number.isSafeInteger(n) && n > 0 && n < Number.MAX_SAFE_INTEGER;

// Compatibility adapter for the historically public eight-column SQLite format.
// It does not accept the native bundle format, inspect application enforcement,
// authenticate id (outside the legacy hash preimage), or prove complete history.
export function verifySQLite(path, { expectedTip, maxFileBytes = 16 * 1024 * 1024,
  maxRows = 100000, maxContentBytes = 16 * 1024 * 1024 } = {}) {
  if (typeof path !== 'string' || !path || ![maxFileBytes, maxRows, maxContentBytes].every(boundedInteger)
      || (expectedTip !== undefined && (typeof expectedTip !== 'string' || !HEX.test(expectedTip)))) {
    return verdict('OPTIONS_INVALID');
  }
  let stat;
  try { stat = lstatSync(path); } catch { return verdict('INPUT_UNREADABLE'); }
  if (!stat.isFile() || stat.isSymbolicLink()) return verdict('INPUT_NOT_REGULAR');
  if (stat.size > maxFileBytes) return verdict('INPUT_TOO_LARGE');
  // Admit a standalone snapshot only; sidecars may contain unbounded/current state
  // and SQLite can otherwise create shared-memory files even during a read.
  for (const suffix of ['-wal', '-shm', '-journal']) {
    try { lstatSync(path + suffix); return verdict('SQLITE_SIDECAR_PRESENT'); }
    catch (error) { if (error.code !== 'ENOENT') return verdict('INPUT_UNREADABLE'); }
  }
  let fd;
  try {
    fd = openSync(path, 'r');
    const opened = fstatSync(fd);
    if (!opened.isFile() || opened.size > maxFileBytes || opened.dev !== stat.dev || opened.ino !== stat.ino) {
      return verdict('INPUT_CHANGED');
    }
    const header = Buffer.alloc(20);
    if (readSync(fd, header, 0, header.length, 0) !== header.length
        || !header.subarray(0, 16).equals(Buffer.from('SQLite format 3\0'))) return verdict('INPUT_INVALID');
    // A WAL-mode database without sidecars can CREATE -wal/-shm despite readOnly.
    // Reject it before opening SQLite rather than relying on that option alone.
    if (header[18] !== 1 || header[19] !== 1) return verdict('UNSUPPORTED_SQLITE_JOURNAL_MODE');
  } catch { return verdict('INPUT_UNREADABLE'); }
  finally { if (fd !== undefined) closeSync(fd); }
  let db;
  try { db = new DatabaseSync(path, { readOnly: true, allowExtension: false }); }
  catch { return verdict('DATABASE_OPEN_FAILED'); }
  try {
    db.exec('PRAGMA query_only = ON; BEGIN');
    const table = db.prepare("SELECT type FROM sqlite_schema WHERE name = 'vault_entries'").get();
    if (!table || table.type !== 'table') return verdict('UNSUPPORTED_SQLITE_PROFILE');
    const names = db.prepare('PRAGMA table_info(vault_entries)').all().map(column => column.name);
    if (names.length !== COLUMNS.length || !COLUMNS.every(name => names.includes(name))) {
      return verdict('UNSUPPORTED_SQLITE_PROFILE');
    }
    const count = db.prepare('SELECT COUNT(*) AS count FROM vault_entries').get().count;
    if (!Number.isSafeInteger(count) || count < 0) return verdict('INPUT_INVALID');
    if (!count) return verdict('EMPTY_CHAIN');
    if (count > maxRows) return verdict('ROW_LIMIT_EXCEEDED');
    const content = db.prepare(`SELECT COALESCE(SUM(
      COALESCE(length(CAST(id AS BLOB)), 0) + COALESCE(length(CAST(timestamp AS BLOB)), 0)
      + COALESCE(length(CAST(authority_source AS BLOB)), 0) + COALESCE(length(CAST(entity_type AS BLOB)), 0)
      + COALESCE(length(CAST(payload AS BLOB)), 0) + COALESCE(length(CAST(prev_hash AS BLOB)), 0)
      + COALESCE(length(CAST(hash AS BLOB)), 0)), 0) AS bytes FROM vault_entries`).get().bytes;
    if (!Number.isSafeInteger(content) || content < 0) return verdict('INPUT_INVALID');
    if (content > maxContentBytes) return verdict('CONTENT_LIMIT_EXCEEDED');
    const rows = db.prepare('SELECT sequence, timestamp, authority_source, entity_type, payload, prev_hash, hash FROM vault_entries ORDER BY sequence LIMIT ?').all(maxRows + 1);
    if (rows.length !== count) return verdict('INPUT_INVALID');
    const records = rows.map(({ hash, ...record }) => ({ ...record, record_hash: hash }));
    const last = records.at(-1);
    const result = verifySnapshot({ format: 'memoriaia-chain-snapshot-v1', end_sequence: last.sequence,
      tip_hash: last.record_hash, records }, { expectedTip });
    return { ...result, profile: PROFILE };
  } catch { return verdict('INPUT_INVALID'); }
  finally { db.close(); }
}

function main(args) {
  if (args.length !== 1 && !(args.length === 3 && args[1] === '--expected-tip' && HEX.test(args[2]))) {
    console.log(JSON.stringify(verdict('USAGE_ERROR'))); return 2;
  }
  const result = verifySQLite(args[0], { expectedTip: args[2] });
  console.log(JSON.stringify(result)); return result.valid ? 0 : 1;
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try { process.exitCode = main(process.argv.slice(2)); }
  catch { console.log(JSON.stringify(verdict('RUNTIME_ERROR'))); process.exitCode = 3; }
}
