import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const SCOPE = 'synthetic-sqlite-trigger-mechanism';
const stateBytes = db => Buffer.from(JSON.stringify(db.prepare('SELECT ordinal, value FROM example_log ORDER BY ordinal').all()), 'utf8');

// Fresh generic example, not an application schema or application trigger export.
// Anyone controlling this example database can remove triggers. This demonstrates
// SQL trigger behavior only, never deployed product protection or historical use.
export function createAppendOnlyExample() {
  const db = new DatabaseSync(':memory:', { allowExtension: false });
  try {
    db.exec(`PRAGMA recursive_triggers = ON;
      CREATE TABLE example_log (ordinal INTEGER PRIMARY KEY, value TEXT NOT NULL);
      CREATE TRIGGER example_no_update BEFORE UPDATE ON example_log
      BEGIN SELECT RAISE(ABORT, 'EXAMPLE_APPEND_ONLY'); END;
      CREATE TRIGGER example_no_delete BEFORE DELETE ON example_log
      BEGIN SELECT RAISE(ABORT, 'EXAMPLE_APPEND_ONLY'); END;`);
    return db;
  } catch (error) { db.close(); throw error; }
}

export function demonstrateAppendOnly() {
  const db = createAppendOnlyExample();
  try {
    db.prepare('INSERT INTO example_log (value) VALUES (?)').run('synthetic-record');
    const before = stateBytes(db);
    let updateBlocked = false;
    let deleteBlocked = false;
    try { db.exec("UPDATE example_log SET value = 'replaced'"); }
    catch (error) { updateBlocked = error.message.includes('EXAMPLE_APPEND_ONLY'); }
    try { db.exec('DELETE FROM example_log'); }
    catch (error) { deleteBlocked = error.message.includes('EXAMPLE_APPEND_ONLY'); }
    db.exec('BEGIN');
    db.prepare('INSERT INTO example_log (value) VALUES (?)').run('synthetic-rolled-back');
    db.exec('ROLLBACK');
    const rollbackRowBytesEqual = before.equals(stateBytes(db));
    const insertPermitted = db.prepare('SELECT COUNT(*) AS count FROM example_log').get().count === 1;
    const valid = insertPermitted && updateBlocked && deleteBlocked && rollbackRowBytesEqual;
    return { valid, code: valid ? 'DEMONSTRATION_PASSED' : 'DEMONSTRATION_FAILED', scope: SCOPE,
      insertPermitted, updateBlocked, deleteBlocked, rollbackRowBytesEqual };
  } finally { db.close(); }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  if (process.argv.length !== 2) {
    console.log(JSON.stringify({ valid: false, code: 'USAGE_ERROR', scope: SCOPE })); process.exitCode = 2;
  } else {
    try { const result = demonstrateAppendOnly(); console.log(JSON.stringify(result)); process.exitCode = result.valid ? 0 : 1; }
    catch { console.log(JSON.stringify({ valid: false, code: 'RUNTIME_ERROR', scope: SCOPE })); process.exitCode = 3; }
  }
}
