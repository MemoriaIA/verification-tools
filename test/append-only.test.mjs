import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createAppendOnlyExample, demonstrateAppendOnly } from '../verify-append-only.mjs';

test('fresh generic example permits INSERT and rejects actual UPDATE and DELETE', () => {
  const db = createAppendOnlyExample();
  try {
    db.prepare('INSERT INTO example_log (value) VALUES (?)').run('synthetic');
    assert.throws(() => db.exec("UPDATE example_log SET value = 'changed'"), /EXAMPLE_APPEND_ONLY/);
    assert.throws(() => db.exec('DELETE FROM example_log'), /EXAMPLE_APPEND_ONLY/);
    assert.deepEqual(db.prepare('SELECT value FROM example_log').all().map(r => r.value), ['synthetic']);
  } finally { db.close(); }
});
test('rollback preserves canonical row bytes after rejected mutation', () => {
  const db = createAppendOnlyExample();
  try {
    db.exec("INSERT INTO example_log (value) VALUES ('retained')");
    const before = Buffer.from(JSON.stringify(db.prepare('SELECT ordinal, value FROM example_log ORDER BY ordinal').all()));
    db.exec('BEGIN'); db.exec("INSERT INTO example_log (value) VALUES ('rolled-back')");
    assert.throws(() => db.exec('DELETE FROM example_log'), /EXAMPLE_APPEND_ONLY/); db.exec('ROLLBACK');
    const after = Buffer.from(JSON.stringify(db.prepare('SELECT ordinal, value FROM example_log ORDER BY ordinal').all()));
    assert.deepEqual(after, before);
  } finally { db.close(); }
});
test('INSERT OR REPLACE and UPSERT cannot overwrite the retained example row', () => {
  const db = createAppendOnlyExample();
  try {
    db.exec("INSERT INTO example_log (ordinal, value) VALUES (1, 'retained')");
    assert.throws(() => db.exec("INSERT OR REPLACE INTO example_log (ordinal, value) VALUES (1, 'replacement')"), /EXAMPLE_APPEND_ONLY/);
    assert.throws(() => db.exec("INSERT INTO example_log (ordinal, value) VALUES (1, 'replacement') ON CONFLICT(ordinal) DO UPDATE SET value = excluded.value"), /EXAMPLE_APPEND_ONLY/);
    assert.equal(db.prepare('SELECT value FROM example_log WHERE ordinal = 1').get().value, 'retained');
  } finally { db.close(); }
});
test('mechanism demonstration reports its bounded scope', () => {
  assert.deepEqual(demonstrateAppendOnly(), { valid: true, code: 'DEMONSTRATION_PASSED', scope: 'synthetic-sqlite-trigger-mechanism',
    insertPermitted: true, updateBlocked: true, deleteBlocked: true, rollbackRowBytesEqual: true });
});
test('CLI accepts only self-contained demo and never a database argument', () => {
  const ok = spawnSync(process.execPath, ['verify-append-only.mjs'], { cwd: new URL('..', import.meta.url), encoding: 'utf8' });
  assert.equal(ok.status, 0); assert.equal(JSON.parse(ok.stdout).scope, 'synthetic-sqlite-trigger-mechanism');
  const invalid = spawnSync(process.execPath, ['verify-append-only.mjs', 'private.sqlite'], { cwd: new URL('..', import.meta.url), encoding: 'utf8' });
  assert.equal(invalid.status, 2); assert.equal(JSON.parse(invalid.stdout).code, 'USAGE_ERROR');
});
