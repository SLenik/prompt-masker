import assert from 'node:assert/strict';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { test } from 'node:test';
import { readKdbxSecrets } from '../../src/build-bloom/kdbx.js';

const dbPath = resolve(process.cwd(), 'DATA/TestDatabase.kdbx');
const hasDb = existsSync(dbPath);

test('readKdbxSecrets extracts logins and passwords', { skip: !hasDb }, async () => {
  const secrets = await readKdbxSecrets(dbPath, '12341234');
  assert.equal(secrets.logins.length, 2);
  assert.equal(secrets.passwords.length, 2);
  for (const value of [...secrets.logins, ...secrets.passwords]) {
    assert.equal(value.length > 0, true);
  }
});

test('readKdbxSecrets rejects a wrong master password', { skip: !hasDb }, async () => {
  await assert.rejects(() => readKdbxSecrets(dbPath, 'wrong-password'));
});
