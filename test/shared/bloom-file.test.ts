import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildBloomFile, createFilterSpec } from '../../src/build-bloom/build.js';
import {
  createLoadedFilters,
  readBloomFile,
  resolveCategories,
  resolveSalt,
  sha256Hex,
  validateBloomFile,
  validateCategoryName,
  writeBloomFile,
} from '../../src/shared/bloom-file.js';
import { hmacSha256 } from '../../src/shared/hmac.js';

const SECRETS = {
  logins: ['alice', 'bobby'],
  passwords: ['Secret123', 'AnotherPass!'],
};
const SALT = 'unit-test-salt';
const NOW = new Date('2026-01-01T00:00:00.000Z');

function makeFile() {
  return buildBloomFile(SECRETS, { saltMode: 'embed', salt: SALT, now: NOW });
}

test('bloom file round-trips through disk and keeps membership', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'bloom-file-'));
  try {
    const path = join(dir, 'test.bloom');
    const file = makeFile();
    await writeBloomFile(path, file);

    const loaded = await readBloomFile(path);
    assert.deepEqual(loaded, file);

    const filters = createLoadedFilters(loaded, ['logins', 'passwords']);
    const key = Buffer.from(SALT);
    for (const category of ['logins', 'passwords'] as const) {
      const filter = filters.find((item) => item.name === category);
      assert.ok(filter);
      for (const secret of SECRETS[category]) {
        assert.equal(filter.has(hmacSha256(key, Buffer.from(secret))), true);
      }
      assert.equal(filter.has(hmacSha256(key, Buffer.from('definitely-not-a-secret'))), false);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('bloom file contains no plaintext secrets', () => {
  const text = JSON.stringify(makeFile());
  for (const secret of [...SECRETS.logins, ...SECRETS.passwords]) {
    assert.equal(text.includes(secret), false);
  }
  assert.equal(text.includes(SALT), true);
});

test('env salt mode stores the variable name and verifies the value', () => {
  const name = 'BLOOM_TEST_SALT_FIXED';
  const value = 'env-salt-value';
  const file = buildBloomFile(SECRETS, {
    saltMode: 'env',
    salt: value,
    saltName: name,
    now: NOW,
  });
  assert.equal(file.salt, name);
  assert.equal(file.saltFingerprint, sha256Hex(value));

  process.env[name] = value;
  try {
    assert.equal(resolveSalt(file), value);
    process.env[name] = 'wrong-value';
    assert.throws(() => resolveSalt(file), /Salt fingerprint mismatch/);
    delete process.env[name];
    assert.throws(() => resolveSalt(file), /is not set/);
  } finally {
    delete process.env[name];
  }
});

test('validateBloomFile rejects malformed files', () => {
  const file = makeFile();
  assert.throws(() => validateBloomFile({}), /version/);
  assert.throws(() => validateBloomFile({ ...file, version: 2 }), /Unsupported/);
  assert.throws(() => validateBloomFile({ ...file, saltFingerprint: '0'.repeat(64) }), /fingerprint/i);
  assert.throws(
    () =>
      validateBloomFile({
        ...file,
        filters: { 'bad,name': file.filters.passwords! },
      }),
    /forbidden character/,
  );
  assert.throws(
    () =>
      validateBloomFile({
        ...file,
        filters: { ' bad': file.filters.passwords! },
      }),
    /leading or trailing/,
  );
  assert.throws(
    () =>
      validateBloomFile({
        ...file,
        filters: {
          passwords: { ...file.filters.passwords!, bits: 'AAAA' },
        },
      }),
    /Invalid bits/,
  );
  assert.throws(
    () =>
      validateBloomFile({
        ...file,
        filters: {
          passwords: { ...file.filters.passwords!, hashCount: 1000 },
        },
      }),
    /hashCount .* too large/,
  );
  assert.throws(
    () =>
      validateBloomFile({
        ...file,
        filters: {
          passwords: {
            ...file.filters.passwords!,
            length: { min: 1, max: 5000 },
          },
        },
      }),
    /Length range .* too large/,
  );
});

test('empty filters object is valid', () => {
  const file = { ...makeFile(), filters: {} };
  assert.deepEqual(validateBloomFile(file).filters, {});
});

test('loads custom filter categories from the file', () => {
  const file = {
    ...makeFile(),
    filters: { projects: createFilterSpec(['ProjectNebula42'], SALT) },
  };
  const validated = validateBloomFile(file);
  assert.deepEqual(Object.keys(validated.filters), ['projects']);
  assert.deepEqual(resolveCategories(validated), ['projects']);

  const [filter] = createLoadedFilters(validated, ['projects']);
  assert.ok(filter);
  assert.equal(filter.name, 'projects');
  assert.equal(
    filter.has(hmacSha256(Buffer.from(SALT), Buffer.from('ProjectNebula42'))),
    true,
  );
});

test('resolveCategories defaults to all categories and validates requested names', () => {
  const file = makeFile();
  assert.deepEqual(resolveCategories(file), ['logins', 'passwords']);
  assert.deepEqual(resolveCategories(file, ['passwords']), ['passwords']);
  assert.deepEqual(resolveCategories(file, ['passwords', 'passwords']), ['passwords']);
  assert.throws(
    () => resolveCategories(file, ['projects']),
    /not present.*logins, passwords/,
  );
  assert.throws(() => resolveCategories(file, ['toString']), /not present/);
  assert.throws(() => resolveCategories(file, []), /At least one/);
  assert.throws(() => resolveCategories({ ...file, filters: {} }), /no filters/);
});

test('validateCategoryName rejects ambiguous names', () => {
  assert.equal(validateCategoryName('api keys'), 'api keys');
  assert.throws(() => validateCategoryName(''), /must not be empty/);
  assert.throws(() => validateCategoryName(' bad'), /leading or trailing/);
  assert.throws(() => validateCategoryName('bad,name'), /forbidden character/);
  assert.throws(() => validateCategoryName('bad\nname'), /forbidden character/);
});

test('createLoadedFilters rejects a missing category', () => {
  const file = { ...makeFile(), filters: { logins: makeFile().filters.logins } };
  assert.throws(
    () => createLoadedFilters(file, ['passwords']),
    /Filter "passwords" is not present/,
  );
});
