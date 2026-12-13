import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildBloomFile, createFilterSpec } from '../../src/build-bloom/build.js';
import { createLoadedFilters, sha256Hex } from '../../src/shared/bloom-file.js';
import { hmacSha256 } from '../../src/shared/hmac.js';

const NOW = new Date('2026-01-01T00:00:00.000Z');

test('buildBloomFile selects lengths from the actual secrets', () => {
  const file = buildBloomFile(
    { logins: ['abc', 'abcd', 'password'], passwords: [] },
    { saltMode: 'embed', salt: 'salt', minSecretLength: 4, now: NOW },
  );
  assert.ok(file.filters.logins);
  assert.equal(file.filters.logins.length.min, 4);
  assert.equal(file.filters.logins.length.max, 8);
  assert.equal(file.filters.passwords, undefined);
  assert.equal(file.createdAt, NOW.toISOString());
  assert.equal(file.saltFingerprint, sha256Hex('salt'));
  assert.ok(file.filters.logins.bitSize > 0);
  assert.ok(file.filters.logins.hashCount > 0);
  assert.equal(typeof file.filters.logins.seed, 'number');
});

test('buildBloomFile creates both filters and keeps membership', () => {
  const secrets = {
    logins: ['alice', 'bobby'],
    passwords: ['Secret123', 'AnotherPass!'],
  };
  const file = buildBloomFile(secrets, {
    saltMode: 'embed',
    salt: 'test-salt',
    now: NOW,
  });
  const filters = createLoadedFilters(file, ['logins', 'passwords']);
  const key = Buffer.from('test-salt');
  for (const category of ['logins', 'passwords'] as const) {
    const filter = filters.find((item) => item.name === category);
    assert.ok(filter);
    for (const secret of secrets[category]) {
      assert.equal(filter.has(hmacSha256(key, Buffer.from(secret))), true);
    }
  }
});

test('buildBloomFile stores the env variable name in env mode', () => {
  const file = buildBloomFile(
    { logins: ['alice'], passwords: ['Secret123'] },
    { saltMode: 'env', salt: 'secret-value', saltName: 'MY_SALT', now: NOW },
  );
  assert.equal(file.saltMode, 'env');
  assert.equal(file.salt, 'MY_SALT');
  assert.equal(file.saltFingerprint, sha256Hex('secret-value'));
});

test('createFilterSpec builds a standalone filter for a custom category', () => {
  const spec = createFilterSpec(['ProjectNebula42'], 'salt');
  assert.deepEqual(spec.length, { min: 15, max: 15 });

  const file = {
    version: 1 as const,
    createdAt: NOW.toISOString(),
    saltMode: 'embed' as const,
    salt: 'salt',
    saltFingerprint: sha256Hex('salt'),
    filters: { projects: spec },
  };
  const [filter] = createLoadedFilters(file, ['projects']);
  assert.ok(filter);
  assert.equal(
    filter.has(hmacSha256(Buffer.from('salt'), Buffer.from('ProjectNebula42'))),
    true,
  );
});

test('createFilterSpec rejects empty sets and invalid error rates', () => {
  assert.throws(() => createFilterSpec([], 'salt'), /empty secret set/);
  assert.throws(() => createFilterSpec(['secret'], 'salt', 0), /errorRate/);
  assert.throws(() => createFilterSpec(['secret'], 'salt', 1), /errorRate/);
});

test('buildBloomFile supports arbitrary category names', () => {
  const file = buildBloomFile(
    { projects: ['ProjectNebula42'] },
    { saltMode: 'embed', salt: 'salt', now: NOW },
  );
  assert.deepEqual(Object.keys(file.filters), ['projects']);
  assert.deepEqual(file.filters.projects.length, { min: 15, max: 15 });
  assert.throws(
    () =>
      buildBloomFile(
        { 'bad,name': ['ProjectNebula42'] },
        { saltMode: 'embed', salt: 'salt', now: NOW },
      ),
    /forbidden character/,
  );
});

test('buildBloomFile rejects invalid options', () => {
  const secrets = { logins: ['alice'], passwords: ['Secret123'] };
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'embed', salt: 's', minSecretLength: 0 }),
    /minSecretLength/,
  );
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'embed', salt: 's', errorRate: 0 }),
    /errorRate/,
  );
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'embed', salt: 's', errorRate: 1 }),
    /errorRate/,
  );
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'env', salt: 's' }),
    /saltName/,
  );
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'embed', salt: '' }),
    /Salt must not be empty/,
  );
  assert.throws(
    () =>
      buildBloomFile(
        { logins: ['a'.repeat(5000)], passwords: [] },
        { saltMode: 'embed', salt: 's' },
      ),
    /exceeds 4096/,
  );
  assert.throws(
    () => buildBloomFile(secrets, { saltMode: 'embed', salt: 's', errorRate: 1e-30 }),
    /errorRate is too small/,
  );
});
