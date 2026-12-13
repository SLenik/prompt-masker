import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { LoadedFilter, MaskCategory } from '../../src/shared/bloom-file.js';
import { hmacSha256 } from '../../src/shared/hmac.js';
import { sanitizeText } from '../../src/sanitize-request/sliding-window.js';

const SALT = 'unit-test-salt';

function fakeFilter(
  name: MaskCategory,
  min: number,
  max: number,
  secrets: string[],
  salt = SALT,
): LoadedFilter {
  const key = Buffer.from(salt);
  const digests = new Set(
    secrets.map((secret) => hmacSha256(key, Buffer.from(secret)).toString('hex')),
  );
  return {
    name,
    length: { min, max },
    has: (digest) => digests.has(digest.toString('hex')),
  };
}

test('masks a known password inside a sentence', () => {
  const result = sanitizeText('login admin password S3cret!xx end', {
    filters: [fakeFilter('passwords', 6, 20, ['S3cret!xx'])],
    salt: SALT,
  });
  assert.equal(result.text, 'login admin password S***x end');
  assert.equal(result.replacements, 1);
});

test('masks logins and passwords together', () => {
  const result = sanitizeText('admin uses S3cret!xx', {
    filters: [
      fakeFilter('logins', 5, 5, ['admin']),
      fakeFilter('passwords', 9, 9, ['S3cret!xx']),
    ],
    salt: SALT,
  });
  assert.equal(result.text, 'a***n uses S***x');
  assert.equal(result.replacements, 2);
});

test('checks only filters whose length range contains the window', () => {
  let loginCalls = 0;
  let passwordCalls = 0;
  const logins: LoadedFilter = {
    name: 'logins',
    length: { min: 9, max: 10 },
    has: () => {
      loginCalls++;
      return false;
    },
  };
  const passwords: LoadedFilter = {
    name: 'passwords',
    length: { min: 6, max: 6 },
    has: () => {
      passwordCalls++;
      return true;
    },
  };

  const result = sanitizeText('abcdef', { filters: [logins, passwords], salt: SALT });
  assert.equal(result.text, 'a***f');
  assert.equal(loginCalls, 0);
  assert.ok(passwordCalls > 0);
});

test('masks every occurrence', () => {
  const result = sanitizeText('foo abcdef bar abcdef baz', {
    filters: [fakeFilter('passwords', 6, 6, ['abcdef'])],
    salt: SALT,
  });
  assert.equal(result.text, 'foo a***f bar a***f baz');
  assert.equal(result.replacements, 2);
});

test('merges overlapping matches and hides the whole union', () => {
  const result = sanitizeText('abcdefgh', {
    filters: [fakeFilter('passwords', 6, 6, ['abcdef', 'cdefgh'])],
    salt: SALT,
  });
  assert.equal(result.text, 'a***f');
  assert.equal(result.replacements, 1);
  assert.equal(result.text.includes('cdefgh'), false);
});

test('prefers the longest match at the same position', () => {
  const result = sanitizeText('abcdefgh', {
    filters: [fakeFilter('passwords', 6, 8, ['abcdef', 'abcdefgh'])],
    salt: SALT,
  });
  assert.equal(result.text, 'a***h');
});

test('masks the salt itself', () => {
  const result = sanitizeText('x MY_SECRET_SALT y', {
    filters: [],
    salt: 'MY_SECRET_SALT',
  });
  assert.equal(result.text, 'x M***T y');
  assert.equal(result.replacements, 1);
});

test('does not mask a same-length non-salt value', () => {
  const result = sanitizeText('x MY_SECRET_SALZ y', {
    filters: [],
    salt: 'MY_SECRET_SALT',
  });
  assert.equal(result.text, 'x MY_SECRET_SALZ y');
  assert.equal(result.replacements, 0);
});

test('checks the salt even when its length is outside filter ranges', () => {
  const result = sanitizeText('pass MY_SECRET_SALT', {
    filters: [fakeFilter('passwords', 4, 4, ['pass'], 'MY_SECRET_SALT')],
    salt: 'MY_SECRET_SALT',
  });
  assert.equal(result.text, 'p***s M***T');
  assert.equal(result.replacements, 2);
});

test('handles Cyrillic and emoji without breaking UTF-8', () => {
  const cyrillic = sanitizeText('до Пароль123 после', {
    filters: [fakeFilter('passwords', 9, 9, ['Пароль123'])],
    salt: SALT,
  });
  assert.equal(cyrillic.text, 'до П***3 после');

  const emoji = sanitizeText('x p@ss🔑word y', {
    filters: [fakeFilter('passwords', 9, 9, ['p@ss🔑word'])],
    salt: SALT,
  });
  assert.equal(emoji.text, 'x p***d y');
});

test('returns the original text when nothing matches', () => {
  const result = sanitizeText('hello world', {
    filters: [fakeFilter('passwords', 6, 6, ['abcdef'])],
    salt: SALT,
  });
  assert.equal(result.text, 'hello world');
  assert.equal(result.replacements, 0);
});

test('handles empty text', () => {
  const result = sanitizeText('', {
    filters: [fakeFilter('passwords', 6, 6, ['abcdef'])],
    salt: SALT,
  });
  assert.equal(result.text, '');
  assert.equal(result.replacements, 0);
});

test('accepts a custom placeholder function', () => {
  const result = sanitizeText('abcdef', {
    filters: [fakeFilter('passwords', 6, 6, ['abcdef'])],
    salt: SALT,
    placeholder: (secret) => `[${Array.from(secret).length}]`,
  });
  assert.equal(result.text, '[6]');
});

test('handles adjacent matches', () => {
  const result = sanitizeText('abcdefgh', {
    filters: [fakeFilter('passwords', 2, 6, ['abcdef', 'gh'])],
    salt: SALT,
  });
  assert.equal(result.text, 'a***fg***h');
  assert.equal(result.replacements, 2);
});

test('handles matches at the start and end', () => {
  const filter = fakeFilter('passwords', 6, 6, ['abcdef']);
  assert.equal(sanitizeText('abcdef xxx', { filters: [filter], salt: SALT }).text, 'a***f xxx');
  assert.equal(sanitizeText('xxx abcdef', { filters: [filter], salt: SALT }).text, 'xxx a***f');
});
