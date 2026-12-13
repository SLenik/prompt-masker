import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { LoadedFilter } from '../../src/shared/bloom-file.js';
import { hmacSha256 } from '../../src/shared/hmac.js';
import { sanitizeJson } from '../../src/sanitize-request/json-sanitizer.js';

const SALT = 'unit-test-salt';

function fakeFilter(secrets: string[]): LoadedFilter {
  const key = Buffer.from(SALT);
  const digests = new Set(
    secrets.map((secret) => hmacSha256(key, Buffer.from(secret)).toString('hex')),
  );
  return {
    name: 'passwords',
    length: { min: 6, max: 20 },
    has: (digest) => digests.has(digest.toString('hex')),
  };
}

test('sanitizeJson masks string values and preserves structure', () => {
  const input = {
    model: 'local',
    messages: [
      { role: 'user', content: 'secret123' },
      { role: 'system', content: 'unchanged' },
    ],
    temperature: 0.2,
    stream: false,
    note: null,
  };
  const result = sanitizeJson(input, { filters: [fakeFilter(['secret123'])], salt: SALT });
  assert.deepEqual(result.value, {
    model: 'local',
    messages: [
      { role: 'user', content: 's***3' },
      { role: 'system', content: 'unchanged' },
    ],
    temperature: 0.2,
    stream: false,
    note: null,
  });
  assert.deepEqual(Object.keys(result.value), Object.keys(input));
  assert.equal(result.replacements, 1);
});

test('sanitizeJson sums replacements across strings', () => {
  const input = { a: 'secret123', b: ['secret123', 'secret123'], c: 1 };
  const result = sanitizeJson(input, { filters: [fakeFilter(['secret123'])], salt: SALT });
  assert.deepEqual(result.value, { a: 's***3', b: ['s***3', 's***3'], c: 1 });
  assert.equal(result.replacements, 3);
});

test('sanitizeJson handles a top-level string', () => {
  const result = sanitizeJson('secret123', { filters: [fakeFilter(['secret123'])], salt: SALT });
  assert.equal(result.value, 's***3');
  assert.equal(result.replacements, 1);
});

test('sanitizeJson returns unchanged data when nothing matches', () => {
  const input = { a: 'hello', b: [1, 2, 3] };
  const result = sanitizeJson(input, { filters: [fakeFilter(['secret123'])], salt: SALT });
  assert.deepEqual(result.value, input);
  assert.equal(result.replacements, 0);
});
