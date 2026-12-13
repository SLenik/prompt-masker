import assert from 'node:assert/strict';
import { test } from 'node:test';
import { charLength, splitUtf8 } from '../../src/shared/utf8.js';

test('charLength counts code points', () => {
  assert.equal(charLength('abc'), 3);
  assert.equal(charLength('Привет'), 6);
  assert.equal(charLength('🔑a'), 2);
  assert.equal(charLength(''), 0);
});

test('splitUtf8 returns character boundaries', () => {
  const { buffer, offsets } = splitUtf8('aб🔑');
  assert.equal(buffer.length, 7);
  assert.deepEqual(offsets, [0, 1, 3, 7]);
});

test('splitUtf8 handles empty input', () => {
  assert.deepEqual(splitUtf8('').offsets, [0]);
});
