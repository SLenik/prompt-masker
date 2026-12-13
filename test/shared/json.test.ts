import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mapStrings } from '../../src/shared/json.js';

test('mapStrings walks nested objects and arrays', () => {
  const input = {
    model: 'x',
    messages: [{ content: 'one' }, { content: 'two' }],
    metadata: { note: 'three', count: 1, ok: true, nil: null },
  };
  const result = mapStrings(input, (text) => text.toUpperCase());
  assert.deepEqual(result, {
    model: 'X',
    messages: [{ content: 'ONE' }, { content: 'TWO' }],
    metadata: { note: 'THREE', count: 1, ok: true, nil: null },
  });
  assert.deepEqual(Object.keys(result), ['model', 'messages', 'metadata']);
});

test('mapStrings handles a top-level string', () => {
  assert.equal(mapStrings('abc', (text) => `[${text}]`), '[abc]');
});

test('mapStrings preserves non-string primitives', () => {
  assert.equal(mapStrings(42, (text) => text), 42);
  assert.equal(mapStrings(null, (text) => text), null);
  assert.equal(mapStrings(false, (text) => text), false);
});
