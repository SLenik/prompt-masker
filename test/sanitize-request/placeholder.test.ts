import assert from 'node:assert/strict';
import { test } from 'node:test';
import { makePlaceholder } from '../../src/sanitize-request/placeholder.js';

test('makePlaceholder keeps first and last characters', () => {
  assert.equal(makePlaceholder('password'), 'p***d');
  assert.equal(makePlaceholder('ab'), 'a***b');
  assert.equal(makePlaceholder('a'), 'a***a');
  assert.equal(makePlaceholder('Привет'), 'П***т');
  assert.equal(makePlaceholder('🔑x'), '🔑***x');
  assert.equal(makePlaceholder(''), '***');
});
