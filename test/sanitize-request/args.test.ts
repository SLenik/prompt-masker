import assert from 'node:assert/strict';
import { test } from 'node:test';
import { parseCategories, parseSanitizeArgs } from '../../src/sanitize-request/args.js';

test('defaults to no explicit category selection and compact output', () => {
  const args = parseSanitizeArgs(['--bloom', 'a.bloom', '--input', 'request.json']);
  assert.equal(args.categories, undefined);
  assert.equal(args.pretty, false);
  assert.equal(args.bloom, 'a.bloom');
  assert.equal(args.input, 'request.json');
});

test('supports --mask:passwords', () => {
  const args = parseSanitizeArgs(['--bloom', 'a', '--input', 'b', '--mask:passwords']);
  assert.deepEqual(args.categories, ['passwords']);
});

test('supports --mask=logins,passwords', () => {
  const args = parseSanitizeArgs(['--bloom', 'a', '--input', 'b', '--mask=logins,passwords']);
  assert.deepEqual(args.categories, ['logins', 'passwords']);
});

test('supports --mask logins,passwords', () => {
  const args = parseSanitizeArgs(['--bloom', 'a', '--input', 'b', '--mask', 'logins,passwords']);
  assert.deepEqual(args.categories, ['logins', 'passwords']);
});

test('accepts arbitrary category names and preserves case', () => {
  assert.deepEqual(parseCategories(' projects, Logins,projects '), ['projects', 'Logins']);
});

test('rejects empty category lists', () => {
  assert.throws(() => parseCategories(''), /at least one category/);
  assert.throws(() => parseCategories(', ,'), /at least one category/);
});

test('parses pretty and help flags', () => {
  const args = parseSanitizeArgs(['--pretty', '--help']);
  assert.equal(args.pretty, true);
  assert.equal(args.help, true);
});
