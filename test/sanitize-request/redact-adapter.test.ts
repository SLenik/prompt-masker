import assert from 'node:assert/strict';
import { test } from 'node:test';
import { redactJson } from '../../src/sanitize-request/redact-adapter.js';

test('masks emails, IPs and sensitive keys', () => {
  const input = {
    model: 'local',
    messages: [{ role: 'user', content: 'email user@example.com ip 10.0.0.7' }],
    password: 'secret',
    nested: { token: 'abc' },
  };
  const output = redactJson(input);
  const text = JSON.stringify(output);

  assert.equal(text.includes('user@example.com'), false);
  assert.equal(text.includes('10.0.0.7'), false);
  assert.notEqual(output.password, 'secret');
  assert.notEqual(output.nested.token, 'abc');
  assert.deepEqual(Object.keys(output), Object.keys(input));
  assert.equal(output.messages.length, 1);
  assert.equal(output.model, 'local');
});

test('keeps ordinary text and does not mask arbitrary known secrets', () => {
  const output = redactJson({
    content: 'You are a coding agent. Password RootPass123 project ProjectNebula42',
  });
  assert.equal(output.content.includes('You are a coding agent.'), true);
  assert.equal(output.content.includes('RootPass123'), true);
  assert.equal(output.content.includes('ProjectNebula42'), true);
});

test('does not mutate the input and preserves non-string values', () => {
  const input = {
    content: 'email user@example.com',
    n: 1,
    ok: true,
    nil: null,
    arr: ['a@b.com'],
  };
  const output = redactJson(input);
  assert.notEqual(output, input);
  assert.equal(input.content, 'email user@example.com');
  assert.equal(output.n, 1);
  assert.equal(output.ok, true);
  assert.equal(output.nil, null);
  assert.equal(Array.isArray(output.arr), true);
});

test('handles a top-level string', () => {
  const output = redactJson('email user@example.com ip 10.0.0.7');
  assert.equal(output.includes('user@example.com'), false);
  assert.equal(output.includes('10.0.0.7'), false);
});
