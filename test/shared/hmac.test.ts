import assert from 'node:assert/strict';
import { test } from 'node:test';
import { HmacSha256, hmacSha256 } from '../../src/shared/hmac.js';

test('hmacSha256 matches RFC 4231 test case 1', () => {
  const key = Buffer.alloc(20, 0x0b);
  const data = Buffer.from('Hi There');
  assert.equal(
    hmacSha256(key, data).toString('hex'),
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
  );
});

test('HmacSha256.digest matches node crypto', () => {
  const key = Buffer.from('test-key');
  const data = Buffer.from('some data to hash');
  assert.deepEqual(new HmacSha256(key).digest(data), hmacSha256(key, data));
});

test('HmacSha256 handles keys longer than the block size', () => {
  const key = Buffer.alloc(100, 0xab);
  const data = Buffer.from('payload');
  assert.deepEqual(new HmacSha256(key).digest(data), hmacSha256(key, data));
});

test('incremental inner hash matches independent HMACs', () => {
  const key = Buffer.from('incremental-key');
  const data = Buffer.from('abcdefghij');
  const hmac = new HmacSha256(key);
  const inner = hmac.createInner();
  let previous = 0;
  for (const end of [1, 3, 6, 10]) {
    inner.update(data.subarray(previous, end));
    previous = end;
    assert.deepEqual(hmac.finalizeInner(inner), hmacSha256(key, data.subarray(0, end)));
  }
});
