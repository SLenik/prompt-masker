import { createHash, createHmac, type Hash } from 'node:crypto';

const BLOCK_SIZE = 64;

export function hmacSha256(key: Buffer, data: Buffer): Buffer {
  return createHmac('sha256', key).update(data).digest();
}

/**
 * Incremental HMAC-SHA256: the inner hash can be extended with window bytes
 * and finalized multiple times without re-hashing the shared prefix.
 */
export class HmacSha256 {
  private readonly ipad: Buffer;
  private readonly opad: Buffer;

  constructor(key: Buffer) {
    const normalized = key.length > BLOCK_SIZE ? createHash('sha256').update(key).digest() : key;
    const padded = Buffer.alloc(BLOCK_SIZE);
    normalized.copy(padded);
    this.ipad = Buffer.alloc(BLOCK_SIZE);
    this.opad = Buffer.alloc(BLOCK_SIZE);
    for (let i = 0; i < BLOCK_SIZE; i++) {
      this.ipad[i] = padded[i] ^ 0x36;
      this.opad[i] = padded[i] ^ 0x5c;
    }
  }

  digest(data: Buffer): Buffer {
    const inner = createHash('sha256').update(this.ipad).update(data).digest();
    return createHash('sha256').update(this.opad).update(inner).digest();
  }

  createInner(): Hash {
    return createHash('sha256').update(this.ipad);
  }

  finalizeInner(inner: Hash): Buffer {
    const innerDigest = inner.copy().digest();
    return createHash('sha256').update(this.opad).update(innerDigest).digest();
  }
}
