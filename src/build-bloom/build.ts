import { BloomFilter } from 'bloom-filters';
import {
  sha256Hex,
  validateCategoryName,
  type BloomFile,
  type BloomFilterSpec,
  type SecretCategories,
} from '../shared/bloom-file.js';
import { hmacSha256 } from '../shared/hmac.js';
import { charLength } from '../shared/utf8.js';

export interface BuildBloomOptions {
  saltMode: 'env' | 'embed';
  salt: string;
  saltName?: string;
  minSecretLength?: number;
  errorRate?: number;
  now?: Date;
}

export function createFilterSpec(
  secrets: Iterable<string>,
  salt: string,
  errorRate = 1e-6,
): BloomFilterSpec {
  if (!(errorRate > 0 && errorRate < 1)) {
    throw new Error('errorRate must be between 0 and 1');
  }
  if (!salt) {
    throw new Error('Salt must not be empty');
  }

  const values = [...new Set(secrets)].filter((value) => value.length > 0);
  if (values.length === 0) {
    throw new Error('Cannot build a filter from an empty secret set');
  }

  const key = Buffer.from(salt, 'utf8');
  const filter = BloomFilter.create(values.length, errorRate);
  let min = Number.MAX_SAFE_INTEGER;
  let max = 0;
  for (const value of values) {
    const length = charLength(value);
    min = Math.min(min, length);
    max = Math.max(max, length);
    filter.add(hmacSha256(key, Buffer.from(value, 'utf8')));
  }
  if (max > 4096) {
    throw new Error('Secret length exceeds 4096 characters');
  }

  const exported = filter.saveAsJSON();
  if (exported._size > 100_000_000) {
    throw new Error('errorRate is too small: bitSize is too large');
  }
  if (exported._nbHashes > 64) {
    throw new Error('errorRate is too small: hashCount is too large');
  }

  return {
    length: { min, max },
    bitSize: exported._size,
    hashCount: exported._nbHashes,
    bits: exported._filter.content,
    seed: exported._seed,
  };
}

export function buildBloomFile(secrets: SecretCategories, options: BuildBloomOptions): BloomFile {
  const minSecretLength = options.minSecretLength ?? 4;
  const errorRate = options.errorRate ?? 1e-6;
  if (!Number.isInteger(minSecretLength) || minSecretLength < 1) {
    throw new Error('minSecretLength must be an integer >= 1');
  }
  if (!options.salt) {
    throw new Error('Salt must not be empty');
  }
  if (options.saltMode === 'env' && !options.saltName) {
    throw new Error('saltName is required in env mode');
  }

  const filters = Object.fromEntries(
    Object.entries(secrets).flatMap(([category, categorySecrets]) => {
      validateCategoryName(category);
      const values = [...new Set(categorySecrets)].filter(
        (value) => value.length > 0 && charLength(value) >= minSecretLength,
      );
      return values.length > 0
        ? [[category, createFilterSpec(values, options.salt, errorRate)] as const]
        : [];
    }),
  ) as Record<string, BloomFilterSpec>;

  return {
    version: 1,
    createdAt: (options.now ?? new Date()).toISOString(),
    saltMode: options.saltMode,
    salt: options.saltMode === 'env' ? options.saltName! : options.salt,
    saltFingerprint: sha256Hex(options.salt),
    filters,
  };
}
