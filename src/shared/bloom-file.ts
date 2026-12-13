import { createHash } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';
import { BloomFilter } from 'bloom-filters';

export const BUILTIN_CATEGORIES = ['logins', 'passwords'] as const;
export type BuiltinCategory = (typeof BUILTIN_CATEGORIES)[number];
export type MaskCategory = string;

export interface LengthRange {
  min: number;
  max: number;
}

export interface BloomFilterSpec {
  length: LengthRange;
  bitSize: number;
  hashCount: number;
  bits: string;
  seed?: number;
}

export interface BloomFile {
  version: 1;
  createdAt: string;
  saltMode: 'env' | 'embed';
  salt: string;
  saltFingerprint: string;
  filters: Record<string, BloomFilterSpec>;
}

export interface LoadedFilter {
  name: string;
  length: LengthRange;
  has(digest: Buffer): boolean;
}

export type SecretCategories = Record<string, Iterable<string>>;

export function sha256Hex(value: string | Buffer): string {
  return createHash('sha256').update(value).digest('hex');
}

export function resolveSalt(file: BloomFile): string {
  const salt = file.saltMode === 'env' ? process.env[file.salt] : file.salt;
  if (!salt) {
    throw new Error(
      file.saltMode === 'env'
        ? `Environment variable "${file.salt}" is not set`
        : 'Embedded salt is empty',
    );
  }
  if (sha256Hex(salt) !== file.saltFingerprint) {
    throw new Error('Salt fingerprint mismatch');
  }
  return salt;
}

export function validateCategoryName(name: string): string {
  if (name.length === 0) {
    throw new Error('Filter category name must not be empty');
  }
  if (name.trim() !== name) {
    throw new Error(`Filter category name must not have leading or trailing spaces: "${name}"`);
  }
  if (/[\u0000-\u001f,]/.test(name)) {
    throw new Error(`Filter category name contains a forbidden character: "${name}"`);
  }
  return name;
}

export function resolveCategories(file: BloomFile, requested?: readonly string[]): string[] {
  const available = Object.keys(file.filters);
  if (available.length === 0) {
    throw new Error('The .bloom file contains no filters');
  }
  if (requested === undefined) {
    return available;
  }

  const categories = [...new Set(requested)];
  if (categories.length === 0) {
    throw new Error('At least one mask category is required');
  }
  for (const name of categories) {
    if (!Object.hasOwn(file.filters, name)) {
      throw new Error(
        `Filter "${name}" is not present in the .bloom file. Available: ${available.join(', ')}`,
      );
    }
  }
  return categories;
}

export function createLoadedFilters(
  file: BloomFile,
  categories: readonly string[],
): LoadedFilter[] {
  return categories.map((name) => {
    if (!Object.hasOwn(file.filters, name)) {
      const available = Object.keys(file.filters);
      const suffix = available.length > 0 ? ` Available: ${available.join(', ')}` : '';
      throw new Error(`Filter "${name}" is not present in the .bloom file.${suffix}`);
    }
    const spec = file.filters[name]!;
    const filter = BloomFilter.fromJSON({
      type: 'BloomFilter',
      _size: spec.bitSize,
      _nbHashes: spec.hashCount,
      _filter: { size: spec.bitSize, content: spec.bits },
      _seed: spec.seed,
    } as never) as BloomFilter;
    return {
      name,
      length: spec.length,
      has: (digest: Buffer) => filter.has(digest),
    };
  });
}

export async function readBloomFile(path: string): Promise<BloomFile> {
  const raw = JSON.parse(await readFile(path, 'utf8')) as unknown;
  return validateBloomFile(raw);
}

export async function writeBloomFile(path: string, file: BloomFile): Promise<void> {
  await writeFile(path, `${JSON.stringify(file, null, 2)}\n`, 'utf8');
}

export function validateBloomFile(raw: unknown): BloomFile {
  const root = expectRecord(raw, 'root');
  if (root.version !== 1) {
    throw new Error(`Unsupported .bloom version: ${String(root.version)}`);
  }
  const saltMode = expectString(root.saltMode, 'saltMode');
  if (saltMode !== 'env' && saltMode !== 'embed') {
    throw new Error(`Invalid saltMode: ${saltMode}`);
  }
  if (typeof root.createdAt !== 'string' || Number.isNaN(Date.parse(root.createdAt))) {
    throw new Error('Invalid createdAt');
  }
  const salt = expectString(root.salt, 'salt');
  const saltFingerprint = expectString(root.saltFingerprint, 'saltFingerprint').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(saltFingerprint)) {
    throw new Error('Invalid saltFingerprint');
  }
  if (saltMode === 'embed' && sha256Hex(salt) !== saltFingerprint) {
    throw new Error('Embedded salt does not match saltFingerprint');
  }

  const filtersRaw = expectRecord(root.filters, 'filters');
  const filters = Object.fromEntries(
    Object.entries(filtersRaw).map(([name, value]) => {
      validateCategoryName(name);
      return [name, validateFilterSpec(value, name)];
    }),
  ) as Record<string, BloomFilterSpec>;

  return {
    version: 1,
    createdAt: root.createdAt,
    saltMode,
    salt,
    saltFingerprint,
    filters,
  };
}

function validateFilterSpec(raw: unknown, name: string): BloomFilterSpec {
  const spec = expectRecord(raw, `filters.${name}`);
  const lengthRaw = expectRecord(spec.length, `filters.${name}.length`);
  const min = expectInteger(lengthRaw.min, `filters.${name}.length.min`, 1);
  const max = expectInteger(lengthRaw.max, `filters.${name}.length.max`, 1);
  if (min > max) {
    throw new Error(`Invalid length range for ${name}`);
  }
  if (max > 4096) {
    throw new Error(`Length range for ${name} is too large`);
  }
  const bitSize = expectInteger(spec.bitSize, `filters.${name}.bitSize`, 1);
  if (bitSize > 100_000_000) {
    throw new Error(`bitSize for ${name} is too large`);
  }
  const hashCount = expectInteger(spec.hashCount, `filters.${name}.hashCount`, 1);
  if (hashCount > 64) {
    throw new Error(`hashCount for ${name} is too large`);
  }
  const bits = expectString(spec.bits, `filters.${name}.bits`);
  if (!isBase64(bits) || Buffer.from(bits, 'base64').length !== Math.ceil(bitSize / 8)) {
    throw new Error(`Invalid bits for ${name}`);
  }
  const seed = spec.seed === undefined ? undefined : expectInteger(spec.seed, `filters.${name}.seed`, 0);
  return {
    length: { min, max },
    bitSize,
    hashCount,
    bits,
    ...(seed === undefined ? {} : { seed }),
  };
}

function expectRecord(value: unknown, name: string): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${name} must be an object`);
  }
  return value as Record<string, unknown>;
}

function expectString(value: unknown, name: string): string {
  if (typeof value !== 'string') {
    throw new Error(`${name} must be a string`);
  }
  return value;
}

function expectInteger(value: unknown, name: string, min: number): number {
  if (typeof value !== 'number' || !Number.isInteger(value) || value < min) {
    throw new Error(`${name} must be an integer >= ${min}`);
  }
  return value;
}

function isBase64(value: string): boolean {
  return /^[A-Za-z0-9+/]*={0,2}$/.test(value) && value.length % 4 === 0;
}
