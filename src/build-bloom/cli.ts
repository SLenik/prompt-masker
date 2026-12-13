import { randomBytes } from 'node:crypto';
import { parseArgs } from 'node:util';
import {
  writeBloomFile,
  type BloomFile,
  type SecretCategories,
} from '../shared/bloom-file.js';
import { charLength } from '../shared/utf8.js';
import { buildBloomFile } from './build.js';
import { readKdbxSecrets } from './kdbx.js';

interface BuildArgs {
  help: boolean;
  kdbx?: string;
  out?: string;
  password?: string;
  keyfile?: string;
  saltMode: 'env' | 'embed';
  salt?: string;
  minLength: number;
  errorRate: number;
}

export async function main(argv = process.argv.slice(2)): Promise<void> {
  const args = parseBuildArgs(argv);
  if (args.help) {
    printUsage();
    return;
  }
  if (!args.kdbx || !args.out) {
    throw new Error('Both --kdbx and --out are required');
  }
  if (!args.out.toLowerCase().endsWith('.bloom')) {
    throw new Error('--out must have the .bloom extension');
  }

  const password = args.password ?? process.env.KDBX_PASSWORD;
  if (!password) {
    throw new Error('KeePass master password is required: use --password or KDBX_PASSWORD');
  }

  let salt: string;
  let saltName: string | undefined;
  if (args.saltMode === 'env') {
    saltName = args.salt ?? 'BLOOM_SALT';
    salt = process.env[saltName] ?? '';
    if (!salt) throw new Error(`Environment variable "${saltName}" is not set`);
  } else {
    salt = args.salt ?? randomBytes(32).toString('base64');
  }

  const secrets = await readKdbxSecrets(args.kdbx, password, args.keyfile);
  const file = buildBloomFile(secrets, {
    saltMode: args.saltMode,
    salt,
    saltName,
    minSecretLength: args.minLength,
    errorRate: args.errorRate,
  });
  await writeBloomFile(args.out, file);

  printSummary(secrets, args.minLength, file, args.out);
}

function parseBuildArgs(argv: string[]): BuildArgs {
  const { values } = parseArgs({
    args: argv,
    options: {
      help: { type: 'boolean', short: 'h' },
      kdbx: { type: 'string' },
      out: { type: 'string' },
      password: { type: 'string' },
      keyfile: { type: 'string' },
      'salt-mode': { type: 'string' },
      salt: { type: 'string' },
      'min-length': { type: 'string' },
      'error-rate': { type: 'string' },
    },
    strict: true,
    allowPositionals: false,
  });

  const saltMode = values['salt-mode'] ?? 'env';
  if (saltMode !== 'env' && saltMode !== 'embed') {
    throw new Error('--salt-mode must be "env" or "embed"');
  }

  return {
    help: values.help ?? false,
    kdbx: values.kdbx,
    out: values.out,
    password: values.password,
    keyfile: values.keyfile,
    saltMode,
    salt: values.salt,
    minLength: parseInteger(values['min-length'], '--min-length', 4),
    errorRate: parseNumber(values['error-rate'], '--error-rate', 1e-6),
  };
}

function parseInteger(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback;
  const result = Number(value);
  if (!Number.isInteger(result) || result < 1) {
    throw new Error(`${name} must be an integer >= 1`);
  }
  return result;
}

function parseNumber(value: string | undefined, name: string, fallback: number): number {
  if (value === undefined) return fallback;
  const result = Number(value);
  if (!Number.isFinite(result) || result <= 0 || result >= 1) {
    throw new Error(`${name} must be a number between 0 and 1`);
  }
  return result;
}

function printSummary(
  secrets: SecretCategories,
  minLength: number,
  file: BloomFile,
  out: string,
): void {
  for (const [category, values] of Object.entries(secrets)) {
    const all = new Set(values);
    let included = 0;
    for (const value of all) {
      if (value.length > 0 && charLength(value) >= minLength) included++;
    }
    console.error(
      `${category}: extracted ${all.size}, included ${included}, skipped ${all.size - included} (shorter than ${minLength})`,
    );
  }

  for (const [name, filter] of Object.entries(file.filters)) {
    console.error(
      `${name}: length ${filter.length.min}..${filter.length.max}, bitSize ${filter.bitSize}, hashCount ${filter.hashCount}`,
    );
  }

  if (Object.keys(file.filters).length === 0) {
    console.error('warning: no secrets were included; the filter file is empty');
  }
  console.error(
    `salt: ${file.saltMode === 'env' ? 'environment variable (value not logged)' : 'embedded in the .bloom file'}`,
  );
  console.error(`written: ${out}`);
}

function printUsage(): void {
  console.log(`Usage: prompt-masker build --kdbx <path> --out <path> [options]

Options:
  --password <pwd>     KeePass master password (or KDBX_PASSWORD)
  --keyfile <path>     KeePass key file
  --salt-mode <mode>   env (default) or embed
  --salt <value>       env: variable name (default BLOOM_SALT); embed: salt value
  --min-length <n>     Exclude secrets shorter than n (default 4)
  --error-rate <n>     Bloom false-positive rate (default 1e-6)
  -h, --help           Show this help`);
}
