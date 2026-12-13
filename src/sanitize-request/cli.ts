import { readFile, writeFile } from 'node:fs/promises';
import {
  createLoadedFilters,
  readBloomFile,
  resolveCategories,
  resolveSalt,
} from '../shared/bloom-file.js';
import { parseSanitizeArgs } from './args.js';
import { sanitizeJson } from './json-sanitizer.js';
import { redactJson } from './redact-adapter.js';

export async function main(argv = process.argv.slice(2)): Promise<void> {
  const args = parseSanitizeArgs(argv);
  if (args.help) {
    printUsage();
    return;
  }
  if (!args.bloom || !args.input) {
    throw new Error('Both --bloom and --input are required');
  }

  const file = await readBloomFile(args.bloom);
  const salt = resolveSalt(file);
  const categories = resolveCategories(file, args.categories);
  const filters = createLoadedFilters(file, categories);

  const raw = args.input === '-' ? await readStdin() : await readFile(args.input, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('Input is not valid JSON');
  }

  const redacted = redactJson(parsed);
  const result = sanitizeJson(redacted, { filters, salt });
  const serialized = JSON.stringify(result.value, null, args.pretty ? 2 : undefined);
  if (serialized === undefined) {
    throw new Error('Failed to serialize the masked request');
  }

  await writeOutput(args.out, `${serialized}\n`);
  console.error(`Masked ${result.replacements} occurrence(s) using ${categories.join(',')}`);
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function writeOutput(path: string | undefined, content: string): Promise<void> {
  if (path && path !== '-') {
    await writeFile(path, content, 'utf8');
  } else {
    process.stdout.write(content);
  }
}

function printUsage(): void {
  console.log(`Usage: prompt-masker sanitize --bloom <path> --input <path> [options]

Options:
  --out <path>         Write output to a file instead of stdout
  --mask <list>        Categories to mask (default: all categories in the .bloom file)
                       Example: --mask passwords or --mask:logins,passwords
  --pretty             Pretty-print the output JSON
  -h, --help           Show this help

Input "-" reads JSON from stdin. Output "-" writes to stdout.`);
}
