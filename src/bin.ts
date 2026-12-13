#!/usr/bin/env node
import { main as buildMain } from './build-bloom/cli.js';
import { main as sanitizeMain } from './sanitize-request/cli.js';

const USAGE = `Usage: prompt-masker <command> [options]

Commands:
  build      Build a .bloom file from a KeePass database
  sanitize   Mask a JSON request using a .bloom file

Run "prompt-masker <command> --help" for command options.`;

async function main(argv: string[]): Promise<void> {
  const [command, ...args] = argv;
  if (!command || command === '--help' || command === '-h') {
    console.log(USAGE);
    return;
  }
  if (command === 'build') {
    return buildMain(args);
  }
  if (command === 'sanitize') {
    return sanitizeMain(args);
  }
  console.error(`Unknown command: ${command}\n\n${USAGE}`);
  process.exitCode = 1;
}

main(process.argv.slice(2)).catch((error: unknown) => {
  console.error(`prompt-masker: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
});
