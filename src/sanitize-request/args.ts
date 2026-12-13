import { parseArgs } from 'node:util';
import { validateCategoryName } from '../shared/bloom-file.js';

export interface SanitizeArgs {
  help: boolean;
  bloom?: string;
  input?: string;
  out?: string;
  categories?: string[];
  pretty: boolean;
}

export function parseSanitizeArgs(argv: string[]): SanitizeArgs {
  const normalized = argv.map((arg) =>
    arg.startsWith('--mask:') ? `--mask=${arg.slice('--mask:'.length)}` : arg,
  );
  const { values } = parseArgs({
    args: normalized,
    options: {
      help: { type: 'boolean', short: 'h' },
      bloom: { type: 'string' },
      input: { type: 'string' },
      out: { type: 'string' },
      mask: { type: 'string' },
      pretty: { type: 'boolean' },
    },
    strict: true,
    allowPositionals: false,
  });

  return {
    help: values.help ?? false,
    bloom: values.bloom,
    input: values.input,
    out: values.out,
    categories: parseCategories(values.mask),
    pretty: values.pretty ?? false,
  };
}

export function parseCategories(value: string | undefined): string[] | undefined {
  if (value === undefined) return undefined;

  const categories = [
    ...new Set(
      value
        .split(',')
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  ];
  if (categories.length === 0) {
    throw new Error('--mask must contain at least one category');
  }
  for (const category of categories) {
    validateCategoryName(category);
  }
  return categories;
}
