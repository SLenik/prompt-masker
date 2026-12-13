# prompt-masker

English | [Русский](README.ru.md)

Mask secrets in AI agent prompts before sending them to a cloud model.

`prompt-masker` reads a KeePass `.kdbx` database, builds Bloom filters for secrets, and masks matching values in JSON requests. Before the Bloom stage it runs `flare-redact` to catch emails, IPs, tokens, API keys and other PII.

## Requirements

Node.js 20+.

## Install

```bash
npm install -g prompt-masker
```

Or run without a global install:

```bash
npx prompt-masker --help
```

## Quick start

### 1. Build a `.bloom` file

Default `env` mode keeps the salt in an environment variable:

```bash
export BLOOM_SALT="replace-with-a-long-random-secret"
prompt-masker build --kdbx DATA/TestDatabase.kdbx --out DATA/TestDatabase.bloom --password 12341234
```

Windows `cmd.exe`:

```cmd
set BLOOM_SALT=replace-with-a-long-random-secret
prompt-masker build --kdbx DATA\TestDatabase.kdbx --out DATA\TestDatabase.bloom --password 12341234
```

Self-contained `embed` mode stores the salt inside `.bloom`:

```bash
prompt-masker build --kdbx DATA/TestDatabase.kdbx --out DATA/TestDatabase.bloom --password 12341234 --salt-mode embed --salt "my-local-salt"
```

If `--salt` is omitted in `embed` mode, a random salt is generated and written to the file.

### 2. Mask a JSON request

```bash
prompt-masker sanitize --bloom DATA/TestDatabase.bloom --input request.json --out masked.json
```

With `env` salt mode, the same variable must be set:

```bash
export BLOOM_SALT="replace-with-a-long-random-secret"
prompt-masker sanitize --bloom DATA/TestDatabase.bloom --input request.json --out masked.json
```

## Commands

```text
prompt-masker build [options]      Build a .bloom file from KeePass
prompt-masker sanitize [options]   Mask a JSON request using .bloom
```

The package also installs direct aliases:

```text
prompt-masker-build
prompt-masker-sanitize
```

### `build` options

| Option | Description |
| --- | --- |
| `--kdbx <path>` | KeePass database (required) |
| `--out <path>` | Output `.bloom` path (required, must end with `.bloom`) |
| `--password <pwd>` | Master password; otherwise `KDBX_PASSWORD` |
| `--keyfile <path>` | KeePass key file |
| `--salt-mode env\|embed` | Salt storage mode (default `env`) |
| `--salt <value>` | `env`: variable name; `embed`: salt value |
| `--min-length <n>` | Skip secrets shorter than `n` (default `4`) |
| `--error-rate <n>` | Bloom false-positive rate (default `1e-6`) |

Per-category `length.min`/`length.max` values are computed automatically from the actual secrets.

### `sanitize` options

| Option | Description |
| --- | --- |
| `--bloom <path>` | `.bloom` file (required) |
| `--input <path>` | JSON request; `-` reads stdin (required) |
| `--out <path>` | Output path; stdout by default |
| `--mask <list>` | Categories to mask; default: all categories present in `.bloom` |
| `--pretty` | Pretty-print output JSON |

`--mask passwords`, `--mask=passwords` and `--mask:passwords` are all supported.

## Dynamic categories

Categories are **not limited to `logins` and `passwords`**. Any key inside the `.bloom` `filters` object is a valid category:

```json
{
  "filters": {
    "projects": { "length": { "min": 15, "max": 15 }, "bitSize": 58, "hashCount": 21, "bits": "..." },
    "logins": { "length": { "min": 9, "max": 10 }, "bitSize": 58, "hashCount": 21, "bits": "..." }
  }
}
```

`prompt-masker sanitize` masks **all categories present in the file** by default. To mask only some of them:

```bash
prompt-masker sanitize --bloom custom.bloom --input request.json --mask projects
prompt-masker sanitize --bloom custom.bloom --input request.json --mask projects,logins
```

If `--mask` contains a category that is not present in the file, the command fails and lists available categories.

Custom categories can be built programmatically with `createFilterSpec`:

```ts
import { createFilterSpec, sha256Hex, writeBloomFile } from 'prompt-masker';

const salt = 'my-local-salt';
await writeBloomFile('custom.bloom', {
  version: 1,
  createdAt: new Date().toISOString(),
  saltMode: 'embed',
  salt,
  saltFingerprint: sha256Hex(salt),
  filters: {
    projects: createFilterSpec(['ProjectNebula42'], salt),
  },
});
```

`buildBloomFile` is generic too — pass any category keys:

```ts
import { buildBloomFile } from 'prompt-masker';

const file = buildBloomFile(
  { projects: ['ProjectNebula42'] },
  { saltMode: 'embed', salt: 'my-local-salt' },
);
```

## `.bloom` format

```json
{
  "version": 1,
  "createdAt": "2026-12-13T00:00:00.000Z",
  "saltMode": "env",
  "salt": "BLOOM_SALT",
  "saltFingerprint": "sha256-of-the-salt-value",
  "filters": {
    "logins": {
      "length": { "min": 9, "max": 10 },
      "bitSize": 58,
      "hashCount": 21,
      "bits": "base64...",
      "seed": 78187493520
    },
    "passwords": {
      "length": { "min": 8, "max": 11 },
      "bitSize": 58,
      "hashCount": 21,
      "bits": "base64...",
      "seed": 78187493520
    }
  }
}
```

- `saltMode: "env"` — `salt` is the **environment variable name**; `saltFingerprint` is SHA-256 of its value.
- `saltMode: "embed"` — `salt` is the salt value itself.
- `saltFingerprint` makes a wrong environment variable fail closed instead of silently skipping secrets.
- The file contains no plaintext logins, passwords or parts of them — only metadata and Bloom bits.

## How masking works

1. **`flare-redact`** runs first with `preset: 'gdpr'`: value-based detection for emails, IPs, cards, JWTs, IBANs, phone numbers, API keys and sensitive object keys.
2. **The internal Bloom sanitizer** then searches for exact known secrets:
   - HMAC-SHA256 with the salt;
   - the Bloom filter selected by the current window length;
   - a sliding window over UTF-8 boundaries;
   - longest match first; overlapping matches are merged;
   - the salt value itself is checked too.

The placeholder is the first character + `***` + the last character. For example, `password` becomes `p***d`.

Lengths in `.bloom` and in the sliding window are measured in Unicode code points, so Cyrillic and emoji are never split.

## Security notes

- **`env` is safer than `embed`.** In `embed` mode the salt sits next to the filter, so offline guessing of weak secrets is possible. Use `env` with a long random salt for real deployments.
- **The placeholder intentionally reveals the first and last character** of a secret. To change it, edit `makePlaceholder` in `src/sanitize-request/placeholder.ts`.
- **Short secrets are skipped** at build time (`--min-length`, default `4`). Very short logins can mask ordinary words.
- **Bloom false positives are possible** by design. There should be no false negatives for secrets that were added.
- **`flare-redact` is best-effort.** It catches known PII and secret formats, but it does not replace the KeePass Bloom stage for arbitrary known logins and passwords.
- **Fail closed:** a wrong salt, malformed `.bloom`, missing category or invalid JSON causes an error; unmasked JSON is never written.
- **Only JSON string values are masked; keys are preserved** to keep the request schema intact.
- `DATA/`, `*.kdbx`, `*.bloom` and `.qwen/tmp/` are excluded from git.

## Programmatic API

```ts
import {
  buildBloomFile,
  createFilterSpec,
  createLoadedFilters,
  readBloomFile,
  readKdbxSecrets,
  resolveCategories,
  redactJson,
  resolveSalt,
  sanitizeJson,
  writeBloomFile,
} from 'prompt-masker';

const secrets = await readKdbxSecrets('db.kdbx', 'master-password');
const file = buildBloomFile(secrets, { saltMode: 'embed', salt: 'my-salt' });
await writeBloomFile('db.bloom', file);

const loaded = await readBloomFile('db.bloom');
const filters = createLoadedFilters(loaded, resolveCategories(loaded));
const result = sanitizeJson(redactJson(request), {
  filters,
  salt: resolveSalt(loaded),
});
```

Subpath exports are also available:

```ts
import { buildBloomFile } from 'prompt-masker/build-bloom';
import { sanitizeJson } from 'prompt-masker/sanitize-request';
```

## Replacing the redactor

The internal sanitizer does not depend on `flare-redact`. The integration lives in:

```text
src/sanitize-request/redact-adapter.ts
```

Replace `redactJson` with another library or your own implementation; the core sanitizer and its tests stay unchanged.

## Tests

```bash
npm run typecheck
npm test
npm run build
```

- Unit tests cover HMAC, UTF-8, JSON walking, the `.bloom` format, filter building, KeePass reading, placeholders, the sliding window, the JSON sanitizer and argument parsing.
- Integration tests build `.bloom` from `DATA/TestDatabase.kdbx` (password `12341234`), run the CLI, verify that secrets are absent, test `--mask`, `env` mode, custom categories and fail-closed behavior.
- If `DATA/TestDatabase.kdbx` is missing, the tests that need it are skipped; the rest still run.

## Package layout

```text
src/
  bin.ts                # unified prompt-masker CLI
  index.ts              # library API
  build-bloom/          # build command: kdbx -> .bloom
  sanitize-request/     # sanitize command: JSON -> masked JSON
  shared/               # .bloom format, HMAC, UTF-8, JSON
test/
  build-bloom/
  sanitize-request/
  shared/
  integration/
```

## Troubleshooting

- `npm install` may report that the `esbuild` postinstall script is blocked. `tsx` still works in the current setup; if `npm test` does not start, approve it with `npm install-scripts approve esbuild` or run the compiled code.
- KeePass databases using Argon2 may require an Argon2 implementation for `kdbxweb` (`CryptoEngine.setArgon2Impl`). The test database works without extra setup.

## License

MIT. See [LICENSE](LICENSE).
