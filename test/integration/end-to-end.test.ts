import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { buildBloomFile, createFilterSpec } from '../../src/build-bloom/build.js';
import { readKdbxSecrets } from '../../src/build-bloom/kdbx.js';
import { sha256Hex, writeBloomFile } from '../../src/shared/bloom-file.js';

const ROOT = process.cwd();
const DB_PATH = resolve(ROOT, 'DATA/TestDatabase.kdbx');
const HAS_DB = existsSync(DB_PATH);
const NOW = new Date('2026-01-01T00:00:00.000Z');

function runScript(script: string, args: string[], env: NodeJS.ProcessEnv = {}) {
  const result = spawnSync(
    process.execPath,
    ['--import', 'tsx', resolve(ROOT, script), ...args],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, ...env },
    },
  );
  if (result.error) throw result.error;
  return result;
}

function assertSuccess(result: ReturnType<typeof runScript>): void {
  assert.equal(
    result.status,
    0,
    `exit ${String(result.status)}\nstdout:\n${result.stdout}\nstderr:\n${result.stderr}`,
  );
}

function computeLengths(values: string[]): { min: number; max: number } {
  const lengths = values.map((value) => Array.from(value).length);
  return { min: Math.min(...lengths), max: Math.max(...lengths) };
}

test('builds .bloom from KeePass and sanitizes a JSON request end-to-end', { skip: !HAS_DB }, async () => {
  const dir = await mkdtemp(join(tmpdir(), 'hybrid-agent-e2e-'));
  try {
    const dbCopy = join(dir, 'TestDatabase.kdbx');
    await copyFile(DB_PATH, dbCopy);
    const bloomPath = join(dir, 'test.bloom');

    const build = runScript('src/bin.ts', [
      'build',
      '--kdbx',
      dbCopy,
      '--out',
      bloomPath,
      '--password',
      '12341234',
      '--salt-mode',
      'embed',
      '--salt',
      'integration-test-salt',
      '--min-length',
      '4',
    ]);
    assertSuccess(build);
    assert.equal(existsSync(bloomPath), true);

    const bloomText = await readFile(bloomPath, 'utf8');
    const bloom = JSON.parse(bloomText) as {
      version: number;
      saltMode: string;
      filters: Record<string, { length: { min: number; max: number } }>;
    };
    assert.equal(bloom.version, 1);
    assert.equal(bloom.saltMode, 'embed');
    assert.ok(bloom.filters.logins);
    assert.ok(bloom.filters.passwords);

    const secrets = await readKdbxSecrets(dbCopy, '12341234');
    assert.equal(secrets.logins.length, 2);
    assert.equal(secrets.passwords.length, 2);
    for (const secret of [...secrets.logins, ...secrets.passwords]) {
      assert.equal(
        bloomText.includes(secret),
        false,
        `bloom file leaks a secret of length ${secret.length}`,
      );
    }
    assert.deepEqual(bloom.filters.logins.length, computeLengths(secrets.logins));
    assert.deepEqual(bloom.filters.passwords.length, computeLengths(secrets.passwords));

    const [login1, login2] = secrets.logins;
    const [pass1, pass2] = secrets.passwords;
    const request = {
      model: 'local-model',
      messages: [
        { role: 'system', content: 'You are a coding agent.' },
        {
          role: 'user',
          content: `Login ${login1} with password ${pass1}. Also ${login2} / ${pass2}.`,
        },
        { role: 'user', content: `URL: https://${login1}:${pass1}@example.test/db` },
        { role: 'user', content: 'Contact user@example.com from 10.0.0.7' },
      ],
      metadata: { temperature: 0.25, stream: false, tags: ['a', 'b'], note: null },
    };
    const requestPath = join(dir, 'request.json');
    await writeFile(requestPath, JSON.stringify(request), 'utf8');
    const maskedPath = join(dir, 'masked.json');

    const sanitize = runScript('src/bin.ts', [
      'sanitize',
      '--bloom',
      bloomPath,
      '--input',
      requestPath,
      '--out',
      maskedPath,
      '--mask:logins,passwords',
    ]);
    assertSuccess(sanitize);

    const maskedText = await readFile(maskedPath, 'utf8');
    for (const secret of [...secrets.logins, ...secrets.passwords]) {
      assert.equal(
        maskedText.includes(secret),
        false,
        `masked request leaks a secret of length ${secret.length}`,
      );
    }
    assert.equal(maskedText.includes('***'), true);
    assert.equal(maskedText.includes('user@example.com'), false);
    assert.equal(maskedText.includes('10.0.0.7'), false);

    const masked = JSON.parse(maskedText) as typeof request;
    assert.equal(masked.model, 'local-model');
    assert.equal(masked.messages.length, 4);
    assert.equal(masked.messages[0]!.content, 'You are a coding agent.');
    assert.equal(masked.metadata.temperature, 0.25);
    assert.equal(masked.metadata.stream, false);
    assert.equal(masked.metadata.note, null);
    assert.deepEqual(masked.metadata.tags, ['a', 'b']);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('--mask passwords leaves logins unmasked', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'hybrid-agent-mask-switch-'));
  try {
    const bloomPath = join(dir, 'synthetic.bloom');
    await writeBloomFile(
      bloomPath,
      buildBloomFile(
        { logins: ['root'], passwords: ['RootPass123'] },
        { saltMode: 'embed', salt: 'synthetic-salt', now: NOW },
      ),
    );
    const requestPath = join(dir, 'request.json');
    await writeFile(
      requestPath,
      JSON.stringify({ messages: [{ role: 'user', content: 'user root password RootPass123' }] }),
      'utf8',
    );
    const maskedPath = join(dir, 'masked.json');

    const result = runScript('src/sanitize-request/bin.ts', [
      '--bloom',
      bloomPath,
      '--input',
      requestPath,
      '--out',
      maskedPath,
      '--mask',
      'passwords',
    ]);
    assertSuccess(result);

    const text = await readFile(maskedPath, 'utf8');
    assert.equal(text.includes('root'), true);
    assert.equal(text.includes('RootPass123'), false);
    assert.equal(text.includes('R***3'), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('env salt mode works and fails closed on a wrong salt', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'hybrid-agent-env-salt-'));
  const envName = 'HYBRID_TEST_BLOOM_SALT';
  const salt = 'env-salt-value';
  try {
    const bloomPath = join(dir, 'env.bloom');
    await writeBloomFile(
      bloomPath,
      buildBloomFile(
        { logins: [], passwords: ['EnvPass123'] },
        { saltMode: 'env', salt, saltName: envName, now: NOW },
      ),
    );
    const requestPath = join(dir, 'request.json');
    await writeFile(requestPath, JSON.stringify({ content: 'EnvPass123' }), 'utf8');

    const maskedPath = join(dir, 'masked.json');
    const ok = runScript(
      'src/bin.ts',
      [
        'sanitize',
        '--bloom',
        bloomPath,
        '--input',
        requestPath,
        '--out',
        maskedPath,
        '--mask',
        'passwords',
      ],
      { [envName]: salt },
    );
    assertSuccess(ok);
    const text = await readFile(maskedPath, 'utf8');
    assert.equal(text.includes('EnvPass123'), false);

    const wrongPath = join(dir, 'wrong.json');
    const wrong = runScript(
      'src/bin.ts',
      [
        'sanitize',
        '--bloom',
        bloomPath,
        '--input',
        requestPath,
        '--out',
        wrongPath,
        '--mask',
        'passwords',
      ],
      { [envName]: 'wrong-salt' },
    );
    assert.notEqual(wrong.status, 0);
    assert.match(wrong.stderr, /Salt fingerprint mismatch/);
    assert.equal(existsSync(wrongPath), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('build CLI requires a .bloom output extension', () => {
  const result = runScript('src/build-bloom/bin.ts', [
    '--kdbx',
    'unused.kdbx',
    '--out',
    'output.bin',
    '--password',
    'unused',
  ]);
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /\.bloom extension/);
});

test('unified CLI prints build and sanitize commands', () => {
  const result = runScript('src/bin.ts', ['--help']);
  assertSuccess(result);
  assert.match(result.stdout, /build/);
  assert.match(result.stdout, /sanitize/);
});

test('uses only categories present in the .bloom file, including custom ones', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'hybrid-agent-custom-category-'));
  try {
    const salt = 'custom-category-salt';
    const bloomPath = join(dir, 'custom.bloom');
    await writeBloomFile(bloomPath, {
      version: 1,
      createdAt: NOW.toISOString(),
      saltMode: 'embed',
      salt,
      saltFingerprint: sha256Hex(salt),
      filters: {
        projects: createFilterSpec(['ProjectNebula42'], salt),
      },
    });
    const requestPath = join(dir, 'request.json');
    await writeFile(requestPath, JSON.stringify({ content: 'ProjectNebula42 is ready' }), 'utf8');

    const maskedPath = join(dir, 'masked.json');
    const result = runScript('src/bin.ts', [
      'sanitize',
      '--bloom',
      bloomPath,
      '--input',
      requestPath,
      '--out',
      maskedPath,
    ]);
    assertSuccess(result);
    const text = await readFile(maskedPath, 'utf8');
    assert.equal(text.includes('ProjectNebula42'), false);
    assert.equal(text.includes('P***2'), true);

    const missingPath = join(dir, 'missing.json');
    const missing = runScript('src/bin.ts', [
      'sanitize',
      '--bloom',
      bloomPath,
      '--input',
      requestPath,
      '--out',
      missingPath,
      '--mask',
      'logins',
    ]);
    assert.notEqual(missing.status, 0);
    assert.match(missing.stderr, /Filter "logins" is not present/);
    assert.match(missing.stderr, /projects/);
    assert.equal(existsSync(missingPath), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('fails closed on a malformed .bloom file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'hybrid-agent-bad-bloom-'));
  try {
    const bloomPath = join(dir, 'bad.bloom');
    await writeFile(bloomPath, JSON.stringify({ version: 2 }), 'utf8');
    const requestPath = join(dir, 'request.json');
    await writeFile(requestPath, JSON.stringify({ content: 'hello' }), 'utf8');
    const outPath = join(dir, 'out.json');

    const result = runScript('src/sanitize-request/bin.ts', [
      '--bloom',
      bloomPath,
      '--input',
      requestPath,
      '--out',
      outPath,
    ]);
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /Unsupported \.bloom version/);
    assert.equal(existsSync(outPath), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
