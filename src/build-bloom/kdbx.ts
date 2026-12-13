import { readFile } from 'node:fs/promises';
import * as kdbxweb from 'kdbxweb';

export interface KdbxSecrets {
  logins: string[];
  passwords: string[];
  [category: string]: string[];
}

export async function readKdbxSecrets(
  path: string,
  masterPassword: string,
  keyFilePath?: string,
): Promise<KdbxSecrets> {
  const data = await readFile(path);
  const keyFile = keyFilePath
    ? toArrayBuffer(await readFile(keyFilePath))
    : undefined;
  const credentials = new kdbxweb.Credentials(
    kdbxweb.ProtectedValue.fromString(masterPassword),
    keyFile,
  );
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(data), credentials);

  const logins = new Set<string>();
  const passwords = new Set<string>();
  for (const entry of db.getDefaultGroup().allEntries()) {
    const login = readField(entry, 'UserName');
    const password = readField(entry, 'Password');
    if (login) logins.add(login);
    if (password) passwords.add(password);
  }

  return {
    logins: [...logins].sort(),
    passwords: [...passwords].sort(),
  };
}

function readField(entry: kdbxweb.KdbxEntry, name: string): string {
  const value = entry.fields.get(name);
  if (value === undefined) return '';
  return typeof value === 'string' ? value : value.getText();
}

function toArrayBuffer(buffer: Buffer): ArrayBuffer {
  return buffer.buffer.slice(buffer.byteOffset, buffer.byteOffset + buffer.byteLength) as ArrayBuffer;
}
