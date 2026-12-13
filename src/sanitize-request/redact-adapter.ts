import { redact } from 'flare-redact';

export function redactJson<T>(value: T): T {
  return redact(value, { preset: 'gdpr' });
}
