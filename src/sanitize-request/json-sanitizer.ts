import { mapStrings } from '../shared/json.js';
import { TextSanitizer, type SanitizeTextOptions } from './sliding-window.js';

export interface SanitizeJsonResult<T> {
  value: T;
  replacements: number;
}

export function sanitizeJson<T>(value: T, options: SanitizeTextOptions): SanitizeJsonResult<T> {
  const sanitizer = new TextSanitizer(options);
  let replacements = 0;
  const masked = mapStrings(value, (text) => {
    const result = sanitizer.sanitize(text);
    replacements += result.replacements;
    return result.text;
  });
  return { value: masked, replacements };
}
