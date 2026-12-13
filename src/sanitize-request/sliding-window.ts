import type { LoadedFilter } from '../shared/bloom-file.js';
import { HmacSha256 } from '../shared/hmac.js';
import { charLength, splitUtf8 } from '../shared/utf8.js';
import { makePlaceholder } from './placeholder.js';

export interface SanitizeTextOptions {
  filters: readonly LoadedFilter[];
  salt: string;
  placeholder?: (secret: string) => string;
}

export interface SanitizeTextResult {
  text: string;
  replacements: number;
}

interface Interval {
  startChar: number;
  endChar: number;
  startByte: number;
  endByte: number;
  placeholder: string;
}

export class TextSanitizer {
  private readonly filtersByLength = new Map<number, LoadedFilter[]>();
  private readonly planAsc: number[];
  private readonly planDesc: number[];
  private readonly minLength: number;
  private readonly maxLength: number;
  private readonly saltLength: number;
  private readonly saltBuffer: Buffer;
  private readonly hmac: HmacSha256;
  private readonly placeholder: (secret: string) => string;
  private readonly digestCache: Array<Buffer | undefined>;
  private readonly active: boolean;

  constructor(options: SanitizeTextOptions) {
    this.placeholder = options.placeholder ?? makePlaceholder;

    const lengths = new Set<number>();
    for (const filter of options.filters) {
      for (let length = filter.length.min; length <= filter.length.max; length++) {
        lengths.add(length);
        const bucket = this.filtersByLength.get(length);
        if (bucket) bucket.push(filter);
        else this.filtersByLength.set(length, [filter]);
      }
    }

    this.saltLength = charLength(options.salt);
    this.saltBuffer = Buffer.from(options.salt, 'utf8');
    if (this.saltLength > 0) lengths.add(this.saltLength);

    this.active = lengths.size > 0;
    this.planAsc = [...lengths].sort((a, b) => a - b);
    this.planDesc = [...this.planAsc].reverse();
    this.minLength = this.planAsc[0] ?? 0;
    this.maxLength = this.planAsc[this.planAsc.length - 1] ?? 0;
    this.digestCache = new Array(this.maxLength + 1);
    this.hmac = new HmacSha256(Buffer.from(options.salt, 'utf8'));
  }

  sanitize(text: string): SanitizeTextResult {
    const { buffer, offsets } = splitUtf8(text);
    const charCount = offsets.length - 1;
    if (!this.active || charCount === 0) {
      return { text, replacements: 0 };
    }

    const intervals: Interval[] = [];
    for (let startChar = 0; startChar + this.minLength <= charCount; startChar++) {
      const last = intervals[intervals.length - 1];
      if (last && startChar + this.maxLength <= last.endChar) {
        continue;
      }

      const startByte = offsets[startChar];
      const inner = this.hmac.createInner();
      let previousByte = startByte;

      for (const length of this.planAsc) {
        if (startChar + length > charCount) break;
        const endByte = offsets[startChar + length];
        inner.update(buffer.subarray(previousByte, endByte));
        previousByte = endByte;
        const bucket = this.filtersByLength.get(length);
        if (bucket && bucket.length > 0) {
          this.digestCache[length] = this.hmac.finalizeInner(inner);
        }
      }

      for (const length of this.planDesc) {
        if (startChar + length > charCount) continue;
        const bucket = this.filtersByLength.get(length);
        const isSalt = length === this.saltLength;
        if ((!bucket || bucket.length === 0) && !isSalt) continue;

        const endByte = offsets[startChar + length];
        const candidate = buffer.subarray(startByte, endByte);
        let matched = isSalt && candidate.equals(this.saltBuffer);

        if (!matched && bucket && bucket.length > 0) {
          const digest = this.digestCache[length];
          if (digest) {
            for (const filter of bucket) {
              if (filter.has(digest)) {
                matched = true;
                break;
              }
            }
          }
        }

        if (!matched) continue;

        const endChar = startChar + length;
        if (last && startChar < last.endChar) {
          if (endChar > last.endChar) {
            last.endChar = endChar;
            last.endByte = endByte;
          }
        } else {
          intervals.push({
            startChar,
            endChar,
            startByte,
            endByte,
            placeholder: this.placeholder(candidate.toString('utf8')),
          });
        }
        break;
      }
    }

    if (intervals.length === 0) {
      return { text, replacements: 0 };
    }

    const chunks: Buffer[] = [];
    let cursor = 0;
    for (const interval of intervals) {
      if (interval.startByte > cursor) {
        chunks.push(buffer.subarray(cursor, interval.startByte));
      }
      chunks.push(Buffer.from(interval.placeholder, 'utf8'));
      cursor = interval.endByte;
    }
    if (cursor < buffer.length) {
      chunks.push(buffer.subarray(cursor));
    }

    return {
      text: Buffer.concat(chunks).toString('utf8'),
      replacements: intervals.length,
    };
  }
}

export function sanitizeText(text: string, options: SanitizeTextOptions): SanitizeTextResult {
  return new TextSanitizer(options).sanitize(text);
}
