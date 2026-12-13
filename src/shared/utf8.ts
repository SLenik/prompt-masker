export function charLength(text: string): number {
  let count = 0;
  for (const _ of text) count++;
  return count;
}

export function splitUtf8(text: string): { buffer: Buffer; offsets: number[] } {
  const buffer = Buffer.from(text, 'utf8');
  const offsets: number[] = [0];
  let offset = 0;
  while (offset < buffer.length) {
    const byte = buffer[offset];
    const length = byte < 0x80 ? 1 : byte < 0xe0 ? 2 : byte < 0xf0 ? 3 : 4;
    offset += length;
    offsets.push(offset);
  }
  return { buffer, offsets };
}
