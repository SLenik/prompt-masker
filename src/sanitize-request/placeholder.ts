export function makePlaceholder(secret: string): string {
  const chars = Array.from(secret);
  if (chars.length === 0) return '***';
  return `${chars[0]}***${chars[chars.length - 1]}`;
}
