export function mapStrings<T>(value: T, fn: (text: string) => string): T {
  if (typeof value === 'string') {
    return fn(value) as T;
  }
  if (Array.isArray(value)) {
    return value.map((item) => mapStrings(item, fn)) as T;
  }
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, mapStrings(item, fn)]),
    ) as T;
  }
  return value;
}
