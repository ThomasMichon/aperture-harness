export function assertPrincipal(value, label = 'principal') {
  if (typeof value !== 'string' || !value || value.length > 2048 || /[\s\p{Cc}]/u.test(value)) {
    throw new Error(`Invalid ${label}: expected an authenticated principal`);
  }
  return value;
}
