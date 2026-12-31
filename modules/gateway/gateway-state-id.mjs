const ID_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/iu;

export function isGatewayStateId(value) {
  return typeof value === 'string' && ID_RE.test(value);
}
