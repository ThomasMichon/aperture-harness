// Pluggable ingress / tunnel stubs for Citadel-deployed Gateways.
// Defines the shared configuration and validation surface for Cloudflare Tunnel
// (`cloudflared`) alongside Azure Bastion so personal/home fleets and enterprise
// fleets share the exact same declarative `fleet.json` schema.

const SAFE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/iu;

export function normalizeCloudflareTunnelConfig(cfg = {}) {
  if (!cfg || typeof cfg !== 'object') {
    throw new Error('Cloudflare Tunnel config must be an object');
  }
  const hostname = typeof cfg.hostname === 'string' ? cfg.hostname.trim() : '';
  if (!SAFE_HOSTNAME_RE.test(hostname)) {
    throw new Error(`Invalid Cloudflare Tunnel hostname: "${cfg.hostname}"`);
  }
  const internalUrl = typeof cfg.internalUrl === 'string' && cfg.internalUrl.trim()
    ? cfg.internalUrl.trim()
    : null;
  const path = typeof cfg.path === 'string' && cfg.path.startsWith('/') ? cfg.path : '/gw';
  const externalUrl = `wss://${hostname}${path}`;
  return {
    provider: 'cloudflare-tunnel',
    status: 'stub',
    hostname,
    tunnelName: typeof cfg.tunnelName === 'string' ? cfg.tunnelName.trim() : null,
    orderedEndpoints: internalUrl ? [internalUrl, externalUrl] : [externalUrl],
    accessPolicy: cfg.accessPolicy || null,
  };
}

// Placeholder for Citadel-managed `cloudflared` sidecar container provisioning.
// Today, operators who already have a Cloudflare Tunnel pointed at the Gateway port can
// pass `orderedEndpoints` directly to `gateway connect` (`fallback-ws` carrier).
export function planCloudflareTunnelSidecar(cfg) {
  const normalized = normalizeCloudflareTunnelConfig(cfg);
  return {
    ...normalized,
    implemented: false,
    message: 'Cloudflare Tunnel sidecar auto-provisioning is a stub; configure orderedEndpoints with fallback-ws until implemented.',
  };
}
