import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { assertContainerName, assertImageRef, createContainerManager } from '../containers/manager.mjs';

// Pluggable ingress / tunnel orchestration for Gantry-deployed Gateways.
// Defines declarative Cloudflare Tunnel (`cloudflared`) configuration, validation,
// OCI sidecar planning, and repeat-safe Podman/OCI deployment alongside Azure Bastion
// so personal/home fleets and enterprise fleets share the exact same schema.

export const DEFAULT_CLOUDFLARED_IMAGE = 'docker.io/cloudflare/cloudflared:2025.6.0';
export const DEFAULT_CLOUDFLARED_METRICS_ADDR = '127.0.0.1:20241';

const SAFE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/iu;
const SAFE_PROTOCOLS = new Set(['auto', 'quic', 'http2']);
const SAFE_METRICS_ADDR_RE = /^(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})$/u;
const SAFE_RESTART_POLICIES = new Set(['no', 'always', 'unless-stopped', 'on-failure']);

function assertSafePathString(value, label) {
  if (typeof value !== 'string' || !value.trim() || /[\r\n\0]/u.test(value)) {
    throw new Error(`Invalid ${label}: must be a non-empty path without control characters`);
  }
  return value.trim();
}

function assertAllowedUrl(value, allowedProtocols, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`Invalid ${label}: must be a non-empty URL`);
  }
  let parsed;
  try { parsed = new URL(value.trim()); }
  catch { throw new Error(`Invalid ${label}: "${value}"`); }
  if (!allowedProtocols.includes(parsed.protocol)) {
    throw new Error(`Invalid ${label} protocol "${parsed.protocol}" (allowed: ${allowedProtocols.join(', ')})`);
  }
  return parsed.href;
}

export function normalizeCloudflareTunnelConfig(cfg = {}) {
  if (!cfg || typeof cfg !== 'object') {
    throw new Error('Cloudflare Tunnel config must be an object');
  }
  if (typeof cfg.token === 'string' && cfg.token.trim()) {
    throw new Error(
      'Refusing inline Cloudflare Tunnel token; supply tokenFile on disk (mounted read-only) so secrets never appear in container args, env, or inspect output',
    );
  }
  if (cfg.originUrl !== undefined && cfg.originUrl !== null) {
    throw new Error(
      'Cloudflare Tunnel sidecar does not accept originUrl on container CLI; configure ingress origins in Cloudflare Zero Trust (token-file mode) or in configFile (credentials-file mode)',
    );
  }
  const hostname = typeof cfg.hostname === 'string' ? cfg.hostname.trim() : '';
  if (!SAFE_HOSTNAME_RE.test(hostname)) {
    throw new Error(`Invalid Cloudflare Tunnel hostname: "${cfg.hostname}"`);
  }
  const internalUrl = typeof cfg.internalUrl === 'string' && cfg.internalUrl.trim()
    ? assertAllowedUrl(cfg.internalUrl, ['ws:', 'wss:'], 'Cloudflare Tunnel internalUrl')
    : null;
  const path = cfg.path === undefined || cfg.path === null ? '/gw' : cfg.path;
  if (typeof path !== 'string' || !path.startsWith('/') || /[\s\r\n\0]/u.test(path)) {
    throw new Error(`Invalid Cloudflare Tunnel path: "${cfg.path}"`);
  }
  const externalUrl = `wss://${hostname}${path}`;
  const namespace = cfg.namespace !== undefined && cfg.namespace !== null
    ? assertContainerName(String(cfg.namespace).trim())
    : 'default';
  const defaultContainerName = namespace === 'default'
    ? 'aperture-cloudflared'
    : `aperture-cloudflared-${namespace}`;
  const containerName = cfg.containerName !== undefined && cfg.containerName !== null
    ? assertContainerName(String(cfg.containerName).trim())
    : assertContainerName(defaultContainerName);
  const image = cfg.image !== undefined && cfg.image !== null
    ? assertImageRef(String(cfg.image).trim())
    : DEFAULT_CLOUDFLARED_IMAGE;
  const network = cfg.network !== undefined && cfg.network !== null && String(cfg.network).trim()
    ? assertContainerName(String(cfg.network).trim())
    : null;

  let protocol = null;
  if (cfg.protocol !== undefined && cfg.protocol !== null && String(cfg.protocol).trim()) {
    const p = String(cfg.protocol).trim().toLowerCase();
    if (!SAFE_PROTOCOLS.has(p)) {
      throw new Error(`Invalid Cloudflare Tunnel protocol "${cfg.protocol}" (allowed: auto, quic, http2)`);
    }
    protocol = p;
  }

  // Always bind cloudflared diagnostics/metrics strictly to loopback (default 127.0.0.1:20241)
  // because the container image otherwise binds 0.0.0.0:2000 on host networking.
  const rawMetrics = cfg.metricsAddr !== undefined && cfg.metricsAddr !== null && String(cfg.metricsAddr).trim()
    ? String(cfg.metricsAddr).trim()
    : DEFAULT_CLOUDFLARED_METRICS_ADDR;
  const metricsMatch = SAFE_METRICS_ADDR_RE.exec(rawMetrics);
  const metricsPort = metricsMatch ? Number(metricsMatch[1]) : 0;
  if (!metricsMatch || !Number.isSafeInteger(metricsPort) || metricsPort < 1 || metricsPort > 65535) {
    throw new Error(`Invalid Cloudflare Tunnel metricsAddr "${cfg.metricsAddr}": must bind loopback (127.0.0.1:<port> or [::1]:<port>)`);
  }
  const metricsAddr = rawMetrics;

  const restart = cfg.restart !== undefined && cfg.restart !== null
    ? String(cfg.restart).trim()
    : 'unless-stopped';
  if (!SAFE_RESTART_POLICIES.has(restart)) {
    throw new Error(`Invalid Cloudflare Tunnel restart policy "${cfg.restart}" (allowed: ${[...SAFE_RESTART_POLICIES].join(', ')})`);
  }

  const tokenFile = cfg.tokenFile !== undefined && cfg.tokenFile !== null && String(cfg.tokenFile).trim()
    ? assertSafePathString(cfg.tokenFile, 'tokenFile')
    : null;
  const credentialsFile = cfg.credentialsFile !== undefined && cfg.credentialsFile !== null && String(cfg.credentialsFile).trim()
    ? assertSafePathString(cfg.credentialsFile, 'credentialsFile')
    : null;
  const configFile = cfg.configFile !== undefined && cfg.configFile !== null && String(cfg.configFile).trim()
    ? assertSafePathString(cfg.configFile, 'configFile')
    : null;

  if (tokenFile && (credentialsFile || configFile)) {
    throw new Error('Specify either tokenFile or credentialsFile+configFile for Cloudflare Tunnel, not both');
  }
  if ((credentialsFile && !configFile) || (!credentialsFile && configFile)) {
    throw new Error('Locally-managed Cloudflare Tunnel requires both credentialsFile and configFile');
  }
  const secretMode = tokenFile
    ? 'token-file'
    : (credentialsFile && configFile ? 'credentials-file' : 'unconfigured');

  return {
    provider: 'cloudflare-tunnel',
    status: secretMode === 'unconfigured' ? 'unconfigured' : 'ready',
    hostname,
    tunnelName: typeof cfg.tunnelName === 'string' && cfg.tunnelName.trim() ? cfg.tunnelName.trim() : null,
    namespace,
    containerName,
    image,
    network,
    protocol,
    metricsAddr,
    restart,
    path,
    externalUrl,
    orderedEndpoints: internalUrl ? [internalUrl, externalUrl] : [externalUrl],
    secretMode,
    tokenFile,
    credentialsFile,
    configFile,
    accessPolicy: cfg.accessPolicy || null,
  };
}

// Plans a rootless Podman/OCI `cloudflared` sidecar container with secrets mounted strictly
// read-only from disk (never embedded in container args, env vars, or built images).
export function planCloudflareTunnelSidecar(cfg = {}) {
  const normalized = normalizeCloudflareTunnelConfig(cfg);
  const mounts = [];
  const args = [];
  const commonFlags = ['tunnel', '--no-autoupdate', '--metrics', normalized.metricsAddr];
  if (normalized.protocol) commonFlags.push('--protocol', normalized.protocol);

  if (normalized.secretMode === 'token-file') {
    mounts.push({
      source: normalized.tokenFile,
      target: '/run/secrets/cloudflared.token',
      readOnly: true,
    });
    args.push(...commonFlags, 'run', '--token-file', '/run/secrets/cloudflared.token');
  } else if (normalized.secretMode === 'credentials-file') {
    mounts.push(
      { source: normalized.credentialsFile, target: '/etc/cloudflared/credentials.json', readOnly: true },
      { source: normalized.configFile, target: '/etc/cloudflared/config.yml', readOnly: true },
    );
    args.push(...commonFlags, '--config', '/etc/cloudflared/config.yml', 'run');
  }

  const readyToDeploy = normalized.secretMode !== 'unconfigured';
  return {
    ...normalized,
    implemented: true,
    readyToDeploy,
    missingRequirements: readyToDeploy ? [] : ['tokenFile or (credentialsFile + configFile)'],
    serviceSpec: {
      name: normalized.containerName,
      image: normalized.image,
      mounts,
      envFile: null,
      ports: [],
      network: normalized.network,
      args,
      restart: normalized.restart,
      keepId: true,
    },
  };
}

function hashRequiredSecretFiles(mounts) {
  const h = createHash('sha256');
  for (const m of mounts) {
    if (!existsSync(m.source)) {
      throw new Error(`Cloudflare Tunnel required file not found: ${m.source}`);
    }
    const st = statSync(m.source);
    if (!st.isFile() || st.size === 0) {
      throw new Error(`Cloudflare Tunnel required file must be a non-empty regular file: ${m.source}`);
    }
    const bytes = readFileSync(m.source);
    if (!bytes.toString('utf8').trim()) {
      throw new Error(`Cloudflare Tunnel required file is blank: ${m.source}`);
    }
    h.update(m.target);
    h.update('\0');
    h.update(bytes);
    h.update('\0');
  }
  return h.digest('hex').slice(0, 16);
}

// Repeat-safe OCI `cloudflared` sidecar deployment helper using `createContainerManager`.
// Honors `allowedEngines` policy, verifies secret files exist on disk without ever passing
// secret values into argv/env, detects in-place secret rotations via `configSalt`, maps
// host UID via `keepId` for `0600` secret mounts, and verifies running state before
// discarding any prior working container backup.
export function deployCloudflareTunnelSidecar(cfg, {
  containerManager = null,
  engine = 'auto',
  allowedEngines = undefined,
  platform = process.platform,
  dryRun = false,
  replace = false,
  pull = 'missing',
  dedupeKey = null,
  readinessCheck = null,
  verifyRunning = true,
  stopTimeoutSec = 10,
} = {}) {
  const plan = planCloudflareTunnelSidecar(cfg);
  if (!plan.readyToDeploy) {
    throw new Error('Cloudflare Tunnel sidecar deployment requires tokenFile or (credentialsFile + configFile)');
  }
  if (dryRun) {
    const filesPresent = plan.serviceSpec.mounts.every(m => existsSync(m.source));
    return {
      event: 'dry-run',
      provider: 'cloudflare-tunnel',
      hostname: plan.hostname,
      containerName: plan.containerName,
      secretMode: plan.secretMode,
      filesPresent,
      plan,
    };
  }
  const secretFingerprint = hashRequiredSecretFiles(plan.serviceSpec.mounts);
  const effectiveDedupeKey = dedupeKey ? `${dedupeKey}:${secretFingerprint}` : null;
  const mgr = containerManager || createContainerManager({
    engine,
    ...(allowedEngines !== undefined ? { allowedEngines } : {}),
    platform,
  });
  const combinedReadiness = (ctx) => {
    if (verifyRunning) {
      const inspected = ctx.inspectContainer(ctx.name);
      if (!inspected || !inspected.running) {
        throw new Error(`Cloudflare Tunnel container "${ctx.name}" exited immediately after start (status: ${inspected?.status || 'missing'})`);
      }
    }
    if (typeof readinessCheck === 'function') {
      readinessCheck(ctx);
    }
  };
  const deployed = mgr.deployService({
    ...plan.serviceSpec,
    configSalt: secretFingerprint,
    dedupeKey: effectiveDedupeKey,
    readinessCheck: combinedReadiness,
    replace,
    pull,
    stopTimeoutSec,
  });
  return {
    ...deployed,
    provider: 'cloudflare-tunnel',
    hostname: plan.hostname,
    orderedEndpoints: plan.orderedEndpoints,
    secretMode: plan.secretMode,
    secretFingerprint,
  };
}
