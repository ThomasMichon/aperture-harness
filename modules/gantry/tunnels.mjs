import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { assertContainerName, assertImageRef, createContainerManager } from '../containers/manager.mjs';

// Pluggable ingress / tunnel orchestration for Gantry-deployed Gateways.
// Defines declarative Cloudflare Tunnel (`cloudflared`) configuration, validation,
// OCI sidecar planning, and repeat-safe Podman/OCI deployment alongside Azure Bastion
// so personal/home fleets and enterprise fleets share the exact same schema.

export const DEFAULT_CLOUDFLARED_IMAGE = 'docker.io/cloudflare/cloudflared:2025.6.0';
// Ephemeral loopback port prevents multi-namespace host-network collisions and preserves
// Gantry's zero-static-localhost-port invariant while avoiding cloudflared's 0.0.0.0 default.
export const DEFAULT_CLOUDFLARED_METRICS_ADDR = '127.0.0.1:0';

const SAFE_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/iu;
const SAFE_PROTOCOLS = new Set(['auto', 'quic', 'http2']);
const SAFE_METRICS_ADDR_RE = /^(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})$/u;
const SAFE_RESTART_POLICIES = new Set(['no', 'always', 'unless-stopped', 'on-failure']);

function assertSafePathString(value, label) {
  if (typeof value !== 'string' || !value.trim() || /[\r\n\0]/u.test(value)) {
    throw new Error(`Invalid ${label}: must be a non-empty path without control characters`);
  }
  // Normalize to an absolute path so OCI bind mounts are never interpreted as named volumes.
  return resolve(value.trim());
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

  // Always bind cloudflared diagnostics/metrics strictly to loopback (default 127.0.0.1:0)
  // because the container image otherwise binds 0.0.0.0:2000 on host networking.
  const rawMetrics = cfg.metricsAddr !== undefined && cfg.metricsAddr !== null && String(cfg.metricsAddr).trim()
    ? String(cfg.metricsAddr).trim()
    : DEFAULT_CLOUDFLARED_METRICS_ADDR;
  const metricsMatch = SAFE_METRICS_ADDR_RE.exec(rawMetrics);
  const metricsPort = metricsMatch ? Number(metricsMatch[1]) : -1;
  if (!metricsMatch || !Number.isSafeInteger(metricsPort) || metricsPort < 0 || metricsPort > 65535) {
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
    args.push(
      ...commonFlags,
      '--config', '/etc/cloudflared/config.yml',
      'run',
      '--credentials-file', '/etc/cloudflared/credentials.json',
    );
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

function readRequiredSecretFiles(mounts) {
  const h = createHash('sha256');
  const entries = [];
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
    entries.push({ mount: m, bytes });
  }
  return { secretFingerprint: h.digest('hex').slice(0, 16), entries };
}

function stageImmutableSecretRevision({ entries, secretFingerprint, revisionsDir }) {
  mkdirSync(revisionsDir, { recursive: true, mode: 0o700 });
  const revDir = join(revisionsDir, secretFingerprint);
  mkdirSync(revDir, { recursive: true, mode: 0o700 });
  const stagedMounts = entries.map(({ mount, bytes }, idx) => {
    const base = mount.target.split('/').filter(Boolean).pop() || `secret-${idx}`;
    const stagedPath = join(revDir, base);
    if (!existsSync(stagedPath)) {
      writeFileSync(stagedPath, bytes, { mode: 0o600 });
    }
    return { source: stagedPath, target: mount.target, readOnly: true };
  });
  return { revDir, stagedMounts };
}

const SAFE_REV_DIR_RE = /^[a-f0-9]{16}$/u;

function pruneOldSecretRevisions(scopedRevisionsDir, keepFingerprints = [], maxKeep = 2) {
  if (!existsSync(scopedRevisionsDir)) return;
  const keepSet = new Set(keepFingerprints.filter(Boolean));
  const dirs = readdirSync(scopedRevisionsDir, { withFileTypes: true })
    .filter(d => d.isDirectory() && SAFE_REV_DIR_RE.test(d.name))
    .map(d => {
      const full = join(scopedRevisionsDir, d.name);
      let mtimeMs = 0;
      try { mtimeMs = statSync(full).mtimeMs; } catch {}
      return { name: d.name, full, mtimeMs };
    })
    .sort((a, b) => b.mtimeMs - a.mtimeMs);
  let kept = 0;
  for (const d of dirs) {
    if (keepSet.has(d.name) || kept < maxKeep) {
      kept++;
      continue;
    }
    try { rmSync(d.full, { recursive: true, force: true }); } catch {}
  }
}

function defaultTunnelReadinessProbe(ctx) {
  const r = ctx.execEngine(['logs', '--tail', '100', ctx.containerId], { timeoutMs: 10_000 });
  const combined = `${r.stdout || ''}\n${r.stderr || ''}`;
  if (/Registered tunnel connection/iu.test(combined)) return true;
  if (/(?:unauthorized|invalid tunnel token|failed to parse|error parsing)/iu.test(combined)) {
    throw new Error(`cloudflared reported startup error: ${combined.trim().slice(0, 200)}`);
  }
  return 'awaiting cloudflared Registered tunnel connection';
}

function sleepSyncMs(ms) {
  if (ms <= 0) return;
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

// Repeat-safe OCI `cloudflared` sidecar deployment helper using `createContainerManager`.
// Honors `allowedEngines` policy, stages immutable 0600 per-revision secret copies so rollback
// never reads a broken in-place rotation, maps host UID on Podman via `keepId`, and runs a
// bounded readiness probe before discarding any prior working container backup.
export function deployCloudflareTunnelSidecar(cfg, {
  containerManager = null,
  engine = 'auto',
  allowedEngines = undefined,
  platform = process.platform,
  dryRun = false,
  replace = false,
  pull = 'missing',
  dedupeKey = null,
  revisionsDir = null,
  readinessProbe = null,
  readinessCheck = null,
  readinessTimeoutMs = 5_000,
  readinessPollIntervalMs = 250,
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
  const { secretFingerprint, entries } = readRequiredSecretFiles(plan.serviceSpec.mounts);
  const baseRevisionsParent = revisionsDir ? resolve(revisionsDir) : dirname(plan.serviceSpec.mounts[0].source);
  const scopedRevisionsDir = join(baseRevisionsParent, '.aperture-revisions', plan.containerName);
  const { revDir, stagedMounts } = stageImmutableSecretRevision({
    entries,
    secretFingerprint,
    revisionsDir: scopedRevisionsDir,
  });
  const effectiveDedupeKey = dedupeKey ? `${dedupeKey}:${secretFingerprint}` : null;
  const mgr = containerManager || createContainerManager({
    engine,
    ...(allowedEngines !== undefined ? { allowedEngines } : {}),
    platform,
  });
  const activeProbe = typeof readinessProbe === 'function'
    ? readinessProbe
    : (verifyRunning ? defaultTunnelReadinessProbe : null);
  const combinedReadiness = (ctx) => {
    const deadline = Date.now() + Math.max(0, Number(readinessTimeoutMs) || 0);
    const interval = Math.max(10, Number(readinessPollIntervalMs) || 250);
    let probePassed = typeof activeProbe !== 'function';
    let lastProbeReason = null;
    while (true) {
      if (verifyRunning) {
        const inspected = ctx.inspectContainer(ctx.name);
        if (!inspected || !inspected.running) {
          throw new Error(`Cloudflare Tunnel container "${ctx.name}" exited during startup readiness (status: ${inspected?.status || 'missing'})`);
        }
      }
      if (!probePassed) {
        const ok = activeProbe(ctx);
        if (ok === true) {
          probePassed = true;
        } else {
          lastProbeReason = typeof ok === 'string' ? ok : 'readiness probe returned not-ready';
        }
      }
      if (probePassed) break;
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`Cloudflare Tunnel container "${ctx.name}" failed readiness within ${readinessTimeoutMs}ms: ${lastProbeReason || 'timeout'}`);
      }
      sleepSyncMs(Math.min(interval, remaining));
    }
    if (typeof readinessCheck === 'function') {
      readinessCheck(ctx);
    }
  };
  // Preserve staged revisions on deployment failure so an active or restored container
  // never loses its bind-mount source; cleanup runs only after a successful deployment.
  const deployed = mgr.deployService({
    ...plan.serviceSpec,
    mounts: stagedMounts,
    configSalt: secretFingerprint,
    dedupeKey: effectiveDedupeKey,
    readinessCheck: combinedReadiness,
    replace,
    pull,
    stopTimeoutSec,
  });
  pruneOldSecretRevisions(scopedRevisionsDir, [secretFingerprint], 2);
  return {
    ...deployed,
    provider: 'cloudflare-tunnel',
    hostname: plan.hostname,
    orderedEndpoints: plan.orderedEndpoints,
    secretMode: plan.secretMode,
    secretFingerprint,
    secretRevisionDir: revDir,
  };
}
