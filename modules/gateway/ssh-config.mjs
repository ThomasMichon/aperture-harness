import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { assertValidName } from './protocol.mjs';

// Parallel SSH layer & multi-harness conflict resolver for Aperture Gateway.
//
// Each harness/fleet owns an isolated namespace fragment:
//   ~/.ssh/config.d/60-aperture-gw-<namespace>.conf
// Legacy/external SSH fragments (e.g. 50-*) are never overwritten. Qualified aliases
// (`agw.<namespace>.<machine>` and `agw.<namespace>.<machine>.admin`) remain permanently
// conflict-free across harnesses, while ambiguous short aliases, competing management
// ownership, gateway pathway divergence, and admin-key mismatches are detected explicitly.

export const MANAGED_HEADER_MARKER = '# managed-by: aperture-gateway';
const NAMESPACE_RE = /^[a-z0-9][a-z0-9-]{0,31}$/u;
const SSH_TOKEN_RE = /^[A-Za-z0-9._@-]{1,128}$/u;
// Reject %, quotes, shell metacharacters, and control chars (OpenSSH percent-expands % in ProxyCommand & IdentityFile).
const SAFE_PATH_WIN_RE = /^[^\r\n\0"';|`$&<>%]+$/u;
const SAFE_PATH_POSIX_RE = /^[^\r\n\0"';|`$&<>%\\]+$/u;
const FRAGMENT_PREFIX = '60-aperture-gw-';
const FRAGMENT_SUFFIX = '.conf';

export function assertValidNamespace(ns) {
  if (typeof ns !== 'string' || !NAMESPACE_RE.test(ns)) {
    throw new Error(`Invalid harness namespace "${ns}": expected lowercase alphanumeric/hyphen (1-32 chars)`);
  }
  return ns;
}

function assertSafeSshToken(value, label) {
  if (typeof value !== 'string' || !SSH_TOKEN_RE.test(value) || value.startsWith('-')) {
    throw new Error(`Unsafe SSH ${label}: "${value}"`);
  }
  return value;
}

const SAFE_FALLBACK_HOST_RE = /^[A-Za-z0-9._:-]{1,128}$/u;

function assertSafeFallbackHost(value) {
  if (typeof value !== 'string' || !SAFE_FALLBACK_HOST_RE.test(value) || value.startsWith('-')) {
    throw new Error(`Unsafe SSH directFallback.host: "${value}"`);
  }
  return value;
}

function assertSafePath(value, label) {
  if (typeof value !== 'string' || !value.trim()) {
    throw new Error(`Unsafe ${label} path: "${value}"`);
  }
  const trimmed = value.trim().replace(/[\\/]+$/u, '');
  if (!trimmed) throw new Error(`Unsafe ${label} path: "${value}"`);
  const re = process.platform === 'win32' ? SAFE_PATH_WIN_RE : SAFE_PATH_POSIX_RE;
  if (!re.test(trimmed)) {
    throw new Error(`Unsafe ${label} path (disallowed character such as % or quote): "${value}"`);
  }
  return trimmed;
}

function canonicalGatewaySignature(gw) {
  if (!gw || typeof gw !== 'object') return 'default';
  const endpoints = Array.isArray(gw.endpoints) ? [...gw.endpoints].map(String) : [];
  return JSON.stringify({
    endpoints,
    authScheme: String(gw.authScheme || 'bearer'),
    carrier: String(gw.carrier || 'direct-ws'),
  });
}

function sshGlobToRegex(pattern) {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/gu, '\\$&').replaceAll('*', '.*').replaceAll('?', '.');
  return new RegExp(`^${escaped}$`, 'iu');
}

function tokenizeSshHostLine(rest) {
  const tokens = [];
  const re = /"([^"]+)"|'([^']+)'|(\S+)/gu;
  let m;
  while ((m = re.exec(rest)) !== null) {
    tokens.push(m[1] ?? m[2] ?? m[3]);
  }
  return tokens;
}

function extractHostRulesFromSshConfig(text, sourceFile) {
  const rules = [];
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const m = /^Host(?:\s+|=)(.+)$/iu.exec(line);
    if (!m) continue;
    const positive = [];
    const negated = [];
    for (const token of tokenizeSshHostLine(m[1].trim())) {
      if (!token) continue;
      if (token.startsWith('!')) {
        const inner = token.slice(1);
        if (inner) negated.push({ pattern: inner, re: sshGlobToRegex(inner) });
      } else {
        if (token === '*') continue;
        positive.push({ pattern: token, re: sshGlobToRegex(token) });
      }
    }
    if (positive.length) rules.push({ positive, negated, sourceFile });
  }
  return rules;
}

// Scans ~/.ssh/config and non-Aperture files in ~/.ssh/config.d/ to build an external-host
// matcher (handling exact names, quoted tokens, wildcards like `box-*` / `agw.*`, and `!negations`).
export function scanExternalSshAliases(sshDir) {
  const rules = [];
  const exactMap = new Map();
  if (sshDir && existsSync(sshDir)) {
    const inspectFile = fullPath => {
      if (!existsSync(fullPath)) return;
      let text;
      try { text = readFileSync(fullPath, 'utf8'); } catch { return; }
      if (text.includes(MANAGED_HEADER_MARKER)) return;
      for (const rule of extractHostRulesFromSshConfig(text, fullPath)) {
        rules.push(rule);
        for (const p of rule.positive) {
          if (!p.pattern.includes('*') && !p.pattern.includes('?')) {
            const key = p.pattern.toLowerCase();
            if (!exactMap.has(key)) exactMap.set(key, { alias: p.pattern, sourceFile: fullPath });
          }
        }
      }
    };

    inspectFile(join(sshDir, 'config'));
    const configD = join(sshDir, 'config.d');
    if (existsSync(configD)) {
      for (const entry of readdirSync(configD, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
        if (!entry.isFile()) continue;
        inspectFile(join(configD, entry.name));
      }
    }
  }

  return {
    rules,
    exactMap,
    get size() { return exactMap.size + rules.filter(r => r.positive.some(p => p.pattern.includes('*') || p.pattern.includes('?'))).length; },
    has(alias) { return Boolean(this.match(alias)); },
    values() { return exactMap.values(); },
    match(alias) {
      if (typeof alias !== 'string' || !alias) return null;
      const lower = alias.toLowerCase();
      if (exactMap.has(lower)) return exactMap.get(lower);
      for (const rule of rules) {
        if (rule.negated.some(n => n.re.test(alias))) continue;
        const hit = rule.positive.find(p => p.re.test(alias));
        if (hit) return { alias: hit.pattern, sourceFile: rule.sourceFile, wildcard: hit.pattern.includes('*') || hit.pattern.includes('?') };
      }
      return null;
    },
  };
}

function normalizeExternalMatcher(input) {
  if (!input) return scanExternalSshAliases(null);
  if (typeof input.match === 'function') return input;
  if (input instanceof Map) {
    return {
      size: input.size,
      has: a => input.has(String(a).toLowerCase()),
      values: () => input.values(),
      match: a => input.get(String(a).toLowerCase()) || null,
    };
  }
  return scanExternalSshAliases(null);
}

export function validateHarnessManifest(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Harness fleet manifest must be a JSON object');
  }
  if (raw.schemaVersion !== 1) {
    throw new Error(`Unsupported harness manifest schemaVersion: ${raw.schemaVersion}`);
  }
  const harnessId = assertValidName(raw.harnessId, 'harnessId');
  const namespace = assertValidNamespace(raw.namespace);
  const gateway = raw.gateway && typeof raw.gateway === 'object' ? {
    endpoints: Array.isArray(raw.gateway.endpoints) ? raw.gateway.endpoints.map(String) : [],
    authScheme: typeof raw.gateway.authScheme === 'string' ? raw.gateway.authScheme : 'bearer',
    carrier: typeof raw.gateway.carrier === 'string' ? raw.gateway.carrier : 'direct-ws',
  } : { endpoints: [], authScheme: 'bearer', carrier: 'direct-ws' };

  if (!raw.machines || typeof raw.machines !== 'object' || Array.isArray(raw.machines)) {
    throw new Error(`Harness "${harnessId}" must declare a "machines" object`);
  }

  const machines = {};
  for (const [machineId, spec] of Object.entries(raw.machines)) {
    assertValidName(machineId, 'machineId');
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
      throw new Error(`Invalid machine spec "${machineId}" in harness "${harnessId}"`);
    }
    const user = assertSafeSshToken(spec.user, 'user');
    const adminUser = spec.adminUser ? assertSafeSshToken(spec.adminUser, 'adminUser') : user;
    const roles = Array.isArray(spec.roles) && spec.roles.length
      ? spec.roles.map(r => {
          if (r !== 'user' && r !== 'admin') throw new Error(`Unsupported SSH role "${r}" for ${machineId}`);
          return r;
        })
      : ['user'];
    const management = spec.management === 'owner' ? 'owner' : 'consumer';
    const hostFingerprint = typeof spec.hostFingerprint === 'string' && spec.hostFingerprint.trim()
      ? assertSafeSshToken(spec.hostFingerprint.trim(), 'hostFingerprint')
      : null;
    const identityFile = typeof spec.identityFile === 'string' && spec.identityFile.trim()
      ? assertSafePath(spec.identityFile.trim(), 'identityFile')
      : null;
    const shortAlias = spec.shortAlias !== false;
    const extraAliases = Array.isArray(spec.aliases)
      ? spec.aliases.map(a => assertSafeSshToken(a, 'alias'))
      : [];
    const trustedAdminKeys = {};
    if (spec.trustedAdminKeys && typeof spec.trustedAdminKeys === 'object') {
      for (const [kId, pem] of Object.entries(spec.trustedAdminKeys)) {
        assertValidName(kId, 'keyId');
        if (typeof pem !== 'string' || !pem.trim()) throw new Error(`Empty trustedAdminKeys PEM for ${kId}`);
        trustedAdminKeys[kId] = pem.trim();
      }
    }
    let directFallback = null;
    if (spec.directFallback !== undefined && spec.directFallback !== null) {
      if (typeof spec.directFallback !== 'object' || Array.isArray(spec.directFallback)) {
        throw new Error(`Invalid directFallback for "${machineId}": expected { host, port? }`);
      }
      const fbHost = assertSafeFallbackHost(String(spec.directFallback.host || '').trim());
      const fbPort = spec.directFallback.port === undefined ? 22 : Number(spec.directFallback.port);
      if (!Number.isSafeInteger(fbPort) || fbPort < 1 || fbPort > 65535) {
        throw new Error(`Invalid directFallback.port "${spec.directFallback.port}" for "${machineId}"`);
      }
      directFallback = { host: fbHost, port: fbPort };
    }
    machines[machineId] = {
      machineId,
      user,
      adminUser,
      roles: [...new Set(roles)],
      management,
      hostFingerprint,
      identityFile,
      shortAlias,
      extraAliases,
      trustedAdminKeys,
      directFallback,
      gateway: spec.gateway ? {
        endpoints: Array.isArray(spec.gateway.endpoints) ? spec.gateway.endpoints.map(String) : gateway.endpoints,
        authScheme: typeof spec.gateway.authScheme === 'string' ? spec.gateway.authScheme : gateway.authScheme,
        carrier: typeof spec.gateway.carrier === 'string' ? spec.gateway.carrier : gateway.carrier,
      } : gateway,
    };
  }

  return { schemaVersion: 1, harnessId, namespace, gateway, machines };
}

// Resolves multiple harness fleet manifests into a deterministic, conflict-checked plan.
//
// policy:
//   conflictPolicy: 'fail' (default) | 'namespace-only' | 'priority'
//   namespacePriority: ['work', 'home', ...] (used when conflictPolicy === 'priority')
//   machineOverrides: { [machineIdOrFingerprint]: { ownerNamespace?, preferredNamespace? } }
//   externalAliases: Map<lowerAlias, { alias, sourceFile }> (from scanExternalSshAliases)
function groupPhysicalMachines(manifests) {
  const allEntries = [];
  for (const m of manifests) {
    for (const spec of Object.values(m.machines)) {
      allEntries.push({ harnessId: m.harnessId, namespace: m.namespace, spec });
    }
  }
  const parent = allEntries.map((_, i) => i);
  const find = x => (parent[x] === x ? x : (parent[x] = find(parent[x])));
  const union = (a, b) => { const ra = find(a); const rb = find(b); if (ra !== rb) parent[rb] = ra; };

  const byKey = new Map();
  for (let i = 0; i < allEntries.length; i++) {
    const { spec } = allEntries[i];
    const keys = [`id:${spec.machineId.toLowerCase()}`];
    if (spec.hostFingerprint) keys.push(`fp:${spec.hostFingerprint}`);
    for (const k of keys) {
      if (byKey.has(k)) union(byKey.get(k), i);
      else byKey.set(k, i);
    }
  }

  const groups = new Map();
  for (let i = 0; i < allEntries.length; i++) {
    const root = find(i);
    if (!groups.has(root)) groups.set(root, []);
    groups.get(root).push(allEntries[i]);
  }
  return [...groups.values()];
}

function findMachineOverride(machineOverrides, entries) {
  for (const e of entries) {
    const spec = e.spec || e.block?.spec;
    const mId = spec?.machineId || e.machineId;
    const fp = spec?.hostFingerprint;
    if (fp && machineOverrides[fp]) return machineOverrides[fp];
    if (fp && machineOverrides[`fp:${fp}`]) return machineOverrides[`fp:${fp}`];
    if (mId && machineOverrides[mId]) return machineOverrides[mId];
    if (mId && machineOverrides[`id:${mId.toLowerCase()}`]) return machineOverrides[`id:${mId.toLowerCase()}`];
  }
  return null;
}

export function resolveHarnessFleets(rawManifests, policy = {}) {
  const conflictPolicy = policy.conflictPolicy || 'fail';
  if (!['fail', 'namespace-only', 'priority'].includes(conflictPolicy)) {
    throw new Error(`Unsupported conflictPolicy: ${conflictPolicy}`);
  }
  const namespacePriority = Array.isArray(policy.namespacePriority) ? policy.namespacePriority : [];
  const machineOverrides = policy.machineOverrides && typeof policy.machineOverrides === 'object'
    ? policy.machineOverrides
    : {};
  const externalMatcher = normalizeExternalMatcher(policy.externalAliases);

  const manifests = rawManifests.map(validateHarnessManifest);
  const conflicts = [];
  const warnings = [];
  const resolutions = [];

  const priorityRank = ns => {
    const idx = namespacePriority.indexOf(ns);
    return idx === -1 ? Number.MAX_SAFE_INTEGER : idx;
  };
  const strictPriorityWinner = list => {
    if (list.length < 2) return list[0] || null;
    const sorted = [...list].sort((a, b) => priorityRank(a.namespace) - priorityRank(b.namespace));
    return priorityRank(sorted[0].namespace) < priorityRank(sorted[1].namespace) ? sorted[0] : null;
  };

  // 1. Detect duplicate namespace claims across distinct harness repos.
  const byNamespace = new Map();
  for (const m of manifests) {
    if (byNamespace.has(m.namespace)) {
      conflicts.push({
        kind: 'namespace-collision',
        blocking: true,
        namespace: m.namespace,
        harnesses: [byNamespace.get(m.namespace).harnessId, m.harnessId],
        resolutionHint: `Assign distinct "namespace" values to each harness manifest (currently both claim "${m.namespace}").`,
      });
    } else {
      byNamespace.set(m.namespace, m);
    }
  }

  // 2. Check cross-harness conflicts grouped across BOTH hostFingerprint and machineId.
  for (const entries of groupPhysicalMachines(manifests)) {
    if (entries.length < 2) continue;
    const sampleId = entries[0].spec.machineId;
    const fp = entries.find(e => e.spec.hostFingerprint)?.spec.hostFingerprint || null;
    const physKey = fp ? `fp:${fp}` : `id:${sampleId.toLowerCase()}`;
    const override = findMachineOverride(machineOverrides, entries);

    // 2a. Management ownership conflict
    const owners = entries.filter(e => e.spec.management === 'owner');
    if (owners.length > 1) {
      let winner = null;
      if (override?.ownerNamespace && owners.some(o => o.namespace === override.ownerNamespace)) {
        winner = override.ownerNamespace;
      } else if (conflictPolicy === 'priority') {
        winner = strictPriorityWinner(owners)?.namespace || null;
      }
      if (winner) {
        resolutions.push({
          kind: 'management-owner-resolved',
          machine: sampleId,
          physicalKey: physKey,
          ownerNamespace: winner,
          demotedNamespaces: owners.filter(o => o.namespace !== winner).map(o => o.namespace),
        });
      } else {
        conflicts.push({
          kind: 'management-owner-conflict',
          blocking: true,
          machine: sampleId,
          physicalKey: physKey,
          harnesses: owners.map(o => ({ harnessId: o.harnessId, namespace: o.namespace })),
          resolutionHint: `Set "management": "consumer" in all but one harness, or set machineOverrides["${sampleId}"].ownerNamespace in local policy.`,
        });
      }
    }

    // 2b. Trusted admin public key conflict
    const keyMap = new Map();
    for (const e of entries) {
      for (const [kId, pem] of Object.entries(e.spec.trustedAdminKeys)) {
        if (!keyMap.has(kId)) keyMap.set(kId, []);
        keyMap.get(kId).push({ namespace: e.namespace, harnessId: e.harnessId, pem });
      }
    }
    for (const [kId, keyEntries] of keyMap.entries()) {
      if (new Set(keyEntries.map(k => k.pem)).size > 1) {
        conflicts.push({
          kind: 'admin-key-conflict',
          blocking: true,
          machine: sampleId,
          keyId: kId,
          harnesses: keyEntries.map(k => ({ harnessId: k.harnessId, namespace: k.namespace })),
          resolutionHint: `Use namespace-specific keyIds (e.g. "${keyEntries[0].namespace}-${kId}") or reconcile the trusted public key.`,
        });
      }
    }

    // 2c. Gateway pathway divergence (require strict resolution under priority!)
    const sigs = new Set(entries.map(e => `${canonicalGatewaySignature(e.spec.gateway)}|${e.spec.user}|${e.spec.adminUser}`));
    if (sigs.size > 1) {
      const validOverride = Boolean(override?.preferredNamespace && entries.some(e => e.namespace === override.preferredNamespace));
      const strictPrio = conflictPolicy === 'priority' && Boolean(strictPriorityWinner(entries));
      const resolved = conflictPolicy === 'namespace-only' || validOverride || strictPrio;
      const item = {
        kind: 'gateway-pathway-conflict',
        blocking: !resolved,
        machine: sampleId,
        physicalKey: physKey,
        pathways: entries.map(e => ({
          harnessId: e.harnessId,
          namespace: e.namespace,
          user: e.spec.user,
          gateway: e.spec.gateway,
        })),
        resolutionHint: `Both harnesses remain reachable via qualified aliases (${entries.map(e => `agw.${e.namespace}.${e.spec.machineId}`).join(', ')}). Use conflictPolicy "namespace-only", a strict namespacePriority, or machineOverrides["${sampleId}"].preferredNamespace.`,
      };
      if (resolved) warnings.push(item);
      else conflicts.push(item);
    }
  }

  // 3. Pass 1: Reserve ALL qualified aliases globally so no harness can hijack another's qualified alias!
  const reservedQualified = new Map();
  const perNamespaceBlocks = new Map();

  for (const m of manifests) {
    const blocks = [];
    for (const spec of Object.values(m.machines)) {
      for (const role of spec.roles) {
        const suffix = role === 'admin' ? '.admin' : '';
        const qualifiedAlias = `agw.${m.namespace}.${spec.machineId}${suffix}`;
        const lowerQ = qualifiedAlias.toLowerCase();
        const block = {
          harnessId: m.harnessId,
          namespace: m.namespace,
          machineId: spec.machineId,
          role,
          user: role === 'admin' ? spec.adminUser : spec.user,
          qualifiedAlias,
          acceptedAliases: [qualifiedAlias],
          spec,
        };
        if (reservedQualified.has(lowerQ)) {
          const prev = reservedQualified.get(lowerQ);
          conflicts.push({
            kind: 'alias-collision',
            blocking: true,
            alias: qualifiedAlias,
            harnesses: [
              { harnessId: prev.harnessId, namespace: prev.namespace, machineId: prev.machineId, qualifiedAlias: prev.qualifiedAlias },
              { harnessId: m.harnessId, namespace: m.namespace, machineId: spec.machineId, qualifiedAlias },
            ],
            resolutionHint: `Duplicate qualified alias "${qualifiedAlias}" (check case-insensitive machineId or ".admin" suffix collisions).`,
          });
        } else {
          reservedQualified.set(lowerQ, block);
        }

        const qExt = externalMatcher.match(qualifiedAlias);
        if (qExt) {
          conflicts.push({
            kind: 'external-alias-collision',
            blocking: true,
            alias: qualifiedAlias,
            namespace: m.namespace,
            externalSource: qExt.sourceFile,
            matchedPattern: qExt.alias,
            resolutionHint: `Remove or narrow conflicting Host "${qExt.alias}" in ${qExt.sourceFile}.`,
          });
        }
        blocks.push(block);
      }
    }
    perNamespaceBlocks.set(m.namespace, blocks);
  }

  // 4. Pass 2: Collect short/extra alias claims and check against reservedQualified + externalMatcher + cross-harness collisions.
  const sharedClaims = new Map();
  for (const blocks of perNamespaceBlocks.values()) {
    for (const block of blocks) {
      const { spec, role, qualifiedAlias } = block;
      const suffix = role === 'admin' ? '.admin' : '';
      const candidateAliases = [];
      if (spec.shortAlias) candidateAliases.push(`agw.${spec.machineId}${suffix}`);
      if (role === 'user') candidateAliases.push(...spec.extraAliases);
      else candidateAliases.push(...spec.extraAliases.map(a => `${a}.admin`));

      for (const alias of [...new Set(candidateAliases)]) {
        const key = alias.toLowerCase();
        if (key === qualifiedAlias.toLowerCase()) continue;
        if (reservedQualified.has(key)) {
          const owner = reservedQualified.get(key);
          const item = {
            kind: 'alias-collision',
            blocking: conflictPolicy !== 'namespace-only',
            alias,
            harnesses: [
              { harnessId: owner.harnessId, namespace: owner.namespace, machineId: owner.machineId, qualifiedAlias: owner.qualifiedAlias },
              { harnessId: block.harnessId, namespace: block.namespace, machineId: block.machineId, qualifiedAlias },
            ],
            resolutionHint: `Alias "${alias}" collides with reserved qualified alias "${owner.qualifiedAlias}".`,
          };
          if (conflictPolicy === 'namespace-only') {
            warnings.push(item);
            resolutions.push({ kind: 'dropped-reserved-alias-claim', alias, reservedBy: owner.qualifiedAlias });
          } else {
            conflicts.push(item);
          }
          continue;
        }
        if (!sharedClaims.has(key)) sharedClaims.set(key, []);
        sharedClaims.get(key).push({ alias, block, namespace: block.namespace, harnessId: block.harnessId, machineId: block.machineId, role });
      }
    }
  }

  for (const [lowerAlias, claims] of sharedClaims.entries()) {
    const baseLower = lowerAlias.endsWith('.admin') ? lowerAlias.slice(0, -'.admin'.length) : null;
    const ext = externalMatcher.match(claims[0].alias) || (baseLower ? externalMatcher.match(claims[0].alias.slice(0, -'.admin'.length)) : null);
    if (ext) {
      const info = {
        kind: 'external-alias-collision',
        blocking: conflictPolicy === 'fail',
        alias: claims[0].alias,
        matchedPattern: ext.alias,
        harnesses: claims.map(c => ({ harnessId: c.harnessId, namespace: c.namespace, machineId: c.machineId })),
        externalSource: ext.sourceFile,
        resolutionHint: `Alias "${claims[0].alias}" matches "${ext.alias}" in ${ext.sourceFile}. Use conflictPolicy "namespace-only" to keep qualified agw.<ns>.<machine> aliases cleanly parallel.`,
      };
      if (conflictPolicy === 'fail') conflicts.push(info);
      else {
        warnings.push(info);
        resolutions.push({ kind: 'dropped-external-colliding-alias', alias: claims[0].alias, externalSource: ext.sourceFile });
      }
      continue;
    }

    if (claims.length === 1) {
      claims[0].block.acceptedAliases.push(claims[0].alias);
      continue;
    }

    const override = findMachineOverride(machineOverrides, claims);
    if (conflictPolicy === 'namespace-only') {
      resolutions.push({
        kind: 'dropped-ambiguous-short-alias',
        alias: claims[0].alias,
        keptQualified: claims.map(c => c.block.qualifiedAlias),
      });
      continue;
    }
    if (conflictPolicy === 'priority' || override?.preferredNamespace) {
      let winner = null;
      if (override?.preferredNamespace) {
        winner = claims.find(c => c.namespace === override.preferredNamespace) || null;
      }
      if (!winner && conflictPolicy === 'priority') {
        winner = strictPriorityWinner(claims);
      }
      if (winner) {
        winner.block.acceptedAliases.push(winner.alias);
        resolutions.push({
          kind: 'alias-priority-resolved',
          alias: winner.alias,
          winnerNamespace: winner.namespace,
          otherQualified: claims.filter(c => c !== winner).map(c => c.block.qualifiedAlias),
        });
        continue;
      }
    }

    conflicts.push({
      kind: 'alias-collision',
      blocking: true,
      alias: claims[0].alias,
      harnesses: claims.map(c => ({
        harnessId: c.harnessId,
        namespace: c.namespace,
        machineId: c.machineId,
        qualifiedAlias: c.block.qualifiedAlias,
      })),
      resolutionHint: `Use conflictPolicy "namespace-only" (drops "${claims[0].alias}", keeps qualified aliases parallel), or set namespacePriority / machineOverrides["${claims[0].machineId}"].preferredNamespace.`,
    });
  }

  return {
    ok: conflicts.filter(c => c.blocking).length === 0,
    conflictPolicy,
    namespaces: manifests.map(m => ({ harnessId: m.harnessId, namespace: m.namespace, machineCount: Object.keys(m.machines).length })),
    perNamespaceBlocks,
    conflicts,
    warnings,
    resolutions,
  };
}

export function renderNamespaceSshFragment({
  harnessId,
  namespace,
  blocks,
  gatewayStubPath,
  grantCacheDir = null,
}) {
  const safeStub = assertSafePath(gatewayStubPath, 'gatewayStubPath');
  const safeGrantCache = grantCacheDir ? assertSafePath(grantCacheDir, 'grantCacheDir') : null;
  const lines = [
    MANAGED_HEADER_MARKER,
    `# harness: ${harnessId}`,
    `# namespace: ${namespace}`,
    '# Parallel SSH layer managed by Aperture Gateway (zero static ports, version-blind stub).',
    '# Do not edit by hand; re-run `gateway ssh-config --apply`.',
    '',
  ];

  for (const b of blocks) {
    const proxyArgs = [
      `"${safeStub}"`,
      'proxy-ssh',
      '--namespace', namespace,
      '--machine', b.machineId,
      '--role', b.role,
    ];
    if (b.role === 'admin' && safeGrantCache) {
      proxyArgs.push('--grant-cache', `"${safeGrantCache}"`);
    }
    if (b.role === 'user' && b.spec.directFallback) {
      proxyArgs.push('--fallback-host', b.spec.directFallback.host);
      if (b.spec.directFallback.port !== 22) {
        proxyArgs.push('--fallback-port', String(b.spec.directFallback.port));
      }
    }
    lines.push(`Host ${b.acceptedAliases.join(' ')}`);
    const hostSuffix = b.role === 'admin' ? `.admin.aperture-gw.${namespace}.invalid` : `.aperture-gw.${namespace}.invalid`;
    lines.push(`    HostName ${b.machineId}${hostSuffix}`);
    lines.push(`    User ${b.user}`);
    lines.push(`    ProxyCommand ${proxyArgs.join(' ')}`);
    lines.push('    IdentitiesOnly yes');
    if (b.spec.identityFile) lines.push(`    IdentityFile "${b.spec.identityFile}"`);
    lines.push('    ServerAliveInterval 30');
    lines.push('    ServerAliveCountMax 3');
    lines.push('');
  }
  return `${lines.join('\n')}`;
}

function resolveCurrentWindowsUserSid(sysRoot, cleanEnv) {
  const whoami = join(sysRoot, 'System32', 'whoami.exe');
  if (!existsSync(whoami)) return null;
  const r = spawnSync(whoami, ['/user', '/fo', 'csv', '/nh'], {
    env: cleanEnv,
    windowsHide: true,
    shell: false,
    encoding: 'utf8',
    timeout: 5_000,
  });
  if (r.error || r.status !== 0) return null;
  const m = /"(S-1-[0-9-]+)"/u.exec(r.stdout || '');
  return m ? m[1] : null;
}

function hardenWindowsSshFileAcl(filePath) {
  if (process.platform !== 'win32') return;
  const sysRoot = process.env.SYSTEMROOT || process.env.WINDIR || 'C:\\Windows';
  const icacls = join(sysRoot, 'System32', 'icacls.exe');
  if (!existsSync(icacls)) {
    throw new Error(`Windows ACL hardening requires ${icacls}`);
  }
  const cleanEnv = { SYSTEMROOT: sysRoot, WINDIR: sysRoot, PATH: join(sysRoot, 'System32') };
  // Prefer the current process token's exact SID (immune to runas /env USERDOMAIN mismatches and locale).
  const userSid = resolveCurrentWindowsUserSid(sysRoot, cleanEnv);
  const candidates = [];
  if (userSid) {
    candidates.push(`*${userSid}`);
  } else {
    let user = '';
    try { user = userInfo().username || ''; } catch {}
    if (!user) user = process.env.USERNAME || '';
    if (!user || /[\r\n\0:]/u.test(user)) {
      throw new Error('Unable to resolve current Windows user SID or username for SSH config ACL hardening');
    }
    candidates.push(user);
  }
  // Strip inherited ACEs and OWNER RIGHTS (S-1-3-4), granting strict owner + SYSTEM + Administrators access.
  // Locale-independent well-known SIDs: *S-1-5-18 (SYSTEM), *S-1-5-32-544 (Administrators).
  let lastErr = null;
  for (const principal of candidates) {
    const r = spawnSync(icacls, [
      filePath, '/inheritance:r', '/grant:r', `${principal}:(F)`, '*S-1-5-18:(F)', '*S-1-5-32-544:(F)',
    ], {
      env: cleanEnv,
      windowsHide: true,
      shell: false,
      encoding: 'utf8',
      timeout: 10_000,
    });
    if (!r.error && r.status === 0) return;
    lastErr = r.error ? r.error.message : `icacls exited ${r.status}: ${(r.stderr || r.stdout || '').trim()}`;
  }
  throw new Error(`Failed to harden Windows SSH config ACL on ${filePath}: ${lastErr}`);
}

function atomicWriteText(targetPath, text) {
  mkdirSync(dirname(targetPath), { recursive: true, mode: 0o700 });
  const tmp = `${targetPath}.tmp.${process.pid}`;
  try {
    writeFileSync(tmp, text, { encoding: 'utf8', mode: 0o600 });
    hardenWindowsSshFileAcl(tmp);
    renameSync(tmp, targetPath);
  } catch (err) {
    try { rmSync(tmp, { force: true }); } catch {}
    throw err;
  }
}

// Checks whether a top-level Include directive (before any Host/Match block) already covers
// `~/.ssh/config.d/60-aperture-gw-*.conf`.
function hasTopLevelApertureInclude(sshConfigText) {
  const coveringGlobs = new Set([
    'config.d/*',
    'config.d/*.conf',
    'config.d/60-aperture-gw-*.conf',
    '~/.ssh/config.d/*',
    '~/.ssh/config.d/*.conf',
    '~/.ssh/config.d/60-aperture-gw-*.conf',
  ]);
  for (const rawLine of sshConfigText.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (/^(?:Host|Match)(?:\s+|=)/iu.test(line)) break;
    const m = /^Include(?:\s+|=)(.+)$/iu.exec(line);
    if (!m) continue;
    for (const tok of tokenizeSshHostLine(m[1].trim())) {
      if (coveringGlobs.has(tok.replaceAll('\\', '/'))) return true;
    }
  }
  return false;
}

export function emitSshConfigFragments({
  manifests,
  sshDir = join(homedir(), '.ssh'),
  gatewayStubPath,
  grantCacheDir = null,
  policy = {},
  apply = false,
  ensureInclude = false,
  pruneRemovedNamespaces = false,
}) {
  const resolvedSshDir = resolve(sshDir);
  const externalAliases = scanExternalSshAliases(resolvedSshDir);
  const plan = resolveHarnessFleets(manifests, { ...policy, externalAliases });

  const configD = join(resolvedSshDir, 'config.d');
  const plannedFiles = {};
  const nsByName = new Map(plan.namespaces.map(n => [n.namespace, n]));

  for (const [ns, blocks] of plan.perNamespaceBlocks.entries()) {
    const filePath = join(configD, `${FRAGMENT_PREFIX}${ns}${FRAGMENT_SUFFIX}`);
    const content = renderNamespaceSshFragment({
      harnessId: nsByName.get(ns).harnessId,
      namespace: ns,
      blocks,
      gatewayStubPath,
      grantCacheDir,
    });
    plannedFiles[ns] = { path: filePath, content, hostBlocks: blocks.length };
  }

  const written = [];
  const pruned = [];
  let includeAdded = false;
  const mainCfg = join(resolvedSshDir, 'config');
  const existingMain = existsSync(mainCfg) ? readFileSync(mainCfg, 'utf8') : '';
  let includeMissing = Boolean(ensureInclude && !hasTopLevelApertureInclude(existingMain));

  if (apply) {
    if (!plan.ok) {
      const err = new Error(`Refusing to write SSH config: ${plan.conflicts.length} blocking multi-harness conflict(s) detected`);
      err.conflicts = plan.conflicts;
      throw err;
    }
    mkdirSync(configD, { recursive: true, mode: 0o700 });
    const activeNames = new Set();
    for (const [ns, f] of Object.entries(plannedFiles)) {
      atomicWriteText(f.path, f.content);
      activeNames.add(`${FRAGMENT_PREFIX}${ns}${FRAGMENT_SUFFIX}`);
      written.push(f.path);
    }
    if (pruneRemovedNamespaces && existsSync(configD)) {
      for (const entry of readdirSync(configD, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        if (!entry.name.startsWith(FRAGMENT_PREFIX) || !entry.name.endsWith(FRAGMENT_SUFFIX)) continue;
        if (activeNames.has(entry.name)) continue;
        const full = join(configD, entry.name);
        try {
          if (readFileSync(full, 'utf8').includes(MANAGED_HEADER_MARKER)) {
            rmSync(full, { force: true });
            pruned.push(full);
          }
        } catch { /* Leave untouched if unreadable. */ }
      }
    }
    if (ensureInclude && includeMissing) {
      // Scoped Include pulls ONLY Aperture-managed fragments without reordering unrelated config.d files.
      const includeLine = 'Include ~/.ssh/config.d/60-aperture-gw-*.conf';
      atomicWriteText(mainCfg, `${includeLine}\n\n${existingMain}`);
      includeAdded = true;
      includeMissing = false;
    }
  }

  return {
    ok: plan.ok,
    applied: apply,
    sshDir: resolvedSshDir,
    conflictPolicy: plan.conflictPolicy,
    namespaces: plan.namespaces,
    conflicts: plan.conflicts,
    warnings: plan.warnings,
    resolutions: plan.resolutions,
    plannedFiles: Object.fromEntries(Object.entries(plannedFiles).map(([ns, f]) => [
      ns,
      { path: f.path, hostBlocks: f.hostBlocks, contentSha256: createHash('sha256').update(f.content).digest('hex') },
    ])),
    written,
    pruned,
    includeAdded,
    includeMissing,
    externalAliasCount: externalAliases.size,
  };
}
