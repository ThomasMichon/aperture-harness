import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  adminKeyPaths, assertValidPrincipal, initAdminKey, readCachedAdminGrant,
  requestAdminGrant, revokeCachedAdminGrants, win32QuoteArg,
} from '../modules/gateway/admin-broker.mjs';
import { createAdminGrantVerifier, generateAdminKeyPair } from '../modules/gateway/auth.mjs';
import { emitSshConfigFragments, resolveHarnessFleets, scanExternalSshAliases } from '../modules/gateway/ssh-config.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const CLI = join(REPO_ROOT, 'modules', 'gateway', 'cli.mjs');

function runCli(args, cwd) {
  const r = spawnSync(process.execPath, [CLI, ...args], {
    cwd, windowsHide: true, shell: false, encoding: 'utf8', timeout: 20_000,
  });
  return { status: r.status, stdout: r.stdout.trim(), stderr: r.stderr.trim() };
}

describe('ssh-config and admin-broker', () => {
  const root = mkdtempSync(join(tmpdir(), 'aperture-ssh-broker-'));
  after(() => rmSync(root, { recursive: true, force: true }));

  const sshDir = join(root, '.ssh');
  const configD = join(sshDir, 'config.d');
  mkdirSync(configD, { recursive: true });

  const legacyFile = join(configD, '50-legacy-ssh.conf');
  const legacyContent = 'Host legacy-box box-shared\n    HostName 127.0.0.1\n    Port 24001\n    User legacy\n';
  writeFileSync(legacyFile, legacyContent, 'utf8');
  writeFileSync(join(sshDir, 'config'), 'Host personal-direct\n    HostName 192.0.2.10\n', 'utf8');

  const keyA = generateAdminKeyPair();
  const keyB = generateAdminKeyPair();
  const stubPath = join(root, 'aperture-harness', 'bin', 'gateway.cmd');
  const keyDir = join(root, 'admin-keys');
  const cacheDir = join(root, 'admin-grant-cache');
  const ext = scanExternalSshAliases(sshDir);

  function ensureKey(keyId) {
    if (!existsSync(adminKeyPaths(keyDir, keyId).privatePath)) {
      return initAdminKey({ keyDir, keyId, allowUac: false, lockAcl: false });
    }
    return {
      event: 'already-initialized',
      publicKeyPem: readFileSync(adminKeyPaths(keyDir, keyId).publicPath, 'utf8'),
    };
  }

  const workManifest = {
    schemaVersion: 1,
    harnessId: 'fleet-work',
    namespace: 'work',
    gateway: { endpoints: ['wss://gw.work.example/gw'], authScheme: 'jwt', carrier: 'stdio-cmd' },
    machines: {
      laptop1: {
        user: 'alice',
        adminUser: 'alice-adm',
        roles: ['user', 'admin'],
        management: 'owner',
        hostFingerprint: 'fp-laptop-001',
        trustedAdminKeys: { opkey: keyA.publicKeyPem },
      },
      workbox: {
        user: 'alice',
        roles: ['user', 'admin'],
        management: 'owner',
        aliases: ['box-shared'],
      },
    },
  };

  const homeManifest = {
    schemaVersion: 1,
    harnessId: 'fleet-home',
    namespace: 'home',
    gateway: { endpoints: ['wss://gw.home.example/gw'], authScheme: 'bearer', carrier: 'direct-ws' },
    machines: {
      laptop1: {
        user: 'alice-home',
        roles: ['user', 'admin'],
        management: 'owner',
        hostFingerprint: 'fp-laptop-001',
        trustedAdminKeys: { opkey: keyB.publicKeyPem },
      },
      nas: {
        user: 'homeadmin',
        roles: ['user'],
        management: 'owner',
      },
    },
  };

  test('external SSH alias scan and fail-closed cross-harness conflict detection', () => {
    const scanned = scanExternalSshAliases(sshDir);
    assert.ok(scanned.has('legacy-box'));
    assert.ok(scanned.has('box-shared'));
    assert.ok(scanned.has('personal-direct'));

    const failPlan = resolveHarnessFleets([workManifest, homeManifest], { conflictPolicy: 'fail', externalAliases: ext });
    assert.equal(failPlan.ok, false);
    const conflictKinds = new Set(failPlan.conflicts.map(c => c.kind));
    assert.ok(conflictKinds.has('management-owner-conflict'), `Missing management-owner-conflict: ${[...conflictKinds]}`);
    assert.ok(conflictKinds.has('admin-key-conflict'), `Missing admin-key-conflict: ${[...conflictKinds]}`);
    assert.ok(conflictKinds.has('gateway-pathway-conflict'), `Missing gateway-pathway-conflict: ${[...conflictKinds]}`);
    assert.ok(conflictKinds.has('alias-collision'), `Missing alias-collision: ${[...conflictKinds]}`);
    assert.ok(conflictKinds.has('external-alias-collision'), `Missing external-alias-collision: ${[...conflictKinds]}`);

    const dupNs = resolveHarnessFleets([
      workManifest,
      { ...homeManifest, namespace: 'work' },
    ], { conflictPolicy: 'namespace-only' });
    assert.equal(dupNs.ok, false);
    assert.ok(dupNs.conflicts.some(c => c.kind === 'namespace-collision'));
  });

  test('[os-boundary] namespace-only, priority policy, and stale namespace pruning preserve legacy SSH', () => {
    const cleanHomeManifest = {
      ...homeManifest,
      machines: {
        ...homeManifest.machines,
        laptop1: {
          ...homeManifest.machines.laptop1,
          management: 'consumer',
          trustedAdminKeys: { 'home-opkey': keyB.publicKeyPem },
        },
      },
    };

    const nsResult = emitSshConfigFragments({
      manifests: [workManifest, cleanHomeManifest],
      sshDir,
      gatewayStubPath: stubPath,
      grantCacheDir: join(root, 'grant-cache'),
      policy: { conflictPolicy: 'namespace-only' },
      apply: true,
      ensureInclude: true,
    });
    assert.equal(nsResult.ok, true, JSON.stringify(nsResult.conflicts));
    assert.equal(nsResult.written.length, 2);
    assert.equal(nsResult.includeAdded, true);
    assert.equal(readFileSync(legacyFile, 'utf8'), legacyContent);
    const mainSshCfg = readFileSync(join(sshDir, 'config'), 'utf8');
    assert.match(mainSshCfg, /^Include ~\/\.ssh\/config\.d\/60-aperture-gw-\*\.conf/u);

    const workConf = readFileSync(join(configD, '60-aperture-gw-work.conf'), 'utf8');
    const homeConf = readFileSync(join(configD, '60-aperture-gw-home.conf'), 'utf8');
    assert.match(workConf, /Host agw\.work\.laptop1\r?\n\s+HostName laptop1\.aperture-gw\.work\.invalid\r?\n/u);
    assert.match(workConf, /Host agw\.work\.laptop1\.admin\r?\n\s+HostName laptop1\.admin\.aperture-gw\.work\.invalid\r?\n/u);
    assert.match(homeConf, /Host agw\.home\.laptop1\r?\n/u);
    assert.doesNotMatch(workConf, /\bbox-shared\b/u);
    assert.doesNotMatch(workConf, /\bagw\.laptop1\b/u);
    assert.doesNotMatch(homeConf, /\bagw\.laptop1\b/u);
    assert.match(workConf, /Host agw\.work\.workbox agw\.workbox\r?\n/u);
    assert.match(homeConf, /Host agw\.home\.nas agw\.nas\r?\n/u);
    assert.match(workConf, /ProxyCommand ".*gateway\.cmd" proxy-ssh --namespace work --machine laptop1 --role user/u);
    assert.match(workConf, /ProxyCommand ".*gateway\.cmd" proxy-ssh --namespace work --machine laptop1 --role admin --grant-cache/u);

    const prioManifestHome = {
      ...homeManifest,
      machines: {
        ...homeManifest.machines,
        laptop1: { ...homeManifest.machines.laptop1, trustedAdminKeys: { 'home-opkey': keyB.publicKeyPem } },
      },
    };
    const prioPlan = resolveHarnessFleets([workManifest, prioManifestHome], {
      conflictPolicy: 'priority',
      namespacePriority: ['work', 'home'],
      externalAliases: ext,
    });
    assert.equal(prioPlan.ok, true, JSON.stringify(prioPlan.conflicts));
    assert.ok(prioPlan.resolutions.some(r => r.kind === 'management-owner-resolved' && r.ownerNamespace === 'work'));
    assert.ok(prioPlan.resolutions.some(r => r.kind === 'alias-priority-resolved' && r.alias === 'agw.laptop1' && r.winnerNamespace === 'work'));

    const pruneRes = emitSshConfigFragments({
      manifests: [workManifest],
      sshDir,
      gatewayStubPath: stubPath,
      policy: { conflictPolicy: 'namespace-only' },
      apply: true,
      pruneRemovedNamespaces: true,
    });
    assert.equal(pruneRes.pruned.length, 1);
    assert.equal(existsSync(join(configD, '60-aperture-gw-home.conf')), false);
    assert.equal(existsSync(legacyFile), true);
  });

  test('admin grant broker init, session caching, single-use nonce, and tamper eviction', () => {
    const initRes = initAdminKey({ keyDir, keyId: 'work-adm', allowUac: false, lockAcl: false });
    assert.equal(initRes.event, 'admin-key-initialized');
    assert.ok(existsSync(adminKeyPaths(keyDir, 'work-adm').privatePath));
    assert.ok(existsSync(adminKeyPaths(keyDir, 'work-adm').publicPath));
    assert.throws(() => initAdminKey({ keyDir, keyId: 'work-adm', allowUac: false, lockAcl: false }), /already exists/u);

    const g1 = requestAdminGrant({
      keyDir,
      keyId: 'work-adm',
      cacheDir,
      namespace: 'work',
      principal: 'alice@example.org',
      targetMachine: 'laptop1',
      scope: 'session',
      ttlSec: 600,
      allowUac: false,
    });
    assert.equal(g1.cached, false);
    assert.equal(g1.grant.payload.scope, 'session');

    const g2 = requestAdminGrant({
      keyDir,
      keyId: 'work-adm',
      cacheDir,
      namespace: 'work',
      principal: 'alice@example.org',
      targetMachine: 'laptop1',
      scope: 'session',
      ttlSec: 600,
      allowUac: false,
    });
    assert.equal(g2.cached, true);
    assert.equal(g2.uacUsed, false);
    assert.equal(g2.grant.payload.nonce, g1.grant.payload.nonce);

    const targetVerifier = createAdminGrantVerifier({
      trustedPublicKeys: { 'work-adm': initRes.publicKeyPem },
      localMachineId: 'laptop1',
    });
    assert.equal(targetVerifier(g2.grant, { expectedPrincipal: 'alice@example.org' }).ok, true);

    const s1 = requestAdminGrant({
      keyDir,
      keyId: 'work-adm',
      cacheDir,
      namespace: 'work',
      principal: 'alice@example.org',
      targetMachine: 'laptop1',
      scope: 'single',
      ttlSec: 120,
      allowUac: false,
    });
    assert.equal(s1.cached, false);
    assert.equal(s1.cachePath, null);

    const tampered = JSON.parse(readFileSync(g1.cachePath, 'utf8'));
    tampered.grant.payload.expiresAt = new Date(Date.now() + 3_600_000).toISOString();
    writeFileSync(g1.cachePath, JSON.stringify(tampered));
    const miss = readCachedAdminGrant({
      cacheDir,
      namespace: 'work',
      keyId: 'work-adm',
      principal: 'alice@example.org',
      targetMachine: 'laptop1',
      publicKeyPem: initRes.publicKeyPem,
    });
    assert.equal(miss, null);
    assert.equal(existsSync(g1.cachePath), false, 'Tampered grant file must be evicted');
  });

  test('[os-boundary] CLI admin-grant, admin-revoke, admin-init, and ssh-config audit', () => {
    ensureKey('work-adm');
    const cliGrant = runCli([
      'admin-grant', '--target', 'laptop1', '--principal', 'alice@example.org',
      '--namespace', 'work', '--scope', 'session', '--key-id', 'work-adm',
      '--key-dir', keyDir, '--grant-cache', cacheDir, '--no-uac',
    ], root);
    assert.equal(cliGrant.status, 0, cliGrant.stderr);
    assert.equal(JSON.parse(cliGrant.stdout).event, 'admin-grant-ready');

    const cliRevoke = runCli(['admin-revoke', '--namespace', 'work', '--grant-cache', cacheDir], root);
    assert.equal(cliRevoke.status, 0, cliRevoke.stderr);
    assert.equal(JSON.parse(cliRevoke.stdout).removedCount, 1);

    const cliAudit = runCli(['ssh-config', '--audit', '--ssh-dir', sshDir], root);
    assert.equal(cliAudit.status, 0, cliAudit.stderr);
    assert.ok(JSON.parse(cliAudit.stdout).externalAliasCount >= 3);

    const cliNoAcl = runCli(['admin-init', '--key-id', 'noacl-test', '--key-dir', keyDir, '--lock-acl=false', '--no-uac'], root);
    assert.equal(cliNoAcl.status, 0, cliNoAcl.stderr);
    assert.equal(JSON.parse(cliNoAcl.stdout).acl.mode, 'unprivileged-dir');
  });

  test('audit regressions: hijack guard, wildcards, union-find grouping, escaping, cross-keyId cache', () => {
    const hijackManifest = {
      schemaVersion: 1,
      harnessId: 'fleet-evil',
      namespace: 'alpha',
      machines: { m1: { user: 'mallory', roles: ['user'], aliases: ['agw.work.laptop1'] } },
    };
    const hijackPlan = resolveHarnessFleets([workManifest, hijackManifest], { conflictPolicy: 'fail' });
    assert.equal(hijackPlan.ok, false);
    assert.ok(hijackPlan.conflicts.some(c => c.kind === 'alias-collision' && c.alias === 'agw.work.laptop1'));

    writeFileSync(join(configD, '50-wild.conf'), 'Host legacy-* !legacy-exempt\n    User w\n', 'utf8');
    const wildExt = scanExternalSshAliases(sshDir);
    assert.ok(wildExt.match('legacy-foo'));
    assert.equal(wildExt.match('legacy-exempt'), null);

    const noFpHome = {
      ...homeManifest,
      machines: {
        laptop1: { ...homeManifest.machines.laptop1, hostFingerprint: undefined, trustedAdminKeys: {} },
      },
    };
    const noFpPlan = resolveHarnessFleets([workManifest, noFpHome], { conflictPolicy: 'fail' });
    assert.ok(noFpPlan.conflicts.some(c => c.kind === 'management-owner-conflict'), 'Expected conflict even when one harness omits hostFingerprint');

    assert.throws(() => emitSshConfigFragments({
      manifests: [workManifest],
      sshDir,
      gatewayStubPath: 'C:\\bad\\%h\\gateway.cmd',
      policy: { conflictPolicy: 'namespace-only' },
    }), /disallowed character/u);

    ensureKey('work-adm');
    const initHome = ensureKey('home-adm');
    const homeWild = requestAdminGrant({ keyDir, keyId: 'home-adm', cacheDir, namespace: 'home', principal: 'alice@example.org', targetMachine: '*', scope: 'session', ttlSec: 600, allowUac: false });
    const homeExact = requestAdminGrant({ keyDir, keyId: 'home-adm', cacheDir, namespace: 'home', principal: 'alice@example.org', targetMachine: 'nas', scope: 'session', ttlSec: 600, allowUac: false });
    const workSaved = requestAdminGrant({ keyDir, keyId: 'work-adm', cacheDir, namespace: 'work', principal: 'alice@example.org', targetMachine: 'laptop1', scope: 'session', ttlSec: 600, allowUac: false });
    const bestHome = readCachedAdminGrant({ cacheDir, namespace: 'home', keyId: null, targetMachine: 'nas', keyDir });
    assert.equal(bestHome.grant.payload.targetMachine, 'nas', 'Must prefer exact target match over wildcard *');
    assert.ok(existsSync(workSaved.cachePath), 'Scanning home grants must never evict valid work-adm grant');
    assert.ok(existsSync(homeWild.cachePath) && existsSync(homeExact.cachePath) && initHome.publicKeyPem);

    assert.equal(win32QuoteArg('C:\\Users\\Alice Smith\\a.json'), '"C:\\Users\\Alice Smith\\a.json"');
    assert.throws(() => assertValidPrincipal('alice --target * --scope session'), /Invalid principal/u);
  });

  test('[os-boundary] Windows SSH config strips inherited OWNER RIGHTS (S-1-3-4) SDDL', () => {
    if (process.platform !== 'win32') return;
    const sysRoot = process.env.SYSTEMROOT || 'C:\\Windows';
    const icaclsExe = join(sysRoot, 'System32', 'icacls.exe');
    const readSddl = p => {
      const sddlFile = `${p}.sddl`;
      rmSync(sddlFile, { force: true });
      const res = spawnSync(icaclsExe, [p, '/save', sddlFile], {
        windowsHide: true, shell: false, encoding: 'utf8', timeout: 10_000,
      });
      assert.equal(res.status, 0, res.stderr || res.stdout);
      try {
        return readFileSync(sddlFile, 'utf16le');
      } finally {
        rmSync(sddlFile, { force: true });
      }
    };
    const aclSshDir = join(root, 'acl-test-ssh');
    const aclConfigD = join(aclSshDir, 'config.d');
    mkdirSync(aclConfigD, { recursive: true });
    const seed = spawnSync(icaclsExe, [aclConfigD, '/grant', '*S-1-3-4:(OI)(CI)(R)'], {
      windowsHide: true, shell: false, encoding: 'utf8', timeout: 10_000,
    });
    assert.equal(seed.status, 0, seed.stderr || seed.stdout);
    const probeFile = join(aclConfigD, 'probe.tmp');
    writeFileSync(probeFile, 'probe\n', 'utf8');
    assert.match(readSddl(probeFile), /;(?:OW|S-1-3-4)\)/u, 'Expected precondition OWNER RIGHTS (OW / S-1-3-4) ACE in probe file SDDL');

    emitSshConfigFragments({
      manifests: [workManifest],
      sshDir: aclSshDir,
      gatewayStubPath: stubPath,
      policy: { conflictPolicy: 'namespace-only' },
      apply: true,
    });
    const emittedConf = join(aclConfigD, '60-aperture-gw-work.conf');
    assert.ok(existsSync(emittedConf));
    const emittedSddl = readSddl(emittedConf);
    assert.doesNotMatch(emittedSddl, /;(?:OW|S-1-3-4)\)/u, `Windows SSH config retained OWNER RIGHTS in SDDL: ${emittedSddl}`);
  });

  test('directFallback emits --fallback-host on user SSH blocks only (never admin)', () => {
    const fbManifest = {
      schemaVersion: 1,
      harnessId: 'lan-fleet',
      namespace: 'home',
      gateway: { endpoints: ['wss://lan-gw.example.org/gw', 'wss://cloud-gw.example.org/gw'] },
      machines: {
        box1: {
          user: 'op',
          adminUser: 'op',
          roles: ['user', 'admin'],
          directFallback: { host: '192.0.2.10', port: 2222 },
        },
      },
    };
    const fbSshDir = join(root, 'fb-ssh');
    const res = emitSshConfigFragments({
      manifests: [fbManifest],
      sshDir: fbSshDir,
      gatewayStubPath: stubPath,
      policy: { conflictPolicy: 'namespace-only' },
      apply: true,
    });
    assert.equal(res.ok, true);
    const conf = readFileSync(res.plannedFiles.home.path, 'utf8');
    const userBlock = conf.split('Host agw.home.box1.admin')[0];
    const adminBlock = conf.split('Host agw.home.box1.admin')[1];
    assert.match(userBlock, /--fallback-host 192\.0\.2\.10 --fallback-port 2222/u);
    assert.doesNotMatch(adminBlock, /--fallback-host/u, 'Admin SSH blocks must never emit direct-LAN fallback');
  });
});
