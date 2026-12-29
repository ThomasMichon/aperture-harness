import assert from 'node:assert/strict';
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { after, describe, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { computeServiceConfigHash } from '../modules/containers/manager.mjs';
import { createStaticTokenVerifier } from '../modules/gateway/auth.mjs';
import { createGatewayConnector, defaultConnectorPipe } from '../modules/gateway/connector.mjs';
import { registerLocalVaultForwarder } from '../modules/gateway/multi-connect.mjs';
import { createGatewayHub } from '../modules/gateway/server.mjs';
import {
  activeVaultPointerPath, authorizeTarget, evictVaultCache, getVaultStatus, listVaultProviders,
  requestVaultOverGatewayPipe, requestVaultOverGatewayStream, requestVaultToken, resolveVaultPipePath,
} from '../modules/vault/client.mjs';
import { parseArgs, parseBoolFlag } from '../modules/vault/cli.mjs';
import { buildVaultMcpProxyContainerSpec, createVaultMcpProxy } from '../modules/vault/mcp-proxy.mjs';
import {
  assertNoInlineSecrets, defaultVaultPipe, evaluateAccessPolicy, loadVaultConfig,
  redactVaultObject, removeVaultBinding, upsertVaultBinding, validateVaultBinding,
} from '../modules/vault/policy.mjs';
import {
  buildVaultProviderRegistry, createBuiltinVaultProviders, discoverSwitchframeVaultProviders,
  resolveGitExecutable,
} from '../modules/vault/providers.mjs';
import { createVaultRelay } from '../modules/vault/relay.mjs';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const COMPAT_FIXTURES = join(REPO_ROOT, 'fixtures', 'state-compat');

function httpCall(port, path, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolveCall, rejectCall) => {
    const req = httpRequest({ hostname: '127.0.0.1', port, path, method, headers }, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => resolveCall({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', rejectCall);
    if (body) req.write(body);
    req.end();
  });
}

describe('aperture vault: thin host auth relay, policy, overlays & MCP proxy', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-vault-test-'));
  after(() => rmSync(workDir, { recursive: true, force: true }));

  test('policy enforces HTTPS-only URL/host/path/audience/scope allowlists, pinned account, and anti-secret guard', () => {
    assert.throws(() => validateVaultBinding({ id: 'bad', provider: 'token-file', allowedHosts: ['*'] }), /broad wildcard/u);
    assert.throws(() => validateVaultBinding({ id: 'empty', provider: 'token-file' }), /at least one allowedHosts/u);
    assert.throws(
      () => assertNoInlineSecrets({ bindings: { x: { params: { clientSecret: 'inline-nope' } } } }),
      /inline secret field/u,
    );
    assert.throws(
      () => assertNoInlineSecrets({ bindings: { x: { params: { token: 'inline-tok' } } } }),
      /inline secret field/u,
    );
    assert.throws(
      () => assertNoInlineSecrets({ bindings: { x: { params: { authorization: 'Bearer inline' } } } }),
      /inline secret field/u,
    );
    assert.throws(
      () => validateVaultBinding({ id: 'bad-top', provider: 'token-file', allowedHosts: ['api.example.org'], token: 'top-level-secret' }),
      /inline secret field/u,
    );
    const fakePem = ['-----BEGIN', 'OPENSSH PRIVATE KEY-----\nabc'].join(' ');
    assert.throws(
      () => assertNoInlineSecrets({ bindings: { x: { params: { note: fakePem } } } }),
      /private key material/u,
    );

    // Allows explicit opt-in up to 7200s (2h) for standard 60-90m OIDC/Entra tokens, while rejecting >7200s.
    const oidc7200 = validateVaultBinding({
      id: 'oidc-2h',
      provider: 'command',
      allowedHosts: ['graph.example.org'],
      maxTtlSec: 7200,
    });
    assert.equal(oidc7200.maxTtlSec, 7200);
    assert.throws(() => validateVaultBinding({
      id: 'oidc-too-long',
      provider: 'command',
      allowedHosts: ['graph.example.org'],
      maxTtlSec: 7201,
    }), /maxTtlSec must be between 1 and 7200/u);

    // Rollback-safe persistence: >3600s writes maxTtlSec=3600 + extendedMaxTtlSec=7200 under schemaVersion 1
    // so N-1 releases still load all bindings cleanly on rollback, and lowering <=3600s clears extendedMaxTtlSec.
    const ttlCfgPath = join(workDir, 'vault-ttl-rollback.json');
    const saved7200 = upsertVaultBinding(ttlCfgPath, {
      id: 'oidc-2h',
      provider: 'command',
      allowedHosts: ['graph.example.org'],
      maxTtlSec: 7200,
    });
    assert.equal(saved7200.maxTtlSec, 7200);
    const rawDisk = JSON.parse(readFileSync(ttlCfgPath, 'utf8'));
    assert.equal(rawDisk.schemaVersion, 1);
    assert.equal(rawDisk.bindings['oidc-2h'].maxTtlSec, 3600, 'on-disk maxTtlSec must stay <=3600 for N-1 rollback compatibility');
    assert.equal(rawDisk.bindings['oidc-2h'].extendedMaxTtlSec, 7200);
    const reloaded = loadVaultConfig(ttlCfgPath);
    assert.equal(reloaded.bindings['oidc-2h'].maxTtlSec, 7200);
    assert.equal(reloaded.bindings['oidc-2h'].extendedMaxTtlSec, undefined, 'extendedMaxTtlSec must stay storage-only on normalized bindings');
    // Lowering a loaded 7200s binding back to 3600s via RMW must not be undone by stale extendedMaxTtlSec.
    const loweredTo3600 = upsertVaultBinding(ttlCfgPath, { ...reloaded.bindings['oidc-2h'], maxTtlSec: 3600 });
    assert.equal(loweredTo3600.maxTtlSec, 3600);
    assert.equal(JSON.parse(readFileSync(ttlCfgPath, 'utf8')).bindings['oidc-2h'].extendedMaxTtlSec, undefined);
    // Explicit tightening below 3600s (e.g. edited under N-1 which preserves extendedMaxTtlSec) must win.
    assert.equal(validateVaultBinding({
      id: 'oidc-tightened',
      provider: 'command',
      allowedHosts: ['graph.example.org'],
      maxTtlSec: 900,
      extendedMaxTtlSec: 7200,
    }).maxTtlSec, 900);
    // Rebinding <=3600s clears extendedMaxTtlSec on disk.
    upsertVaultBinding(ttlCfgPath, {
      id: 'oidc-2h',
      provider: 'command',
      allowedHosts: ['graph.example.org'],
      maxTtlSec: 1800,
    });
    const loweredDisk = JSON.parse(readFileSync(ttlCfgPath, 'utf8'));
    assert.equal(loweredDisk.bindings['oidc-2h'].maxTtlSec, 1800);
    assert.equal(loweredDisk.bindings['oidc-2h'].extendedMaxTtlSec, undefined);

    const cfg = {
      schemaVersion: 1,
      bindings: {
        'mcp-api': validateVaultBinding({
          id: 'mcp-api',
          provider: 'token-file',
          allowedHosts: ['mcp.example.org', '*.api.example.org'],
          allowedPathPrefixes: ['/v1/'],
          allowedAudiences: ['https://mcp.example.org'],
          allowedScopes: ['read', 'write'],
          account: 'alice@example.org',
          maxTtlSec: 120,
        }),
      },
    };

    const ok = evaluateAccessPolicy(cfg, {
      targetUrl: 'https://sub.api.example.org/v1/tools',
      scopes: ['read'],
    });
    assert.equal(ok.ok, true);
    assert.equal(ok.binding.id, 'mcp-api');
    assert.equal(ok.audience, 'https://mcp.example.org');
    assert.equal(ok.account, 'alice@example.org');

    // Non-HTTPS refused.
    const httpDeny = evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'http://mcp.example.org/v1/tools' });
    assert.equal(httpDeny.ok, false);
    assert.equal(httpDeny.code, 'policy_denied');

    // Unapproved host, path, audience, scope, and account mismatch all fail closed.
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'https://evil.example.net/v1/tools' }).code, 'policy_denied');
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'https://mcp.example.org/admin/secret' }).code, 'policy_denied');
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'https://mcp.example.org/v1/x', audience: 'https://other.example.org' }).code, 'policy_denied');
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'https://mcp.example.org/v1/x', scopes: ['read', 'admin'] }).code, 'policy_denied');
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', targetUrl: 'https://mcp.example.org/v1/x', account: 'bob@example.org' }).code, 'account_mismatch');

    // URL-restricted binding with allowedAudiences MUST still require targetUrl!
    assert.equal(evaluateAccessPolicy(cfg, { bindingId: 'mcp-api', audience: 'https://mcp.example.org' }).code, 'policy_denied');

    // Audience-only binding refuses targetUrl because it has no allowedHosts!
    const audOnlyCfg = {
      schemaVersion: 1,
      bindings: {
        'aud-only': validateVaultBinding({
          id: 'aud-only',
          provider: 'token-file',
          allowedAudiences: ['https://graph.example.org'],
        }),
      },
    };
    assert.equal(evaluateAccessPolicy(audOnlyCfg, { bindingId: 'aud-only', audience: 'https://graph.example.org' }).ok, true);
    assert.equal(
      evaluateAccessPolicy(audOnlyCfg, { bindingId: 'aud-only', audience: 'https://graph.example.org', targetUrl: 'https://evil.example.net/' }).code,
      'policy_denied',
    );

    // Distinct runtime dirs produce distinct default pipe names; scoped pointers stay isolated.
    assert.notEqual(
      defaultVaultPipe('default', join(workDir, 'rt-a')),
      defaultVaultPipe('default', join(workDir, 'rt-b')),
    );
    const scopeRt = join(workDir, 'rt-scopes');
    mkdirSync(scopeRt, { recursive: true });
    writeFileSync(activeVaultPointerPath(scopeRt, 'team-b'), JSON.stringify({
      schemaVersion: 1, scope: 'team-b', pipePath: 'pipe-team-b',
    }));
    assert.equal(resolveVaultPipePath({ runtimeDir: scopeRt, scopeKey: 'team-b' }), 'pipe-team-b');
    assert.notEqual(resolveVaultPipePath({ runtimeDir: scopeRt, scopeKey: 'default' }), 'pipe-team-b');

    assert.throws(
      () => validateVaultBinding({ id: 'bad-bool', provider: 'token-file', allowedHosts: ['127.0.0.1'], allowInsecureLoopback: 'false' }),
      /must be a boolean/u,
    );
    const parsedFalse = parseArgs(['bind', '--allow-insecure-loopback=false']);
    assert.equal(parseBoolFlag(parsedFalse.flags['allow-insecure-loopback'], 'allow-insecure-loopback'), false);
    assert.equal(parseBoolFlag(parseArgs(['bind', '--allow-insecure-loopback']).flags['allow-insecure-loopback'], 'allow-insecure-loopback'), true);
    assert.throws(() => parseBoolFlag('maybe', 'allow-insecure-loopback'), /Invalid boolean value/u);
    const emptyListsCfg = {
      schemaVersion: 1,
      bindings: {
        'host-only': validateVaultBinding({ id: 'host-only', provider: 'token-file', allowedHosts: ['only.example.org'] }),
      },
    };
    assert.equal(evaluateAccessPolicy(emptyListsCfg, { bindingId: 'host-only', targetUrl: 'https://only.example.org/a', audience: 'https://other.example.org' }).code, 'policy_denied');
    assert.equal(evaluateAccessPolicy(emptyListsCfg, { bindingId: 'host-only', targetUrl: 'https://only.example.org/a', scopes: ['admin'] }).code, 'policy_denied');

    const redacted = redactVaultObject({ ok: true, token: 'tok-123', authorization: 'Bearer tok-123', nested: { password: 'pw' } });
    assert.equal(redacted.token, '[REDACTED]');
    assert.equal(redacted.authorization, '[REDACTED]');
    assert.equal(redacted.nested.password, '[REDACTED]');
  });

  test('cross-release state contract: N-1 legacy read, N+1 unknown-field preservation on RMW, and breaking v2 refusal', () => {
    const legacy = loadVaultConfig(join(COMPAT_FIXTURES, 'n-minus-1-legacy-vault.json'));
    assert.equal(legacy.schemaVersion, 1);
    assert.ok(legacy.bindings['legacy-api']);

    const workFuture = join(workDir, 'future-vault.json');
    copyFileSync(join(COMPAT_FIXTURES, 'n-plus-1-future-vault.json'), workFuture);
    upsertVaultBinding(workFuture, {
      id: 'added-api',
      provider: 'token-file',
      allowedHosts: ['added.example.org'],
      params: { path: 'added.txt' },
    });
    // Rebinding an existing N+1 entry MUST preserve its unknown nested fields!
    upsertVaultBinding(workFuture, {
      id: 'future-api',
      provider: 'token-file',
      allowedHosts: ['api.example.org', 'api2.example.org'],
      allowedAudiences: ['https://api.example.org'],
      params: { path: 'token-v2.txt' },
    });
    const rawAfter = JSON.parse(readFileSync(workFuture, 'utf8'));
    assert.equal(rawAfter.futureTopLevelFlag, 'preserve-me');
    assert.deepEqual(rawAfter.bindings['future-api'].futureNested, { auditTag: 'v1-plus-alpha', weight: 42 });
    assert.ok(rawAfter.bindings['added-api']);

    const removed = removeVaultBinding(workFuture, 'added-api');
    assert.equal(removed.removed, true);
    const rawAfterRm = JSON.parse(readFileSync(workFuture, 'utf8'));
    assert.equal(rawAfterRm.futureTopLevelFlag, 'preserve-me');
    assert.equal(rawAfterRm.bindings['added-api'], undefined);

    assert.throws(
      () => loadVaultConfig(join(COMPAT_FIXTURES, 'breaking-v2-vault.json')),
      /Unsupported schemaVersion 2/u,
    );

    // Array-form bindings are normalized before upsert/remove (never wiped or ignored).
    const arrayCfgPath = join(workDir, 'array-vault.json');
    writeFileSync(arrayCfgPath, JSON.stringify({
      schemaVersion: 1,
      bindings: [
        { id: 'first-api', provider: 'token-file', allowedHosts: ['first.example.org'], params: { path: 'a.txt' } },
      ],
    }));
    upsertVaultBinding(arrayCfgPath, {
      id: 'second-api', provider: 'token-file', allowedHosts: ['second.example.org'], params: { path: 'b.txt' },
    });
    const afterArrayUpsert = loadVaultConfig(arrayCfgPath);
    assert.ok(afterArrayUpsert.bindings['first-api']);
    assert.ok(afterArrayUpsert.bindings['second-api']);
    assert.equal(removeVaultBinding(arrayCfgPath, 'first-api').removed, true);
    assert.equal(loadVaultConfig(arrayCfgPath).bindings['first-api'], undefined);
  });

  test('local IPC relay: standby startup, TTL caching, evict, account pinning, and structured refusals', async () => {
    const cfgPath = join(workDir, 'ipc-vault.json');
    const pipePath = defaultVaultPipe(`test-ipc-${Date.now()}`, workDir);
    let now = 1_700_000_000_000;
    let calls = 0;
    let mode = 'ready';

    const mockProviders = {
      'mock-idp': {
        id: 'mock-idp',
        kind: 'custom',
        description: 'Mock IdP',
        status: () => ({ state: mode === 'locked' ? 'locked' : 'ready', detail: `mode=${mode}` }),
        getToken: ctx => {
          calls++;
          if (mode === 'locked') {
            return { ok: false, code: 'locked', error: 'Vault DB locked', provider: 'mock-idp', hint: 'Unlock local vault', retryable: true };
          }
          if (mode === 'wrong-account') {
            return { ok: true, token: 'tok-wrong', account: 'other@example.org', ttlSec: 60 };
          }
          if (mode === 'unknown-account') {
            return { ok: true, token: 'tok-unknown', ttlSec: 60 };
          }
          if (mode === 'reusable') {
            return { ok: true, token: 'static-secret', account: 'alice@example.org', reusable: true };
          }
          if (mode === 'overlong-ttl') {
            return { ok: true, token: 'tok-overlong', account: 'alice@example.org', ttlSec: 3600 };
          }
          return { ok: true, token: `tok-${calls}`, account: ctx.account || 'alice@example.org', ttlSec: 60 };
        },
      },
    };

    const relay = createVaultRelay({
      configPath: cfgPath,
      pipePath,
      providerRegistry: mockProviders,
      nowFn: () => now,
    });
    await relay.listen();
    try {
      // Missing vault.json starts cleanly in standby!
      const st0 = await getVaultStatus({ pipePath });
      assert.equal(st0.ok, true);
      assert.equal(st0.standby, true);
      assert.deepEqual(st0.bindingIds, []);

      const provs = await listVaultProviders({ pipePath });
      assert.equal(provs.ok, true);
      assert.equal(provs.providers[0].id, 'mock-idp');

      // Add binding dynamically -> relay sees it immediately without restart.
      upsertVaultBinding(cfgPath, {
        id: 'svc-a',
        provider: 'mock-idp',
        allowedHosts: ['svc.example.org'],
        allowedAudiences: ['https://svc.example.org'],
        account: 'alice@example.org',
        maxTtlSec: 120,
      });

      const t1 = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp' }, { pipePath });
      assert.equal(t1.ok, true);
      assert.equal(t1.token, 'tok-1');
      assert.equal(t1.authorization, 'Bearer tok-1');
      assert.equal(t1.cached, false);

      // Authorize returns header only (no raw token field) and hits cache for exact same URL.
      const a1 = await authorizeTarget({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp' }, { pipePath });
      assert.equal(a1.ok, true);
      assert.equal(a1.authorization, 'Bearer tok-1');
      assert.equal(a1.token, undefined);
      assert.equal(a1.cached, true);
      assert.equal(calls, 1);

      // Different path on same host does NOT reuse the previous URL's cache entry.
      const diffPath = await authorizeTarget({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/other' }, { pipePath });
      assert.equal(diffPath.ok, true);
      assert.equal(diffPath.cached, false);
      assert.equal(diffPath.authorization, 'Bearer tok-2');

      // Cache eviction forces fresh issue.
      const ev = await evictVaultCache({ bindingId: 'svc-a' }, { pipePath });
      assert.equal(ev.ok, true);
      assert.equal(ev.removed, 2);
      const t2 = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp' }, { pipePath });
      assert.equal(t2.token, 'tok-3');
      assert.equal(t2.cached, false);

      // Advance clock past TTL skew -> refreshes automatically.
      now += 50_000;
      const t3 = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp' }, { pipePath });
      assert.equal(t3.token, 'tok-4');

      // Reusable credentials are refused on all client RPCs (never exported to containers or disguised as short-lived).
      mode = 'reusable';
      const reuseDeny = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(reuseDeny.ok, false);
      assert.equal(reuseDeny.code, 'policy_denied');
      const reuseAuthDeny = await authorizeTarget({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(reuseAuthDeny.ok, false);
      assert.equal(reuseAuthDeny.code, 'policy_denied');

      // Overlong provider TTL exceeding binding maxTtlSec (120s) is refused rather than silently clamped.
      mode = 'overlong-ttl';
      const overlong = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(overlong.ok, false);
      assert.equal(overlong.code, 'policy_denied');

      // Even on an unpinned binding, caller-requested account must match provider-confirmed account!
      upsertVaultBinding(cfgPath, {
        id: 'svc-unpinned',
        provider: 'mock-idp',
        allowedHosts: ['unpinned.example.org'],
        maxTtlSec: 120,
      });
      mode = 'wrong-account';
      const unpinnedMismatch = await requestVaultToken({
        bindingId: 'svc-unpinned',
        targetUrl: 'https://unpinned.example.org/api',
        account: 'alice@example.org',
      }, { pipePath });
      assert.equal(unpinnedMismatch.ok, false);
      assert.equal(unpinnedMismatch.code, 'account_mismatch');

      // Account mismatch and unknown account both fail closed without caching.
      mode = 'wrong-account';
      const mismatch = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(mismatch.ok, false);
      assert.equal(mismatch.code, 'account_mismatch');

      mode = 'unknown-account';
      const unknown = await requestVaultToken({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(unknown.ok, false);
      assert.equal(unknown.code, 'account_mismatch');

      // Locked provider returns structured refusal with hint.
      mode = 'locked';
      const locked = await authorizeTarget({ bindingId: 'svc-a', targetUrl: 'https://svc.example.org/mcp', noCache: true }, { pipePath });
      assert.equal(locked.ok, false);
      assert.equal(locked.code, 'locked');
      assert.equal(locked.hint, 'Unlock local vault');
    } finally {
      await relay.close();
    }
  });

  test('built-in providers (token-file, command, gcm, keepassxc) and Switchframe vault-providers.json overlay discovery', async () => {
    const tokFile = join(workDir, 'short-token.json');
    writeFileSync(tokFile, JSON.stringify({
      accessToken: 'file-tok-abc',
      expiresAt: new Date(Date.now() + 300_000).toISOString(),
      account: 'user@example.org',
    }), { mode: 0o600 });

    const builtins = createBuiltinVaultProviders({
      async execFn(cmd, args) {
        if ((cmd === 'git' || /(?:^|[\\/])git(?:\.exe)?$/iu.test(cmd)) && args[0] === 'credential') {
          return { status: 0, stdout: 'protocol=https\nhost=git.example.org\nusername=octo\npassword=gcm-secret\n', stderr: '' };
        }
        if (cmd === 'helper-ok') {
          return { status: 0, stdout: JSON.stringify({ token: 'cmd-tok-1', account: 'alice@example.org', expiresAt: new Date(Date.now() + 120_000).toISOString() }), stderr: '' };
        }
        if (cmd === 'helper-expired') {
          return { status: 1, stdout: '', stderr: 'AADSTS50076: interactive sign-in required' };
        }
        return { status: 0, stdout: 'ok', stderr: '' };
      },
    });

    const tfRes = await builtins['token-file'].getToken({
      binding: { id: 'b1', params: { path: tokFile, format: 'json' } },
    });
    assert.equal(tfRes.ok, true);
    assert.equal(tfRes.token, 'file-tok-abc');
    assert.equal(tfRes.reusable, false);
    assert.equal(tfRes.account, 'user@example.org');

    const cmdOk = await builtins.command.getToken({
      binding: { id: 'b2', params: { command: 'helper-ok', format: 'json' } },
    });
    assert.equal(cmdOk.ok, true);
    assert.equal(cmdOk.token, 'cmd-tok-1');
    assert.equal(cmdOk.reusable, false);

    const cmdSignIn = await builtins.command.getToken({
      binding: { id: 'b3', params: { command: 'helper-expired', signInHint: 'Run helper login' } },
    });
    assert.equal(cmdSignIn.ok, false);
    assert.equal(cmdSignIn.code, 'sign_in_required');
    assert.equal(cmdSignIn.hint, 'Run helper login');

    const gcmRes = await builtins.gcm.getToken({
      normalizedHost: 'git.example.org',
      account: 'octo',
      binding: { id: 'b4', scheme: 'Bearer', params: {} },
    });
    assert.equal(gcmRes.ok, true);
    assert.equal(gcmRes.token, 'gcm-secret');
    assert.equal(gcmRes.reusable, true);

    // resolveGitExecutable falls back to standard Windows/POSIX install paths under minimal service PATH.
    assert.equal(
      resolveGitExecutable({
        platform: 'win32',
        env: { PATH: 'C:\\Windows\\System32', ProgramFiles: 'C:\\Program Files' },
        existsFn: p => p.replaceAll('\\', '/').toLowerCase().endsWith('/git/cmd/git.exe'),
      }),
      join('C:\\Program Files', 'Git', 'cmd', 'git.exe'),
    );

    const kpLocked = await builtins.keepassxc.getToken({
      binding: { id: 'b5', params: { database: 'vault.kdbx', entry: 'api' } },
    });
    assert.equal(kpLocked.ok, false);
    assert.equal(kpLocked.code, 'locked');

    // Switchframe overlay discovery for consuming-harness vault-providers.json!
    const fakeSuiteRoot = join(workDir, 'companion-suite');
    const fakeSlotDir = join(fakeSuiteRoot, 'v', 'slot-1');
    mkdirSync(join(fakeSlotDir, 'suite'), { recursive: true });
    writeFileSync(join(fakeSuiteRoot, 'current.json'), JSON.stringify({ slotDir: fakeSlotDir }));
    writeFileSync(join(fakeSlotDir, 'suite', 'vault-providers.json'), JSON.stringify({
      schemaVersion: 1,
      providers: {
        'corp-sso': {
          binCommand: 'companion-cli',
          prefixArgs: ['vault-provider', 'corp-sso'],
          description: 'Mock external SSO broker',
        },
      },
    }));
    const sfCfgPath = join(workDir, 'sf-config.json');
    writeFileSync(sfCfgPath, JSON.stringify({
      suites: [{ suiteId: 'companion-suite', rootDir: fakeSuiteRoot }],
    }));

    const discovered = discoverSwitchframeVaultProviders({ switchframeConfigPath: sfCfgPath });
    assert.ok(discovered['corp-sso']);
    assert.equal(discovered['corp-sso'].sourceSuite, 'companion-suite');
    assert.deepEqual(discovered['corp-sso'].prefixArgs, ['vault-provider', 'corp-sso']);

    const registry = buildVaultProviderRegistry({
      switchframeConfigPath: sfCfgPath,
      externalConfigPath: join(workDir, 'nonexistent-providers.json'),
      async execFn(_cmd, args) {
        if (args.at(-1) === 'status') return { status: 0, stdout: JSON.stringify({ ok: true, state: 'ready', detail: 'sso ready' }), stderr: '' };
        return { status: 0, stdout: JSON.stringify({ ok: true, token: 'sso-short-lived', account: 'alice@example.org', ttlSec: 300 }), stderr: '' };
      },
    });
    assert.equal((await registry['corp-sso'].status()).state, 'ready');
    const extTok = await registry['corp-sso'].getToken({
      binding: { id: 'corp-mcp', params: {} },
      targetUrl: 'https://mcp.example.org',
      normalizedHost: 'mcp.example.org',
      audience: 'https://mcp.example.org',
      scopes: ['read'],
      account: 'alice@example.org',
    });
    assert.equal(extTok.ok, true);
    assert.equal(extTok.token, 'sso-short-lived');
    assert.equal(extTok.reusable, false);

    // Malformed local vault-providers.json does NOT break built-in providers; surfaces overlayErrors in status/providers.
    const badOverlay = join(workDir, 'bad-vault-providers.json');
    writeFileSync(badOverlay, '{ not-valid-json');
    const diagRelay = createVaultRelay({
      configPath: join(workDir, 'missing-vault-diag.json'),
      externalProvidersConfigPath: badOverlay,
      switchframeConfigPath: sfCfgPath,
    });
    const diagStatus = await diagRelay.handleRequest({ op: 'status' });
    assert.equal(diagStatus.ok, true);
    assert.ok(diagStatus.providers.includes('token-file'));
    assert.equal(diagStatus.overlayErrors.length, 1);

    // Rootless Podman MCP proxy container spec mounts the runtime directory (for generation handovers),
    // preserves host UID via keepId: true, enforces readOnly: true, and uses manager.mjs string ports.
    const podSpec = buildVaultMcpProxyContainerSpec({
      upstreamUrl: 'https://mcp.example.org/v1',
      bindingId: 'corp-mcp',
      hostRuntimeDir: '/run/user/1000/aperture',
      ingressTokenFile: '/run/user/1000/aperture/mcp-ingress.token',
      hostListenPort: 8798,
    });
    assert.equal(podSpec.keepId, true);
    assert.equal(podSpec.readOnly, true);
    assert.equal(podSpec.mounts[0].source, '/run/user/1000/aperture');
    assert.equal(podSpec.mounts[0].target, '/run/aperture-vault');
    assert.equal(podSpec.mounts[0].readOnly, true);
    assert.equal(podSpec.mounts[1].readOnly, true);
    assert.deepEqual(podSpec.ports, ['127.0.0.1:8798:8798']);
    assert.ok(podSpec.args.includes('--runtime-dir'));
    assert.ok(podSpec.args.includes('--ingress-token-file'));
    assert.notEqual(
      computeServiceConfigHash({ ...podSpec, readOnly: true }),
      computeServiceConfigHash({ ...podSpec, readOnly: false }),
    );
  });

  test('authenticated HTTP MCP proxy authenticates callers, injects Vault headers, strips caller auth, and forwards refusals', async () => {
    let seenHeaders = null;
    let seenBody = '';
    const upstream = createHttpServer((req, res) => {
      seenHeaders = { ...req.headers };
      const chunks = [];
      req.on('data', c => chunks.push(c));
      req.on('end', () => {
        seenBody = Buffer.concat(chunks).toString('utf8');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url }));
      });
    });
    await new Promise(r => upstream.listen(0, '127.0.0.1', r));
    const upPort = upstream.address().port;

    const pipePath = defaultVaultPipe(`test-mcp-${Date.now()}`, workDir);
    let providerState = 'ready';
    const relay = createVaultRelay({
      pipePath,
      config: {
        schemaVersion: 1,
        bindings: {
          'local-mcp': validateVaultBinding({
            id: 'local-mcp',
            provider: 'mock-mcp',
            allowedHosts: ['127.0.0.1'],
            allowedAudiences: ['https://mcp.example.org'],
            allowInsecureLoopback: true,
          }),
        },
      },
      providerRegistry: {
        'mock-mcp': {
          id: 'mock-mcp',
          kind: 'custom',
          status: () => ({ state: providerState, detail: providerState }),
          getToken: () => {
            if (providerState === 'locked') {
              return { ok: false, code: 'locked', error: 'Locked', provider: 'mock-mcp', hint: 'Unlock host vault', retryable: true };
            }
            return { ok: true, token: 'vault-injected-tok', ttlSec: 60 };
          },
        },
      },
    });
    await relay.listen();

    // Unauthenticated TCP listener is refused by default, and allowUnauthenticatedLoopback
    // still refuses non-loopback binds (e.g. 0.0.0.0)!
    const unauthProxy = createVaultMcpProxy({
      upstreamUrl: `http://127.0.0.1:${upPort}/mcp?api-version=1`,
      bindingId: 'local-mcp',
      pipePath,
      allowInsecureLoopback: true,
    });
    await assert.rejects(() => unauthProxy.listen(0, '127.0.0.1'), /ingressToken/u);

    const nonLoopbackUnauthProxy = createVaultMcpProxy({
      upstreamUrl: `http://127.0.0.1:${upPort}/mcp?api-version=1`,
      bindingId: 'local-mcp',
      pipePath,
      allowInsecureLoopback: true,
      allowUnauthenticatedLoopback: true,
    });
    await assert.rejects(() => nonLoopbackUnauthProxy.listen(0, '0.0.0.0'), /ingressToken/u);

    const proxy = createVaultMcpProxy({
      upstreamUrl: `http://127.0.0.1:${upPort}/mcp?api-version=1`,
      bindingId: 'local-mcp',
      audience: 'https://mcp.example.org',
      pipePath,
      ingressToken: 'proxy-caller-secret',
      allowInsecureLoopback: true,
    });
    const proxyAddr = await proxy.listen(0, '127.0.0.1');

    try {
      const health = await httpCall(proxyAddr.port, '/_aperture/health');
      assert.equal(health.status, 200);

      // Missing/wrong caller ingress token returns 401 BEFORE contacting Vault or upstream!
      const unauthCall = await httpCall(proxyAddr.port, '/tools/list', { method: 'POST', body: '{}' });
      assert.equal(unauthCall.status, 401);
      assert.equal(JSON.parse(unauthCall.body).code, 'unauthorized_caller');

      // Caller supplies valid ingress token + spoofed Authorization header + colliding query param ->
      // proxy authenticates caller, strips both ingress & spoofed auth headers, injects Vault's token,
      // and preserves pinned upstream query!
      const resp = await httpCall(proxyAddr.port, '/tools/list?api-version=999&limit=5', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-aperture-proxy-token': 'proxy-caller-secret',
          authorization: 'Bearer spoofed-caller-token',
          'x-trace-id': 'trace-1',
        },
        body: JSON.stringify({ jsonrpc: '2.0', method: 'tools/list' }),
      });
      assert.equal(resp.status, 200);
      assert.equal(seenHeaders.authorization, 'Bearer vault-injected-tok');
      assert.equal(seenHeaders['x-aperture-proxy-token'], undefined);
      assert.equal(seenHeaders['x-trace-id'], 'trace-1');
      assert.match(seenBody, /tools\/list/u);
      assert.equal(JSON.parse(resp.body).path, '/mcp/tools/list?api-version=1&limit=5');

      // Evict cache & lock provider -> proxy returns structured HTTP 503 with actionable hint!
      await evictVaultCache({}, { pipePath });
      providerState = 'locked';
      const lockedResp = await httpCall(proxyAddr.port, '/tools/list', {
        method: 'POST',
        headers: { 'x-aperture-proxy-token': 'proxy-caller-secret' },
        body: '{}',
      });
      assert.equal(lockedResp.status, 503);
      const lockedJson = JSON.parse(lockedResp.body);
      assert.equal(lockedJson.code, 'locked');
      assert.equal(lockedJson.hint, 'Unlock host vault');
    } finally {
      await proxy.close();
      await relay.close();
      await new Promise(r => upstream.close(r));
    }
  });

  test('Vault relay registers cleanly as a scoped Gateway provider with strict consumer principal authorization', async () => {
    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({
        'gw-tok': { principal: 'operator', roles: ['provider', 'user'] },
        'other-tok': { principal: 'other-user', roles: ['user'] },
      }),
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const url = `ws://127.0.0.1:${addr.port}/gw`;

    const hostConn = createGatewayConnector({
      machineId: 'host-vault',
      endpoints: [url],
      auth: { scheme: 'bearer', token: 'gw-tok' },
    });
    const satConn = createGatewayConnector({
      machineId: 'sat-container',
      endpoints: [url],
      auth: { scheme: 'bearer', token: 'gw-tok' },
    });
    const otherConn = createGatewayConnector({
      machineId: 'other-box',
      endpoints: [url],
      auth: { scheme: 'bearer', token: 'other-tok' },
    });

    const relay = createVaultRelay({
      config: {
        schemaVersion: 1,
        bindings: {
          'remote-api': validateVaultBinding({
            id: 'remote-api',
            provider: 'gw-mock',
            allowedHosts: ['api.example.org'],
          }),
        },
      },
      providerRegistry: {
        'gw-mock': {
          id: 'gw-mock',
          kind: 'custom',
          getToken: () => ({ ok: true, token: 'gw-scoped-tok', ttlSec: 60 }),
        },
      },
    });

    // Empty allowedPrincipals is refused at registration time!
    assert.throws(() => relay.registerOnGateway(hostConn), /allowedPrincipals/u);

    try {
      await Promise.all([hostConn.start(), satConn.start(), otherConn.start()]);
      await relay.registerOnGateway(hostConn, { allowedPrincipals: ['operator'] });

      // Unauthorized Gateway principal is rejected BEFORE open-ok!
      await assert.rejects(
        () => otherConn.openStream({ targetMachine: 'host-vault', service: 'vault', role: 'user' }),
        /unauthorized-principal/u,
      );

      const { stream } = await satConn.openStream({ targetMachine: 'host-vault', service: 'vault', role: 'user' });
      const auth = await requestVaultOverGatewayStream(stream, {
        op: 'authorize',
        headerOnly: true,
        bindingId: 'remote-api',
        targetUrl: 'https://api.example.org/v1/items',
      });
      assert.equal(auth.ok, true);
      assert.equal(auth.authorization, 'Bearer gw-scoped-tok');
      assert.equal(auth.token, undefined);

      // Disallowed host over Gateway still fails closed!
      const { stream: stream2 } = await satConn.openStream({ targetMachine: 'host-vault', service: 'vault', role: 'user' });
      const denied = await requestVaultOverGatewayStream(stream2, {
        op: 'authorize',
        headerOnly: true,
        bindingId: 'remote-api',
        targetUrl: 'https://unauthorized.example.net/v1/items',
      });
      assert.equal(denied.ok, false);
      assert.equal(denied.code, 'policy_denied');
    } finally {
      await otherConn.close();
      await satConn.close();
      await hostConn.close();
      await hub.close();
    }
  });

  test('central-relay-first: registerLocalVaultForwarder + requestVaultOverGatewayPipe broker tokens over Gateway', async () => {
    const workDir = mkdtempSync(join(tmpdir(), 'vault-central-'));
    const vaultPipe = defaultVaultPipe('central-test', workDir, 1);
    const satPipe = defaultConnectorPipe('central-sat', workDir, 1);
    const otherPipe = defaultConnectorPipe('central-other', workDir, 1);

    const hub = createGatewayHub({
      verifyAuth: createStaticTokenVerifier({
        'op-tok': { principal: 'operator', roles: ['provider', 'user'] },
        'other-tok': { principal: 'other-user', roles: ['user'] },
      }),
    });
    const addr = await hub.listen(0, '127.0.0.1');
    const url = `ws://127.0.0.1:${addr.port}/gw`;

    const relay = createVaultRelay({
      pipePath: vaultPipe,
      config: {
        schemaVersion: 1,
        bindings: {
          'forge-api': validateVaultBinding({
            id: 'forge-api',
            provider: 'central-mock',
            allowedHosts: ['git.example.org'],
          }),
        },
      },
      providerRegistry: {
        'central-mock': {
          id: 'central-mock',
          kind: 'custom',
          getToken: () => ({ ok: true, token: 'central-short-tok', ttlSec: 90 }),
        },
      },
    });
    await relay.listen();

    const hostConn = createGatewayConnector({ machineId: 'central-host', endpoints: [url], auth: { scheme: 'bearer', token: 'op-tok' } });
    const satConn = createGatewayConnector({ machineId: 'remote-chamber', endpoints: [url], auth: { scheme: 'bearer', token: 'op-tok' }, pipePath: satPipe });
    const otherConn = createGatewayConnector({ machineId: 'untrusted-box', endpoints: [url], auth: { scheme: 'bearer', token: 'other-tok' }, pipePath: otherPipe });

    try {
      await Promise.all([hostConn.start(), satConn.start(), otherConn.start()]);
      await registerLocalVaultForwarder(hostConn, {
        allowedPrincipals: ['operator'],
        pipePath: vaultPipe,
      });

      const tokRes = await requestVaultToken(
        { bindingId: 'forge-api', targetUrl: 'https://git.example.org/api/v1/repos' },
        { gatewayPipePath: satPipe, gatewayMachine: 'central-host' },
      );
      assert.equal(tokRes.ok, true);
      assert.equal(tokRes.token, 'central-short-tok');

      const denied = await requestVaultOverGatewayPipe(
        { op: 'status' },
        { gatewayPipePath: otherPipe, gatewayMachine: 'central-host' },
      );
      assert.equal(denied.ok, false);
      assert.equal(denied.code, 'provider_unavailable');
      assert.match(denied.error, /unauthorized-principal/u);

      // Missing namespace discovery pointer fails closed with actionable refusal instead of hashing `<ns>:local`.
      const missingPtr = await requestVaultOverGatewayPipe(
        { op: 'status' },
        { gatewayNamespace: 'missing-ns', gatewayRuntimeDir: workDir },
      );
      assert.equal(missingPtr.ok, false);
      assert.equal(missingPtr.code, 'provider_unavailable');
      assert.match(missingPtr.error, /No active Gateway connector discovery pointer/u);
    } finally {
      await otherConn.close();
      await satConn.close();
      await hostConn.close();
      await hub.close();
      await relay.close();
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  test('allowReusable opt-in permits non-expiring credentials with bounded cache TTL while defaulting to fail-closed', async () => {
    const mockProvider = {
      id: 'static-oauth',
      kind: 'custom',
      getToken: () => ({ ok: true, token: 'non-expiring-oauth-tok', reusable: true }),
    };
    const strictRelay = createVaultRelay({
      config: {
        schemaVersion: 1,
        bindings: {
          'strict-binding': validateVaultBinding({
            id: 'strict-binding',
            provider: 'static-oauth',
            allowedHosts: ['api.example.org'],
          }),
          'reusable-binding': validateVaultBinding({
            id: 'reusable-binding',
            provider: 'static-oauth',
            allowedHosts: ['api.example.org'],
            maxTtlSec: 1800,
            allowReusable: true,
          }),
        },
      },
      providerRegistry: { 'static-oauth': mockProvider },
    });

    const denied = await strictRelay.handleRequest({
      op: 'token',
      bindingId: 'strict-binding',
      targetUrl: 'https://api.example.org/v1',
    });
    assert.equal(denied.ok, false);
    assert.equal(denied.code, 'policy_denied');
    assert.match(denied.error, /allowReusable: true/u);

    const allowed = await strictRelay.handleRequest({
      op: 'token',
      bindingId: 'reusable-binding',
      targetUrl: 'https://api.example.org/v1',
    });
    assert.equal(allowed.ok, true);
    assert.equal(allowed.token, 'non-expiring-oauth-tok');
    assert.ok(Date.parse(allowed.expiresAt) > Date.now());
    assert.ok(Date.parse(allowed.expiresAt) <= Date.now() + 1805_000);

    // Long-expiry (> maxTtlSec) token is capped to maxTtlSec under allowReusable: true,
    // and flipping allowReusable -> false does not serve the cached reusable token.
    const longProviderRegistry = {
      'long-exp': {
        id: 'long-exp',
        kind: 'custom',
        getToken: () => ({ ok: true, token: 'long-lived-api-tok', ttlSec: 86_400 }),
      },
    };
    const longExpRelay = createVaultRelay({
      config: {
        schemaVersion: 1,
        bindings: {
          'long-api': validateVaultBinding({
            id: 'long-api',
            provider: 'long-exp',
            allowedHosts: ['api.example.org'],
            maxTtlSec: 600,
            allowReusable: true,
          }),
        },
      },
      providerRegistry: longProviderRegistry,
    });
    const capped = await longExpRelay.handleRequest({ op: 'token', bindingId: 'long-api', targetUrl: 'https://api.example.org/v1' });
    assert.equal(capped.ok, true);
    assert.ok(Date.parse(capped.expiresAt) <= Date.now() + 605_000);
    longExpRelay.reload({
      config: {
        schemaVersion: 1,
        bindings: {
          'long-api': validateVaultBinding({
            id: 'long-api',
            provider: 'long-exp',
            allowedHosts: ['api.example.org'],
            maxTtlSec: 600,
            allowReusable: false,
          }),
        },
      },
      providerRegistry: longProviderRegistry,
    });
    const tightened = await longExpRelay.handleRequest({ op: 'token', bindingId: 'long-api', targetUrl: 'https://api.example.org/v1' });
    assert.equal(tightened.ok, false);
    assert.equal(tightened.code, 'policy_denied');
  });
});
