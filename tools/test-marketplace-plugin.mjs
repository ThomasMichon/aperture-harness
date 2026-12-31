import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { assembleSuiteDraft, includeMarketplaceInPromotion } from './promote-suite.mjs';

const REPO_ROOT = fileURLToPath(new URL('../', import.meta.url));
const PLUGIN = 'aperture-harness-harness';
const CATALOG = join('plugins', '.claude-plugin', 'marketplace.json');
const SUITE = readJson(join(REPO_ROOT, 'suite', 'suite.json'));
const readText = path => readFileSync(path, 'utf8');

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

test('plugin source declares portable discovery and synchronized manifests', () => {
  assert.deepEqual(SUITE.marketplace, { path: 'plugins', stableId: 'aperture-harness-local' });
  const root = join(REPO_ROOT, SUITE.marketplace.path, PLUGIN);
  const manifest = readJson(join(root, 'plugin.json'));
  assert.deepEqual(readJson(join(root, '.claude-plugin', 'plugin.json')), manifest);
  assert.equal(manifest.runtimeScope, 'none');
  assert.equal(manifest.skills, 'skills/');
  assert.equal(existsSync(join(REPO_ROOT, CATALOG)), false, 'the catalog belongs to the promoted output');

  const rule = readText(join(root, 'rules', 'aperture-harness.mdc'));
  assert.ok(rule.length <= 700);
  assert.match(rule, /^---\r?\ndescription: '[^'\r\n]+'\r?\nalwaysApply: true\r?\n---\r?\n/u);
  for (const skill of ['diagnosing-aperture-harness', 'checking-aperture-release']) {
    const frontmatter = /^---\r?\nname: ([a-z0-9-]{1,64})\r?\ndescription: '[^'\r\n]+'\r?\n---\r?\n/u;
    assert.equal(frontmatter.exec(readText(join(root, 'skills', skill, 'SKILL.md')))?.[1], skill);
  }

  const related = readText(join(root, '.agent-worktrees', 'related.yaml'));
  assert.match(related, /^    delegate: \{ via: none \}$/mu);
  assert.doesNotMatch(related, /[\\/@]|\b[^\s.]+\.(?:com|net|org)\b/u);
  const summary = /^    summary: >-\r?\n((?: {6}[^\r\n]+\r?\n)+)/mu.exec(related)?.[1].trim().replace(/\s+/gu, ' ');
  assert.match(summary, /^Public, organization-neutral Aperture Harness suite \(Gantry, Aperture Gateway, Vault, Bridge, Chamber, Search, Chronicle, Forum & Tasks Workbench\)\. Use a public GitHub account for repository operations; keep all contributions 100% org-neutral\.$/u);
});

test('promotion packages a version-matched local marketplace without rewriting source', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-marketplace-'));
  try {
    const source = join(workDir, 'source');
    const sourcePlugin = join(source, 'plugins', PLUGIN);
    const sourceManifest = join(sourcePlugin, 'plugin.json');
    const sourceText = readText(join(REPO_ROOT, 'plugins', PLUGIN, 'plugin.json'));
    mkdirSync(join(source, 'suite'), { recursive: true });
    writeFileSync(join(source, 'suite', 'suite.json'), JSON.stringify(SUITE));
    mkdirSync(join(source, 'modules'));
    mkdirSync(join(sourcePlugin, '.claude-plugin'), { recursive: true });
    writeFileSync(sourceManifest, sourceText);
    writeFileSync(join(sourcePlugin, '.claude-plugin', 'plugin.json'), sourceText);
    const draft = join(workDir, 'draft');
    assert.deepEqual(assembleSuiteDraft(draft, source), {
      event: 'draft-assembled', draftDir: draft, marketplacePlugins: 1,
    });
    const catalog = readJson(join(draft, CATALOG));
    const manifest = readJson(join(draft, 'plugins', PLUGIN, 'plugin.json'));
    assert.equal(catalog.name, 'aperture-harness');
    assert.deepEqual(catalog.owner, { name: 'ThomasMichon' });
    assert.equal(catalog.metadata.version, SUITE.release.version);
    assert.deepEqual(catalog.plugins, [{
      name: PLUGIN, source: `./${PLUGIN}`, description: manifest.description, version: SUITE.release.version,
    }]);
    assert.equal(manifest.version, catalog.plugins[0].version);
    assert.deepEqual(readJson(join(draft, 'plugins', PLUGIN, '.claude-plugin', 'plugin.json')), manifest);
    assert.equal(readText(sourceManifest), sourceText);
    const files = readdirSync(draft, { recursive: true, withFileTypes: true }).filter(entry => !entry.isDirectory());
    assert.ok(files.length <= SUITE.budgets.maxFileCount);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('promotion counts the generated catalog against the budget and sorts by plugin name', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-marketplace-fixture-'));
  try {
    const source = join(workDir, 'source');
    const draft = join(workDir, 'draft');
    mkdirSync(join(source, 'suite'), { recursive: true });
    mkdirSync(join(source, 'modules'));
    for (const [dir, name] of [['a-dir', 'z-plugin'], ['z-dir', 'a-plugin']]) {
      const path = join(source, 'plugins', dir);
      mkdirSync(path, { recursive: true });
      writeFileSync(join(path, 'plugin.json'), JSON.stringify({ name, version: '0.0.0' }));
    }
    const suitePath = join(source, 'suite', 'suite.json');
    const suite = { release: { version: '1.2.3' }, budgets: { maxFileCount: 3 } };
    writeFileSync(suitePath, JSON.stringify(suite));
    assert.throws(() => assembleSuiteDraft(draft, source), /4 files, exceeding budgets\.maxFileCount \(3\)/u);

    suite.budgets.maxFileCount = 4;
    writeFileSync(suitePath, JSON.stringify(suite));
    assert.equal(assembleSuiteDraft(draft, source).marketplacePlugins, 2);
    assert.deepEqual(readJson(join(draft, CATALOG)).plugins, [
      { name: 'a-plugin', source: './z-dir', version: '1.2.3' },
      { name: 'z-plugin', source: './a-dir', version: '1.2.3' },
    ]);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('promotion restores dotfiles and lists them in the slot integrity manifest', () => {
  const workDir = mkdtempSync(join(tmpdir(), 'aperture-marketplace-promotion-'));
  try {
    const draft = join(workDir, 'draft');
    const promoted = join(workDir, 'promoted');
    const content = '{"plugins":[]}\n';
    mkdirSync(join(draft, 'plugins', '.claude-plugin'), { recursive: true });
    writeFileSync(join(draft, CATALOG), content);
    mkdirSync(join(promoted, 'manifest'), { recursive: true });
    const suitePath = join(promoted, 'suite.json');
    const manifestPath = join(promoted, 'manifest', 'files.json');
    writeFileSync(suitePath, JSON.stringify({ budgets: { maxFileCount: 3, fileCount: 2, totalBytes: 100 } }));
    writeFileSync(manifestPath, JSON.stringify({ fileCount: 0, totalBytes: 100, files: {} }));

    assert.equal(includeMarketplaceInPromotion(draft, promoted), 1);
    assert.equal(readText(join(promoted, CATALOG)), content);
    assert.deepEqual(readJson(manifestPath), {
      fileCount: 1,
      totalBytes: 100 + Buffer.byteLength(content),
      files: { [CATALOG.replaceAll('\\', '/')]: createHash('sha256').update(content).digest('hex') },
    });
    assert.deepEqual(readJson(suitePath).budgets, { maxFileCount: 3, fileCount: 3, totalBytes: 100 + Buffer.byteLength(content) });
    assert.equal(includeMarketplaceInPromotion(draft, promoted), 0);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
