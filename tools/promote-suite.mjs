import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

function readJson(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

function writeJson(path, value) {
  writeFileSync(path, `${JSON.stringify(value, null, 2)}\n`);
}

function listFiles(dir) {
  return readdirSync(dir, { recursive: true, withFileTypes: true }).filter(entry => !entry.isDirectory());
}

function checkFileBudget(fileCount, maxFileCount) {
  if (fileCount > maxFileCount) {
    throw new Error(`Suite has ${fileCount} files, exceeding budgets.maxFileCount (${maxFileCount})`);
  }
}

function generateMarketplace(pluginsDir, version) {
  const plugins = [];
  for (const entry of readdirSync(pluginsDir, { withFileTypes: true })) {
    if (!entry.isDirectory() || entry.name.startsWith('.')) continue;
    const pluginDir = join(pluginsDir, entry.name);
    const manifestPath = join(pluginDir, 'plugin.json');
    if (!existsSync(manifestPath)) continue;
    const manifest = readJson(manifestPath);
    if (version !== undefined) {
      manifest.version = version;
      writeJson(manifestPath, manifest);
      const compatPath = join(pluginDir, '.claude-plugin', 'plugin.json');
      if (existsSync(compatPath)) writeJson(compatPath, { ...readJson(compatPath), version });
    }
    plugins.push({
      name: manifest.name,
      source: `./${entry.name}`,
      description: manifest.description,
      version: manifest.version,
    });
  }
  plugins.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0);
  const catalogDir = join(pluginsDir, '.claude-plugin');
  mkdirSync(catalogDir, { recursive: true });
  writeJson(join(catalogDir, 'marketplace.json'), {
    name: 'aperture-harness',
    owner: { name: 'ThomasMichon' },
    metadata: {
      description: 'Local Copilot CLI plugin marketplace bundled with Aperture Harness',
      version,
    },
    plugins,
  });
  return plugins.length;
}

// The output directory is disposable. Pass it to `switchframe promote` only after assembly succeeds.
export function assembleSuiteDraft(outDir, repoRoot = REPO_ROOT) {
  const draftDir = resolve(outDir);
  rmSync(draftDir, { recursive: true, force: true });
  mkdirSync(draftDir, { recursive: true });
  cpSync(join(repoRoot, 'suite'), draftDir, { recursive: true });
  cpSync(join(repoRoot, 'modules'), join(draftDir, 'modules'), { recursive: true });

  const suite = readJson(join(draftDir, 'suite.json'));
  const sourcePlugins = join(repoRoot, 'plugins');
  let marketplacePlugins = 0;
  if (existsSync(sourcePlugins)) {
    const pluginsDir = join(draftDir, suite.marketplace?.path ?? 'plugins');
    cpSync(sourcePlugins, pluginsDir, { recursive: true });
    marketplacePlugins = generateMarketplace(pluginsDir, suite.release?.version);
  }

  checkFileBudget(listFiles(draftDir).length, suite.budgets?.maxFileCount);
  return { event: 'draft-assembled', draftDir, marketplacePlugins };
}

export function includeMarketplaceInPromotion(draftDir, promotedDir) {
  const suitePath = join(promotedDir, 'suite.json');
  const suite = readJson(suitePath);
  const pluginsDir = join(draftDir, suite.marketplace?.path ?? 'plugins');
  if (!existsSync(pluginsDir)) return 0;

  // Switchframe promotion skips dot directories. List their plugin files in the
  // existing integrity manifest so Switchframe verifies and installs them with the slot.
  const filesPath = join(promotedDir, suite.manifestDir ?? 'manifest', 'files.json');
  const manifest = readJson(filesPath);
  const missingFiles = listFiles(pluginsDir).flatMap(entry => {
    if (!entry.isFile()) return [];
    const source = join(entry.parentPath, entry.name);
    const rel = relative(draftDir, source).replaceAll('\\', '/');
    if (!rel.split('/').some(part => part.startsWith('.')) || Object.hasOwn(manifest.files, rel)) return [];
    return [{ source, rel }];
  });
  if (!missingFiles.length) return 0;
  checkFileBudget(listFiles(promotedDir).length + missingFiles.length, suite.budgets?.maxFileCount);

  let addedBytes = 0;
  for (const { source, rel } of missingFiles) {
    const bytes = readFileSync(source);
    const target = join(promotedDir, rel);
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, bytes);
    manifest.files[rel] = createHash('sha256').update(bytes).digest('hex');
    addedBytes += bytes.length;
  }
  manifest.fileCount += missingFiles.length;
  manifest.totalBytes += addedBytes;
  suite.budgets.fileCount += missingFiles.length;
  suite.budgets.totalBytes += addedBytes;
  writeJson(filesPath, manifest);
  writeJson(suitePath, suite);
  return missingFiles.length;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  if (args.length === 1 && args[0] !== '--include-marketplace') {
    console.log(JSON.stringify(assembleSuiteDraft(args[0])));
  } else if (args.length === 3 && args[0] === '--include-marketplace') {
    const marketplaceFilesAdded = includeMarketplaceInPromotion(args[1], args[2]);
    console.log(JSON.stringify({ event: 'marketplace-included', marketplaceFilesAdded }));
  } else {
    console.error('Usage: node tools/promote-suite.mjs <output-draft-dir> | --include-marketplace <draft-dir> <promoted-dir>');
    process.exit(1);
  }
}
