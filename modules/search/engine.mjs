import { createHash } from 'node:crypto';
import {
  closeSync, constants as fsConstants, existsSync, fstatSync, lstatSync, openSync,
  readdirSync, readSync, realpathSync, statSync,
} from 'node:fs';
import { dirname, extname, join, relative, resolve, sep } from 'node:path';
import {
  DEFAULT_CHUNK_LINES, DEFAULT_CHUNK_OVERLAP_LINES, DEFAULT_EMBEDDING_DIMENSIONS,
  DEFAULT_MAX_CHUNK_CHARS, DEFAULT_MAX_DOCS, DEFAULT_MAX_FILE_BYTES,
  DEFAULT_MAX_FILES_PER_CORPUS, SearchError,
} from './protocol.mjs';

const DEFAULT_EXCLUDE_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.venv', '__pycache__', '.next', 'target']);
const STOP_WORDS = new Set([
  'the', 'and', 'for', 'that', 'this', 'with', 'from', 'are', 'was', 'were',
  'have', 'has', 'had', 'not', 'but', 'you', 'your', 'its', 'into', 'than',
  'then', 'they', 'them', 'there', 'their', 'what', 'when', 'where', 'which',
  'while', 'will', 'would', 'could', 'should', 'can', 'all', 'any', 'each',
]);

/**
 * Code- and prose-aware tokenizer: splits camelCase, PascalCase, snake_case,
 * kebab-case, and punctuation into normalized lowercase terms.
 */
export function tokenize(text) {
  if (typeof text !== 'string' || !text) return [];
  const expanded = text
    .replace(/([a-z0-9])([A-Z])/gu, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/gu, '$1 $2')
    .toLowerCase();
  const raw = expanded.match(/[a-z0-9]{2,}/gu);
  if (!raw) return [];
  const out = [];
  for (const tok of raw) {
    if (STOP_WORDS.has(tok)) continue;
    out.push(tok);
  }
  return out;
}

/**
 * Deterministic zero-dependency feature-hashing vector embedder (token + char 3-gram projection).
 * Provides fast, offline semantic/fuzzy cosine similarity and topic clustering without native
 * bindings or external packages; external HTTP embedding endpoints can override it when configured.
 */
export function hashEmbedText(text, dimensions = DEFAULT_EMBEDDING_DIMENSIONS) {
  const vec = new Float32Array(dimensions);
  const tokens = tokenize(text);
  if (tokens.length === 0) return vec;

  const project = (feature, weight) => {
    let h1 = 2166136261;
    let h2 = 5381;
    for (let i = 0; i < feature.length; i++) {
      const c = feature.charCodeAt(i);
      h1 = Math.imul(h1 ^ c, 16777619) >>> 0;
      h2 = (Math.imul(h2, 33) ^ c) >>> 0;
    }
    const idx = h1 % dimensions;
    // Use an upper mixed bit of h2 so sign is decorrelated from idx's low bits for power-of-two dimensions.
    const sign = ((h2 >>> 16) & 1) === 0 ? 1 : -1;
    vec[idx] += sign * weight;
  };

  for (const tok of tokens) {
    project(`t:${tok}`, 2.0);
    if (tok.length >= 4) {
      const padded = `^${tok}$`;
      for (let i = 0; i <= padded.length - 3; i++) {
        project(`g:${padded.slice(i, i + 3)}`, 0.5);
      }
    }
  }

  let normSq = 0;
  for (let i = 0; i < dimensions; i++) normSq += vec[i] * vec[i];
  if (normSq > 0) {
    const inv = 1 / Math.sqrt(normSq);
    for (let i = 0; i < dimensions; i++) vec[i] *= inv;
  }
  return vec;
}

export function normalizeVector(raw, expectedDims = null) {
  if (!Array.isArray(raw) && !(raw instanceof Float32Array)) {
    throw new SearchError('embedder-error', 'Embedding provider returned a non-vector result');
  }
  if (expectedDims !== null && raw.length !== expectedDims) {
    throw new SearchError('embedder-error', `Embedding dimension mismatch: expected ${expectedDims}, got ${raw.length}`);
  }
  const vec = new Float32Array(raw.length);
  let normSq = 0;
  for (let i = 0; i < raw.length; i++) {
    const v = Number(raw[i]);
    if (!Number.isFinite(v)) {
      throw new SearchError('embedder-error', 'Embedding vector contains non-finite value');
    }
    vec[i] = v;
    normSq += v * v;
  }
  if (normSq > 0) {
    const inv = 1 / Math.sqrt(normSq);
    for (let i = 0; i < vec.length; i++) vec[i] *= inv;
  }
  return vec;
}

export function cosineSimilarity(a, b) {
  if (!a || !b || a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  for (let i = 0; i < a.length; i++) dot += a[i] * b[i];
  return dot;
}

async function readBoundedJsonResponse(res, maxBytes, errorCode = 'embedder-error') {
  if (!res.body || typeof res.body.getReader !== 'function') {
    const data = await res.json();
    const serialized = JSON.stringify(data);
    if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
      throw new SearchError(errorCode, `HTTP response exceeded ${maxBytes} bytes`);
    }
    return data;
  }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const buf = Buffer.from(value);
      total += buf.length;
      if (total > maxBytes) {
        try { await reader.cancel(); } catch {}
        throw new SearchError(errorCode, `HTTP response exceeded ${maxBytes} bytes`);
      }
      chunks.push(buf);
    }
  } finally {
    try { reader.releaseLock(); } catch {}
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new SearchError(errorCode, 'Embedding response contained invalid JSON');
  }
}

export function formatSearchDocId(corpusId, relPath, startLine = 1, endLine = 1, fragment = 0) {
  const c = encodeURIComponent(String(corpusId));
  const p = encodeURIComponent(String(relPath));
  return fragment > 0 ? `${c}::${p}::${startLine}-${endLine}#${fragment}` : `${c}::${p}::${startLine}-${endLine}`;
}

/**
 * Builds an OpenAI-compatible HTTP embedder using on-demand auth (e.g. Vault token),
 * enforcing HTTPS-only endpoints, rejecting redirects, bounding response sizes,
 * and batching inputs by count & serialized JSON payload size.
 */
export function createHttpEmbedder({
  endpoint,
  model = null,
  dimensions = null,
  timeoutMs = 15_000,
  maxBatchItems = 64,
  maxBatchBytes = 256 * 1024,
  maxResponseBytes = 4 * 1024 * 1024,
  maxConcurrency = 2,
  getAuthHeader = null,
  fetchImpl = globalThis.fetch,
} = {}) {
  if (!endpoint || typeof endpoint !== 'string') throw new SearchError('invalid-config', 'HTTP embedder requires endpoint');
  let parsedEndpoint;
  try { parsedEndpoint = new URL(endpoint.trim()); }
  catch { throw new SearchError('invalid-config', 'HTTP embedder endpoint must be a valid URL'); }
  if (parsedEndpoint.protocol !== 'https:') {
    throw new SearchError('invalid-config', `HTTP embedder endpoint must use https:// (got "${parsedEndpoint.origin}")`);
  }
  const safeEndpoint = parsedEndpoint.toString();
  if (typeof fetchImpl !== 'function') throw new SearchError('embedder-error', 'Global fetch is unavailable');

  async function requestBatch(batchTexts, authHeaders) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    timer.unref?.();
    try {
      const bodyObj = { input: batchTexts };
      if (model) bodyObj.model = model;
      const bodyJson = JSON.stringify(bodyObj);
      if (Buffer.byteLength(bodyJson, 'utf8') > maxBatchBytes) {
        throw new SearchError('embedder-error', `Embedding request batch exceeds maxBatchBytes (${maxBatchBytes})`);
      }
      const res = await fetchImpl(safeEndpoint, {
        method: 'POST',
        headers: authHeaders,
        body: bodyJson,
        redirect: 'error',
        signal: controller.signal,
      });
      if (!res.ok) {
        // Cancel unused upstream error body so private indexed text echoed by providers is never exposed.
        try { await res.body?.cancel?.(); } catch {}
        throw new SearchError('embedder-error', `Embedding HTTP ${res.status}`);
      }
      const data = await readBoundedJsonResponse(res, maxResponseBytes, 'embedder-error');
      const rows = Array.isArray(data?.data) ? data.data : (Array.isArray(data?.embeddings) ? data.embeddings : null);
      if (!rows || rows.length !== batchTexts.length) {
        throw new SearchError('embedder-error', `Embedding response count mismatch (expected ${batchTexts.length})`);
      }
      const anyIndexed = rows.some(r => r && typeof r === 'object' && !Array.isArray(r) && r.index !== undefined);
      let vectors;
      if (anyIndexed) {
        vectors = new Array(batchTexts.length);
        const seen = new Set();
        for (const row of rows) {
          if (!row || typeof row !== 'object' || Array.isArray(row) || !Number.isInteger(row.index)
            || row.index < 0 || row.index >= batchTexts.length || seen.has(row.index)) {
            throw new SearchError('embedder-error', 'Embedding response contains invalid, missing, or duplicate index');
          }
          seen.add(row.index);
          vectors[row.index] = normalizeVector(row.embedding, dimensions);
        }
      } else {
        vectors = rows.map(row => normalizeVector(Array.isArray(row) ? row : row?.embedding, dimensions));
      }
      // Enforce consistent vector length across the batch even when dimensions were inferred.
      const inferredDim = dimensions ?? (vectors[0]?.length || 0);
      if (inferredDim <= 0 || vectors.some(v => !v || v.length !== inferredDim)) {
        throw new SearchError('embedder-error', 'Embedding response returned inconsistent or empty vector dimensions');
      }
      return vectors;
    } finally {
      clearTimeout(timer);
    }
  }

  return async function embedBatch(texts) {
    if (!texts.length) return [];
    const envelopeBytes = Buffer.byteLength(JSON.stringify(model ? { input: [], model } : { input: [] }), 'utf8');
    const batches = [];
    let current = [];
    let currentBytes = envelopeBytes;
    for (const raw of texts) {
      const text = String(raw ?? '');
      const itemBytes = Buffer.byteLength(JSON.stringify(text), 'utf8') + (current.length > 0 ? 1 : 0);
      if (envelopeBytes + Buffer.byteLength(JSON.stringify(text), 'utf8') > maxBatchBytes) {
        throw new SearchError('embedder-error', `Single embedding input exceeds maxBatchBytes (${maxBatchBytes})`);
      }
      if (current.length > 0 && (current.length >= maxBatchItems || currentBytes + itemBytes > maxBatchBytes)) {
        batches.push(current);
        current = [];
        currentBytes = envelopeBytes;
      }
      const sepBytes = current.length > 0 ? 1 : 0;
      current.push(text);
      currentBytes += Buffer.byteLength(JSON.stringify(text), 'utf8') + sepBytes;
    }
    if (current.length > 0) batches.push(current);

    const headers = { 'content-type': 'application/json' };
    if (typeof getAuthHeader === 'function') {
      const auth = await getAuthHeader();
      if (auth?.headerName && auth?.headerValue) {
        headers[auth.headerName] = auth.headerValue;
      }
    }

    const results = new Array(batches.length);
    const workers = Math.max(1, Math.min(maxConcurrency, batches.length));
    let cursor = 0;
    await Promise.all(Array.from({ length: workers }, async () => {
      while (cursor < batches.length) {
        const idx = cursor++;
        results[idx] = await requestBatch(batches[idx], headers);
      }
    }));

    const flattened = [];
    for (const part of results) {
      for (const vec of part) flattened.push(vec);
    }
    // Enforce one consistent vector dimension across ALL batches even when dimensions were inferred.
    if (flattened.length > 0) {
      const expectedDim = dimensions ?? flattened[0].length;
      if (expectedDim <= 0 || flattened.some(v => !v || v.length !== expectedDim)) {
        throw new SearchError('embedder-error', 'Embedding batches returned inconsistent vector dimensions');
      }
    }
    return flattened;
  };
}

function verifyOpenedFdWithinRoot(fd, expectedRealTarget, realRoot) {
  if (process.platform === 'linux') {
    try {
      const fdPath = realpathSync(`/proc/self/fd/${fd}`);
      if (!isContainedInRoot(fdPath, realRoot)) return false;
    } catch {
      return false;
    }
  }
  try {
    const postReal = realpathSync(expectedRealTarget);
    if (!isContainedInRoot(postReal, realRoot)) return false;
  } catch {
    return false;
  }
  return true;
}

function readRegularFileBounded(targetPath, realRoot, maxFileBytes) {
  let realTarget;
  try { realTarget = realpathSync(targetPath); }
  catch { return null; }
  if (!isContainedInRoot(realTarget, realRoot)) return null;
  let preStat;
  try { preStat = lstatSync(realTarget); }
  catch { return null; }
  if (!preStat.isFile()) return null;

  // Use O_NOFOLLOW + O_NONBLOCK so a concurrently swapped symlink or FIFO can never escape or block the event loop.
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0) | (fsConstants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = openSync(realTarget, flags);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > maxFileBytes) return null;
    if (st.ino !== preStat.ino || st.dev !== preStat.dev) return null;
    if (!verifyOpenedFdWithinRoot(fd, realTarget, realRoot)) return null;
    const cap = maxFileBytes + 1;
    const buf = Buffer.allocUnsafe(Math.min(st.size + 1, cap));
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, total);
      if (n <= 0) break;
      total += n;
    }
    if (total === 0 || total > maxFileBytes) return null;
    return { buf: buf.subarray(0, total), bytes: total };
  } finally {
    closeSync(fd);
  }
}

function isBinaryBuffer(buf) {
  const sample = Math.min(buf.length, 4096);
  for (let i = 0; i < sample; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function isContainedInRoot(realCandidate, realRoot) {
  if (realCandidate === realRoot) return true;
  const prefix = realRoot.endsWith(sep) ? realRoot : `${realRoot}${sep}`;
  return realCandidate.startsWith(prefix);
}

export function* iterateChunksByLines(text, {
  chunkLines = DEFAULT_CHUNK_LINES,
  chunkOverlapLines = DEFAULT_CHUNK_OVERLAP_LINES,
  maxChunkChars = DEFAULT_MAX_CHUNK_CHARS,
} = {}) {
  const lines = String(text || '').split(/\r?\n/u);
  if (lines.length === 0) return;
  const step = Math.max(1, chunkLines - chunkOverlapLines);
  for (let start = 0; start < lines.length; start += step) {
    const end = Math.min(lines.length, start + chunkLines);
    const body = lines.slice(start, end).join('\n');
    if (body.trim()) {
      if (body.length <= maxChunkChars) {
        yield { startLine: start + 1, endLine: end, fragment: 0, text: body };
      } else {
        // Yield bounded fragments lazily without materializing unbounded chunks.
        let fragIdx = 0;
        for (let off = 0; off < body.length; off += maxChunkChars) {
          const slice = body.slice(off, off + maxChunkChars);
          if (slice.trim()) {
            yield { startLine: start + 1, endLine: end, fragment: fragIdx++, text: slice };
          }
        }
      }
    }
    if (end >= lines.length) break;
  }
}

export function chunkTextByLines(text, opts = {}) {
  return [...iterateChunksByLines(text, opts)];
}

function makeSnippet(text, queryTerms, maxChars = 240) {
  const lines = String(text || '').split(/\r?\n/u);
  const termSet = new Set(queryTerms);
  let bestIdx = 0;
  let bestHits = -1;
  for (let i = 0; i < lines.length; i++) {
    const toks = tokenize(lines[i]);
    let hits = 0;
    for (const t of toks) if (termSet.has(t)) hits += 1;
    if (hits > bestHits) {
      bestHits = hits;
      bestIdx = i;
    }
  }
  const slice = lines.slice(Math.max(0, bestIdx - 1), Math.min(lines.length, bestIdx + 3)).join('\n').trim();
  if (slice.length <= maxChars) return slice;
  return `${slice.slice(0, Math.max(0, maxChars - 1))}…`;
}

/**
 * Ephemeral, in-memory hybrid BM25 + semantic vector search engine.
 * Holds zero durable disk state; rebuilt deterministically from read-only corpus mounts
 * and/or Gateway central state on startup or explicit `reindex`.
 */
export function createSearchEngine({
  chunkLines = DEFAULT_CHUNK_LINES,
  chunkOverlapLines = DEFAULT_CHUNK_OVERLAP_LINES,
  maxDocs = DEFAULT_MAX_DOCS,
  gatewayReservedDocs = 0,
  maxChunkChars = DEFAULT_MAX_CHUNK_CHARS,
  embeddingMode = 'hash-ngram',
  embeddingDimensions = DEFAULT_EMBEDDING_DIMENSIONS,
  embedder = null,
  k1 = 1.5,
  b = 0.75,
  nowIso = () => new Date().toISOString(),
} = {}) {
  const docs = new Map(); // docId -> { docId, corpusId, path, title, startLine, endLine, sha256, text, tokenCount, termFreqs, vector, metadata }
  const postings = new Map(); // term -> Map(docId -> tf)
  const corpusStats = new Map(); // corpusId -> { corpusId, kind, docCount, fileCount, skippedFiles, indexedAt, rootPath? }
  let totalTokens = 0;
  let lastIndexedAt = null;
  let activeEmbedDims = embeddingMode === 'none' ? 0 : (embeddingDimensions ?? 0);
  const reservedGwDocs = Math.max(0, Math.min(Math.floor(maxDocs / 2), Number.isInteger(gatewayReservedDocs) ? gatewayReservedDocs : 0));

  function computeAvailableCapacity(corpusId, replaceCorpus) {
    let existingCorpusCount = 0;
    let nonGatewayCount = 0;
    for (const doc of docs.values()) {
      if (doc.corpusId === corpusId) existingCorpusCount += 1;
      if (doc.corpusId !== 'gateway-state') nonGatewayCount += 1;
    }
    const baseRemaining = Math.max(0, maxDocs - (docs.size - (replaceCorpus ? existingCorpusCount : 0)));
    if (corpusId === 'gateway-state' || reservedGwDocs === 0) return baseRemaining;
    const localCap = Math.max(1, maxDocs - reservedGwDocs);
    const localUsedAfterClear = nonGatewayCount - (replaceCorpus ? existingCorpusCount : 0);
    return Math.min(baseRemaining, Math.max(0, localCap - localUsedAfterClear));
  }

  async function computeVectors(texts, { skipEmbeddings = false } = {}) {
    if (skipEmbeddings || embeddingMode === 'none' || texts.length === 0) return texts.map(() => null);
    if (typeof embedder === 'function') {
      const vecs = await embedder(texts);
      if (vecs.length > 0 && vecs[0]) activeEmbedDims = vecs[0].length;
      return vecs;
    }
    if (embeddingMode === 'hash-ngram') {
      const dims = embeddingDimensions || DEFAULT_EMBEDDING_DIMENSIONS;
      activeEmbedDims = dims;
      return texts.map(t => hashEmbedText(t, dims));
    }
    return texts.map(() => null);
  }

  function removeDocInternal(docId) {
    const prev = docs.get(docId);
    if (!prev) return;
    totalTokens = Math.max(0, totalTokens - prev.tokenCount);
    for (const term of prev.termFreqs.keys()) {
      const post = postings.get(term);
      if (post) {
        post.delete(docId);
        if (post.size === 0) postings.delete(term);
      }
    }
    docs.delete(docId);
  }

  function clearCorpus(corpusId) {
    for (const [docId, doc] of docs.entries()) {
      if (doc.corpusId === corpusId) removeDocInternal(docId);
    }
    corpusStats.delete(corpusId);
  }

  async function upsertDocuments(corpusId, rawDocs, { kind = 'custom', rootPath = null, fileCount = null, skippedFiles = 0, truncatedByMaxDocs = false, skipEmbeddings = false, replaceCorpus = true } = {}) {
    // Compute vectors and build replacement records BEFORE mutating the live index
    // so a failed embedding call never erases previously searchable documents.
    const availableCapacity = computeAvailableCapacity(corpusId, replaceCorpus);
    const bounded = rawDocs.slice(0, availableCapacity);
    const textsToEmbed = bounded.map(d => `${d.title || ''} ${d.path || ''}\n${d.text || ''}`);
    const vectors = await computeVectors(textsToEmbed, { skipEmbeddings });

    const staged = [];
    for (let i = 0; i < bounded.length; i++) {
      const item = bounded[i];
      const text = String(item.text || '');
      const tokens = tokenize(`${item.title || ''} ${item.path || ''} ${text}`);
      const termFreqs = new Map();
      for (const tok of tokens) termFreqs.set(tok, (termFreqs.get(tok) || 0) + 1);
      const sha256 = createHash('sha256').update(text, 'utf8').digest('hex').slice(0, 16);
      const docId = item.docId || formatSearchDocId(corpusId, item.path || 'doc', item.startLine || 1, item.endLine || 1, item.fragment || 0);
      staged.push({
        docId,
        corpusId,
        path: item.path || docId,
        title: item.title || null,
        startLine: item.startLine || 1,
        endLine: item.endLine || 1,
        sha256,
        text,
        tokenCount: tokens.length,
        termFreqs,
        vector: vectors[i] || null,
        metadata: item.metadata && typeof item.metadata === 'object' ? { ...item.metadata } : {},
      });
    }

    // Commit synchronously with zero intervening await.
    if (replaceCorpus) clearCorpus(corpusId);
    let added = 0;
    for (const record of staged) {
      removeDocInternal(record.docId);
      docs.set(record.docId, record);
      totalTokens += record.tokenCount;
      for (const [term, tf] of record.termFreqs.entries()) {
        let post = postings.get(term);
        if (!post) {
          post = new Map();
          postings.set(term, post);
        }
        post.set(record.docId, tf);
      }
      added += 1;
    }

    const indexedAt = nowIso();
    lastIndexedAt = indexedAt;
    const stats = {
      corpusId,
      kind,
      docCount: added,
      fileCount: fileCount ?? added,
      skippedFiles,
      truncatedByMaxDocs: Boolean(truncatedByMaxDocs) || rawDocs.length > bounded.length,
      indexedAt,
      ...(rootPath ? { rootPath } : {}),
    };
    corpusStats.set(corpusId, stats);
    return stats;
  }

  /**
   * Walks a mounted read-only directory safely (rejecting symlink escapes outside root,
   * skipping binary files and excluded dirs) and indexes line-bounded chunks.
   */
  async function indexDirectoryCorpus(corpusSpec, { skipEmbeddings = false } = {}) {
    const corpusId = corpusSpec.id;
    const rootDir = resolve(corpusSpec.containerPath);
    const unavailableResult = reason => {
      const prev = corpusStats.get(corpusId);
      const retained = Boolean(prev && prev.docCount > 0);
      const rec = {
        corpusId,
        kind: 'directory',
        rootPath: rootDir,
        available: false,
        error: reason,
        retainedPreviousSnapshot: retained,
        docCount: retained ? prev.docCount : 0,
        fileCount: retained ? prev.fileCount : 0,
        skippedFiles: 0,
        indexedAt: nowIso(),
      };
      if (!retained) corpusStats.set(corpusId, rec);
      return rec;
    };
    if (!existsSync(rootDir)) {
      return unavailableResult('root-not-found');
    }
    let realRoot;
    try {
      realRoot = realpathSync(rootDir);
      if (!statSync(realRoot).isDirectory()) {
        return unavailableResult('root-not-directory');
      }
      // Verify the configured root directory itself is readable before replacing any existing index.
      readdirSync(realRoot, { withFileTypes: true });
    } catch {
      return unavailableResult('root-unreadable');
    }
    const excludeSet = new Set(Array.isArray(corpusSpec.excludeDirs) && corpusSpec.excludeDirs.length ? corpusSpec.excludeDirs : DEFAULT_EXCLUDE_DIRS);
    const allowedExts = Array.isArray(corpusSpec.extensions) && corpusSpec.extensions.length
      ? new Set(corpusSpec.extensions.map(e => e.toLowerCase()))
      : null;
    const maxFileBytes = corpusSpec.maxFileBytes || DEFAULT_MAX_FILE_BYTES;
    const maxFiles = corpusSpec.maxFiles || DEFAULT_MAX_FILES_PER_CORPUS;

    const docBudget = computeAvailableCapacity(corpusId, true);
    const maxVisitedEntries = corpusSpec.maxVisitedEntries || Math.max(maxFiles * 10, 5000);
    const maxReadBytes = corpusSpec.maxReadBytes || Math.max(maxFiles * 32 * 1024, 32 * 1024 * 1024);
    const collectedDocs = [];
    let fileCount = 0;
    let skippedFiles = 0;
    let visitedEntries = 0;
    let totalReadBytes = 0;
    let hitDocBudget = false;
    let scanBudgetReached = false;
    const stack = [realRoot];

    while (stack.length > 0 && fileCount < maxFiles && !hitDocBudget && !scanBudgetReached) {
      const current = stack.pop();
      let entries;
      try { entries = readdirSync(current, { withFileTypes: true }); }
      catch { skippedFiles += 1; continue; }
      entries.sort((a, b) => a.name.localeCompare(b.name));

      for (const entry of entries) {
        if (fileCount >= maxFiles || hitDocBudget) break;
        if (visitedEntries >= maxVisitedEntries || totalReadBytes >= maxReadBytes) {
          scanBudgetReached = true;
          break;
        }
        visitedEntries += 1;
        const full = join(current, entry.name);
        let lstat;
        try { lstat = lstatSync(full); }
        catch { skippedFiles += 1; continue; }

        if (lstat.isSymbolicLink()) {
          // Never follow symlinks escaping the mounted corpus root or pointing into excluded directories.
          let targetReal;
          try { targetReal = realpathSync(full); }
          catch { skippedFiles += 1; continue; }
          if (!isContainedInRoot(targetReal, realRoot)) {
            skippedFiles += 1;
            continue;
          }
          const targetRelSegments = relative(realRoot, targetReal).split(/[\\/]+/u);
          if (targetRelSegments.slice(0, -1).some(seg => excludeSet.has(seg))) {
            skippedFiles += 1;
            continue;
          }
          // Skip symlinked directories to avoid cycles.
          try {
            if (statSync(targetReal).isDirectory()) { skippedFiles += 1; continue; }
          } catch { skippedFiles += 1; continue; }
        }

        if (lstat.isDirectory()) {
          if (excludeSet.has(entry.name)) continue;
          let dirReal;
          try { dirReal = realpathSync(full); }
          catch { skippedFiles += 1; continue; }
          if (!isContainedInRoot(dirReal, realRoot)) { skippedFiles += 1; continue; }
          stack.push(dirReal);
          continue;
        }
        if (!lstat.isFile() && !lstat.isSymbolicLink()) continue;

        const ext = extname(entry.name).toLowerCase();
        if (allowedExts && !allowedExts.has(ext)) {
          skippedFiles += 1;
          continue;
        }
        let readRes;
        try { readRes = readRegularFileBounded(full, realRoot, maxFileBytes); }
        catch { readRes = null; }
        if (!readRes) {
          skippedFiles += 1;
          continue;
        }
        totalReadBytes += readRes.bytes;
        if (isBinaryBuffer(readRes.buf)) {
          skippedFiles += 1;
          continue;
        }

        fileCount += 1;
        const relPath = relative(realRoot, full).replaceAll('\\', '/');
        const text = readRes.buf.toString('utf8');
        for (const ch of iterateChunksByLines(text, { chunkLines, chunkOverlapLines, maxChunkChars })) {
          if (collectedDocs.length >= docBudget) {
            hitDocBudget = true;
            break;
          }
          collectedDocs.push({
            docId: formatSearchDocId(corpusId, relPath, ch.startLine, ch.endLine, ch.fragment),
            path: relPath,
            title: relPath,
            startLine: ch.startLine,
            endLine: ch.endLine,
            text: ch.text,
            metadata: { ext: ext || null, bytes: readRes.bytes, ...(ch.fragment > 0 ? { fragment: ch.fragment } : {}) },
          });
        }
      }
    }

    const stats = await upsertDocuments(corpusId, collectedDocs, {
      kind: 'directory',
      rootPath: realRoot,
      fileCount,
      skippedFiles,
      truncatedByMaxDocs: hitDocBudget,
      skipEmbeddings,
      replaceCorpus: true,
    });
    stats.available = true;
    if (scanBudgetReached) stats.scanBudgetReached = true;
    return stats;
  }

  /**
   * Indexes Gateway central state entities (assets, tasks, sessions, handoffs)
   * into the synthetic `gateway-state` corpus so agents can query fleet context alongside files.
   */
  async function indexGatewayState({ assets = [], tasks = [], sessions = [], handoffs = [] } = {}, { skipEmbeddings = false } = {}) {
    const gwDocs = [];
    for (const a of assets) {
      gwDocs.push({
        docId: `gateway-state:asset:${a.assetId}`,
        path: `assets/${a.machineId}/${a.path || a.assetId}`,
        title: `asset ${a.kind || 'workspace'} ${a.repo || a.path || a.assetId}`,
        text: JSON.stringify({
          assetId: a.assetId, machineId: a.machineId, kind: a.kind, path: a.path,
          repo: a.repo, branch: a.branch, owner: a.owner, tags: a.tags, metadata: a.metadata,
        }),
        metadata: { entityKind: 'asset', assetId: a.assetId, machineId: a.machineId, repo: a.repo || null },
      });
    }
    for (const t of tasks) {
      const payload = t.payload && typeof t.payload === 'object' ? t.payload : {};
      const payloadParts = [];
      for (const field of ['description', 'prompt', 'summary', 'body', 'question', 'details', 'instructions']) {
        if (typeof payload[field] === 'string' && payload[field].trim()) payloadParts.push(payload[field].trim());
      }
      if (payloadParts.length === 0 && Object.keys(payload).length > 0) {
        payloadParts.push(JSON.stringify(payload).slice(0, 2048));
      }
      const descText = [t.description, ...payloadParts].filter(Boolean).join('\n');
      gwDocs.push({
        docId: `gateway-state:task:${t.taskId}`,
        path: `tasks/${t.taskId}`,
        title: t.title || t.taskId,
        text: `${t.title || ''}\n${descText}\nstatus: ${t.status} capabilities: ${(t.requiredCapabilities || []).join(' ')}`,
        metadata: { entityKind: 'task', taskId: t.taskId, status: t.status, targetMachineId: t.targetMachineId || null },
      });
    }
    for (const s of sessions) {
      gwDocs.push({
        docId: `gateway-state:session:${s.sessionId}`,
        path: `sessions/${s.sessionId}`,
        title: s.title || s.sessionId,
        text: `${s.title || ''}\n${s.activity || ''}\nmachine: ${s.machineId} status: ${s.status} provider: ${s.provider || s.backend || ''}`,
        metadata: { entityKind: 'session', sessionId: s.sessionId, machineId: s.machineId, status: s.status },
      });
    }
    for (const h of handoffs) {
      const hTitle = h.title || h.payload?.summary || h.summary || h.handoffId;
      const hSummary = h.payload?.summary || h.summary || '';
      const hNext = h.payload?.nextSteps || '';
      const srcSession = h.sourceSessionId || h.fromSessionId || '';
      gwDocs.push({
        docId: `gateway-state:handoff:${h.handoffId}`,
        path: `handoffs/${h.handoffId}`,
        title: hTitle,
        text: `${hTitle}\n${hSummary}\n${hNext}\nstatus: ${h.status} from: ${srcSession} sourceMachine: ${h.sourceMachineId || ''} targetMachine: ${h.targetMachineId || ''}`,
        metadata: { entityKind: 'handoff', handoffId: h.handoffId, status: h.status, sourceSessionId: srcSession || null },
      });
    }
    return upsertDocuments('gateway-state', gwDocs, {
      kind: 'gateway-state',
      fileCount: gwDocs.length,
      skipEmbeddings,
      replaceCorpus: true,
    });
  }

  function bm25ScoreAll(queryTerms, corpusFilter) {
    if (docs.size === 0) return { scores: new Map(), visibleDocCount: 0 };
    // Scope N, avgdl, and df strictly to visible corpora so hidden corpora never affect scores or counts.
    let visibleDocCount = 0;
    let visibleTokens = 0;
    if (!corpusFilter) {
      visibleDocCount = docs.size;
      visibleTokens = totalTokens;
    } else {
      for (const doc of docs.values()) {
        if (!corpusFilter.has(doc.corpusId)) continue;
        visibleDocCount += 1;
        visibleTokens += doc.tokenCount;
      }
    }
    if (visibleDocCount === 0 || queryTerms.length === 0) return { scores: new Map(), visibleDocCount };
    const avgdl = visibleTokens / visibleDocCount || 1;
    const uniqueTerms = [...new Set(queryTerms)];
    const scores = new Map();

    for (const term of uniqueTerms) {
      const post = postings.get(term);
      if (!post || post.size === 0) continue;
      let visiblePostings = null;
      let df = 0;
      if (!corpusFilter) {
        df = post.size;
      } else {
        visiblePostings = [];
        for (const [docId, tf] of post.entries()) {
          const doc = docs.get(docId);
          if (!doc || !corpusFilter.has(doc.corpusId)) continue;
          visiblePostings.push([docId, tf, doc]);
        }
        df = visiblePostings.length;
      }
      if (df === 0) continue;
      const idf = Math.log(1 + (visibleDocCount - df + 0.5) / (df + 0.5));
      const iter = visiblePostings
        ? visiblePostings
        : [...post.entries()].map(([docId, tf]) => [docId, tf, docs.get(docId)]);
      for (const [docId, tf, doc] of iter) {
        if (!doc) continue;
        const denom = tf + k1 * (1 - b + b * (doc.tokenCount / avgdl));
        const s = idf * ((tf * (k1 + 1)) / (denom || 1));
        const cur = scores.get(docId) || { score: 0, matchedTerms: [] };
        cur.score += s;
        cur.matchedTerms.push(term);
        scores.set(docId, cur);
      }
    }
    return { scores, visibleDocCount };
  }

  async function search({
    query,
    mode = 'hybrid',
    corpusIds = null,
    limit = 10,
    minScore = 0,
    minSemanticScore = 0.08,
    includeText = false,
  } = {}) {
    if (typeof query !== 'string' || !query.trim()) {
      throw new SearchError('invalid-input', 'search query must be a non-empty string');
    }
    if (!['hybrid', 'lexical', 'semantic'].includes(mode)) {
      throw new SearchError('invalid-input', `Invalid search mode "${String(mode)}" (expected: hybrid | lexical | semantic)`);
    }
    const maxHits = Math.max(1, Math.min(100, Number.isInteger(limit) ? limit : 10));
    const corpusFilter = Array.isArray(corpusIds) && corpusIds.length > 0 ? new Set(corpusIds.map(String)) : null;
    const queryTerms = tokenize(query);

    // Skip calling the embedding provider when no visible document has a vector (e.g. lexical-only Gateway corpus).
    let hasVisibleVectors = false;
    if ((mode === 'hybrid' || mode === 'semantic') && embeddingMode !== 'none') {
      for (const doc of docs.values()) {
        if (corpusFilter && !corpusFilter.has(doc.corpusId)) continue;
        if (doc.vector && doc.vector.length > 0) { hasVisibleVectors = true; break; }
      }
    }

    // Compute query embedding BEFORE reading the index so lexical BM25 and semantic cosine
    // always evaluate the exact same consistent index snapshot without an intervening await.
    // For hybrid queries, fall back to BM25 if the remote embedder is temporarily unavailable;
    // explicitly semantic queries still surface the embedder error.
    let qVec = null;
    let semanticFallback = false;
    if (hasVisibleVectors) {
      try {
        const [vec] = await computeVectors([query]);
        qVec = vec || null;
      } catch (err) {
        if (mode === 'semantic') throw err;
        semanticFallback = true;
      }
    }

    let visibleDocCount = 0;
    let lexMap = new Map();
    if (mode === 'semantic') {
      if (!corpusFilter) {
        visibleDocCount = docs.size;
      } else {
        for (const doc of docs.values()) if (corpusFilter.has(doc.corpusId)) visibleDocCount += 1;
      }
    } else {
      const bm = bm25ScoreAll(queryTerms, corpusFilter);
      lexMap = bm.scores;
      visibleDocCount = bm.visibleDocCount;
    }
    const lexRanked = [...lexMap.entries()].sort((a, b) => b[1].score - a[1].score);

    const semMap = new Map();
    let usedSemantic = false;
    if (qVec) {
      usedSemantic = true;
      for (const doc of docs.values()) {
        if (corpusFilter && !corpusFilter.has(doc.corpusId)) continue;
        if (!doc.vector || doc.vector.length !== qVec.length) continue;
        const sim = cosineSimilarity(qVec, doc.vector);
        if (sim >= minSemanticScore) semMap.set(doc.docId, sim);
      }
    }
    const semRanked = [...semMap.entries()].sort((a, b) => b[1] - a[1]);

    // Fuse lexical and semantic rankings using Reciprocal Rank Fusion (RRF, k=60).
    const rrfK = 60;
    const fused = new Map();
    if (mode === 'lexical' || !usedSemantic) {
      for (const [docId, info] of lexRanked) {
        fused.set(docId, {
          score: info.score,
          lexicalScore: info.score,
          semanticScore: 0,
          matchedTerms: info.matchedTerms,
        });
      }
    } else if (mode === 'semantic') {
      for (const [docId, sim] of semRanked) {
        fused.set(docId, {
          score: sim,
          lexicalScore: 0,
          semanticScore: sim,
          matchedTerms: [],
        });
      }
    } else {
      for (let r = 0; r < lexRanked.length; r++) {
        const [docId, info] = lexRanked[r];
        const cur = fused.get(docId) || { score: 0, lexicalScore: 0, semanticScore: 0, matchedTerms: [] };
        cur.score += 1 / (rrfK + r + 1);
        cur.lexicalScore = info.score;
        cur.matchedTerms = info.matchedTerms;
        fused.set(docId, cur);
      }
      for (let r = 0; r < semRanked.length; r++) {
        const [docId, sim] = semRanked[r];
        const cur = fused.get(docId) || { score: 0, lexicalScore: 0, semanticScore: 0, matchedTerms: [] };
        cur.score += 1 / (rrfK + r + 1);
        cur.semanticScore = sim;
        fused.set(docId, cur);
      }
    }

    const hits = [...fused.entries()]
      .filter(([, s]) => s.score >= minScore)
      .sort((a, b) => b[1].score - a[1].score || b[1].lexicalScore - a[1].lexicalScore || a[0].localeCompare(b[0]))
      .slice(0, maxHits)
      .map(([docId, s]) => {
        const doc = docs.get(docId);
        return {
          docId: doc.docId,
          corpusId: doc.corpusId,
          path: doc.path,
          title: doc.title,
          startLine: doc.startLine,
          endLine: doc.endLine,
          score: Number(s.score.toFixed(6)),
          lexicalScore: Number(s.lexicalScore.toFixed(6)),
          semanticScore: Number(s.semanticScore.toFixed(6)),
          matchedTerms: s.matchedTerms,
          snippet: makeSnippet(doc.text, queryTerms),
          metadata: doc.metadata,
          ...(includeText ? { text: doc.text } : {}),
        };
      });

    return {
      query,
      mode,
      effectiveMode: mode === 'hybrid' && !usedSemantic ? 'lexical' : mode,
      ...(semanticFallback ? { semanticFallback: true } : {}),
      totalIndexedDocs: visibleDocCount,
      hits,
    };
  }

  function similar({ docId, corpusIds = null, limit = 5 } = {}) {
    const target = docs.get(docId);
    if (!target) throw new SearchError('not-found', `Unknown indexed docId "${String(docId)}"`);
    const maxHits = Math.max(1, Math.min(50, Number.isInteger(limit) ? limit : 5));
    const corpusFilter = Array.isArray(corpusIds) && corpusIds.length > 0 ? new Set(corpusIds.map(String)) : null;

    const scored = [];
    for (const candidate of docs.values()) {
      if (candidate.docId === target.docId) continue;
      if (corpusFilter && !corpusFilter.has(candidate.corpusId)) continue;
      let sim = 0;
      if (target.vector && candidate.vector && target.vector.length === candidate.vector.length) {
        sim = cosineSimilarity(target.vector, candidate.vector);
      } else {
        // Fallback Jaccard overlap over normalized terms when vectors are disabled.
        let inter = 0;
        for (const t of target.termFreqs.keys()) if (candidate.termFreqs.has(t)) inter += 1;
        const union = target.termFreqs.size + candidate.termFreqs.size - inter;
        sim = union > 0 ? inter / union : 0;
      }
      if (sim > 0) scored.push({ doc: candidate, score: sim });
    }
    scored.sort((a, b) => b.score - a.score || a.doc.docId.localeCompare(b.doc.docId));

    return {
      docId: target.docId,
      hits: scored.slice(0, maxHits).map(({ doc, score }) => ({
        docId: doc.docId,
        corpusId: doc.corpusId,
        path: doc.path,
        startLine: doc.startLine,
        endLine: doc.endLine,
        score: Number(score.toFixed(6)),
        snippet: makeSnippet(doc.text, [...target.termFreqs.keys()].slice(0, 12)),
      })),
    };
  }

  function clusters({
    corpusId = null,
    corpusIds = null,
    maxClusters = 12,
    similarityThreshold = 0.35,
    minSize = 1,
    maxCandidates = 500,
  } = {}) {
    const cap = Math.max(1, Math.min(100, Number.isInteger(maxClusters) ? maxClusters : 12));
    const candidateCap = Math.max(1, Math.min(2000, Number.isInteger(maxCandidates) ? maxCandidates : 500));
    const maxGroups = Math.max(cap * 4, 64);
    const corpusFilter = Array.isArray(corpusIds) && corpusIds.length > 0
      ? new Set(corpusIds.map(String))
      : (corpusId ? new Set([String(corpusId)]) : null);
    const allCandidates = [...docs.values()]
      .filter(d => !corpusFilter || corpusFilter.has(d.corpusId))
      .sort((a, b) => a.docId.localeCompare(b.docId));
    const sampled = allCandidates.length > candidateCap;
    const candidates = sampled ? allCandidates.slice(0, candidateCap) : allCandidates;

    const groups = []; // { representative, members: [] }
    let groupsCapped = false;
    for (const doc of candidates) {
      let bestGroup = null;
      let bestSim = -1;
      for (const g of groups) {
        let sim = 0;
        if (doc.vector && g.representative.vector && doc.vector.length === g.representative.vector.length) {
          sim = cosineSimilarity(doc.vector, g.representative.vector);
        } else {
          let inter = 0;
          for (const t of doc.termFreqs.keys()) if (g.representative.termFreqs.has(t)) inter += 1;
          const union = doc.termFreqs.size + g.representative.termFreqs.size - inter;
          sim = union > 0 ? inter / union : 0;
        }
        if (sim >= similarityThreshold && sim > bestSim) {
          bestSim = sim;
          bestGroup = g;
        }
      }
      if (bestGroup) {
        bestGroup.members.push(doc);
      } else if (groups.length < maxGroups) {
        groups.push({ representative: doc, members: [doc] });
      } else {
        groupsCapped = true;
      }
    }

    const result = groups
      .filter(g => g.members.length >= minSize)
      .sort((a, b) => b.members.length - a.members.length || a.representative.docId.localeCompare(b.representative.docId))
      .slice(0, cap)
      .map((g, idx) => {
        const termTotals = new Map();
        for (const m of g.members) {
          for (const [t, tf] of m.termFreqs.entries()) termTotals.set(t, (termTotals.get(t) || 0) + tf);
        }
        const topTerms = [...termTotals.entries()]
          .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
          .slice(0, 6)
          .map(([t]) => t);
        return {
          clusterId: `cluster-${idx + 1}`,
          size: g.members.length,
          topTerms,
          representative: {
            docId: g.representative.docId,
            corpusId: g.representative.corpusId,
            path: g.representative.path,
          },
          members: g.members.slice(0, 20).map(m => ({
            docId: m.docId,
            corpusId: m.corpusId,
            path: m.path,
          })),
        };
      });

    return {
      corpusId,
      totalDocs: allCandidates.length,
      evaluatedDocs: candidates.length,
      sampled: sampled || groupsCapped,
      clusters: result,
    };
  }

  function status({ corpusIds = null } = {}) {
    if (!Array.isArray(corpusIds)) {
      return {
        stateless: true,
        totalDocs: docs.size,
        vocabTerms: postings.size,
        totalTokens,
        embeddingMode,
        embeddingDimensions: activeEmbedDims,
        lastIndexedAt,
        corpora: [...corpusStats.values()],
      };
    }
    const allowed = new Set(corpusIds.map(String));
    let scopedDocs = 0;
    let scopedTokens = 0;
    const scopedTerms = new Set();
    for (const doc of docs.values()) {
      if (!allowed.has(doc.corpusId)) continue;
      scopedDocs += 1;
      scopedTokens += doc.tokenCount;
      for (const term of doc.termFreqs.keys()) scopedTerms.add(term);
    }
    return {
      stateless: true,
      totalDocs: scopedDocs,
      vocabTerms: scopedTerms.size,
      totalTokens: scopedTokens,
      embeddingMode,
      embeddingDimensions: activeEmbedDims,
      lastIndexedAt,
      corpora: [...corpusStats.values()].filter(c => allowed.has(c.corpusId)),
    };
  }

  function getDocCorpusId(docId) {
    return docs.get(docId)?.corpusId ?? null;
  }

  return {
    upsertDocuments,
    clearCorpus,
    indexDirectoryCorpus,
    indexGatewayState,
    getDocCorpusId,
    search,
    similar,
    clusters,
    status,
  };
}
