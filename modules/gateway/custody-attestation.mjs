import { createHmac, timingSafeEqual } from 'node:crypto';
import { closeSync, fstatSync, openSync, readFileSync } from 'node:fs';

const localStopProofs = new WeakSet();

export function sealLocalBoundaryStopProof(proof) {
  Object.freeze(proof.pids);
  localStopProofs.add(Object.freeze(proof));
  return proof;
}

export function isLocalBoundaryStopProof(proof) {
  return localStopProofs.has(proof);
}

function digest(key, resourceKey, proof) {
  return createHmac('sha256', key).update(JSON.stringify([
    'aperture-custody-stop-v1', resourceKey, proof.containmentToken,
    proof.authorityIncarnation, proof.processGroupId, proof.boundaryId, proof.method,
    proof.containmentKind, proof.containerId, proof.pids, proof.verifiedAt, proof.verifiedBy, proof.stopped,
  ])).digest();
}

export function readCustodyKeyFile(path, { excludedUid = null } = {}) {
  const fd = openSync(path, 'r');
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || (process.platform !== 'win32' && ((st.mode & 0o077) !== 0 || st.uid === excludedUid))) {
      throw new Error('Custody attestation key must be in a private file');
    }
    const value = readFileSync(fd, 'utf8').trim();
    if (!/^[0-9a-f]{64}$/iu.test(value)) throw new Error('Custody key file must contain a 256-bit hex key');
    return Buffer.from(value, 'hex');
  } finally { closeSync(fd); }
}

export function attestCustodyReleases(entries, key) {
  return entries.map(({ resourceKey, proofOfStop }) => ({
    resourceKey,
    proofOfStop: { ...proofOfStop, attestation: digest(key, resourceKey, proofOfStop).toString('hex') },
  }));
}

export function createCustodyReleaseVerifier(keyFiles, readKey = readCustodyKeyFile) {
  const files = new Map();
  for (const [machineId, file] of Object.entries(keyFiles ?? {})) {
    const id = machineId.trim().toLowerCase();
    if (!id || files.has(id)) throw new Error(`Conflicting custody attestation key for machine "${machineId}"`);
    files.set(id, file);
  }
  return (machineId, resourceKey, proof) => {
    if (!files.has(machineId) || typeof proof?.attestation !== 'string' || !/^[0-9a-f]{64}$/u.test(proof.attestation)) {
      return false;
    }
    try {
      return timingSafeEqual(Buffer.from(proof.attestation, 'hex'), digest(readKey(files.get(machineId)), resourceKey, proof));
    } catch {
      return false;
    }
  };
}
