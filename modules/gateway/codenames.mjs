import { randomInt } from 'node:crypto';

// Aperture-science / portal-inspired public-safe vocabulary for human-friendly session and worktree codenames.
export const APERTURE_ADJECTIVES = Object.freeze([
  'alloy', 'amber', 'arc', 'brisk', 'ceramic', 'cipher', 'cobalt', 'copper',
  'crimson', 'delta', 'echo', 'flux', 'glass', 'helix', 'indigo', 'ionic',
  'ivory', 'kinetic', 'linen', 'lunar', 'matte', 'neon', 'obsidian', 'ochre',
  'orbital', 'pale', 'polar', 'prism', 'quartz', 'quiet', 'radiant', 'silver',
  'solar', 'static', 'steel', 'thermal', 'vector', 'velvet', 'vivid', 'zenith',
]);

export const APERTURE_NOUNS = Object.freeze([
  'anchor', 'aperture', 'array', 'baffle', 'beacon', 'bridge', 'capsule', 'chamber',
  'conduit', 'cradle', 'diode', 'emitter', 'frame', 'gantry', 'gyro', 'latch',
  'lattice', 'lens', 'manifold', 'matrix', 'module', 'node', 'optics', 'orbit',
  'panel', 'piston', 'portal', 'prism', 'rail', 'reactor', 'relay', 'sector',
  'sensor', 'shaft', 'shutter', 'spindle', 'turret', 'valve', 'vault', 'wedge',
]);

const CODENAME_RE = /^[a-z]{2,16}-[a-z]{2,16}-\d{4}$/u;

export function isApertureCodename(value) {
  return typeof value === 'string' && CODENAME_RE.test(value.trim());
}

/**
 * Generates a collision-free Aperture-themed codename (`<adjective>-<noun>-<4-digits>`,
 * for example `cobalt-portal-7804` or `amber-chamber-4219`).
 */
export function generateApertureCodename({ existing = null } = {}) {
  const taken = existing instanceof Set
    ? existing
    : (Array.isArray(existing) ? new Set(existing.map(String)) : null);
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const adj = APERTURE_ADJECTIVES[randomInt(0, APERTURE_ADJECTIVES.length)];
    const noun = APERTURE_NOUNS[randomInt(0, APERTURE_NOUNS.length)];
    const num = String(randomInt(1000, 10000));
    const candidate = `${adj}-${noun}-${num}`;
    if (!taken || !taken.has(candidate)) return candidate;
  }
  const adj = APERTURE_ADJECTIVES[randomInt(0, APERTURE_ADJECTIVES.length)];
  const noun = APERTURE_NOUNS[randomInt(0, APERTURE_NOUNS.length)];
  return `${adj}-${noun}-${String(randomInt(1000, 10000))}`;
}
