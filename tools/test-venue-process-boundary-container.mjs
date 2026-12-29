import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createVenueProcessBoundary } from '../modules/ahp/process-boundary.mjs';

test('[os-boundary] container process-group termination', async () => {
  const boundary = createVenueProcessBoundary({ venueId: 'venue-proc-container-test' });
  const child = boundary.spawnContained(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
  try {
    assert.ok(boundary.getLivePids().includes(child.pid));
    await boundary.terminateAll({ graceMs: 1000 });
    assert.deepEqual(boundary.getLivePids(), []);
  } finally {
    await boundary.terminateAll({ graceMs: 1000 });
  }
});
