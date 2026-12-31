export function createQueueTurnAdmission() {
  let state = 'fresh';
  let claimId = null;
  const canceled = new Set();
  return {
    isFresh: () => state === 'fresh',
    admitTurn() {
      if (state === 'reserved') {
        throw Object.assign(new Error('Gateway is committing a Task-switch admission; retry the turn after handoff'),
          { code: 'queue-admission-pending' });
      }
      state = 'used';
    },
    claim(id, isQuiet) {
      if (state === 'reserved') return claimId === id;
      if (state !== 'fresh' || canceled.has(id) || !isQuiet()) return false;
      state = 'reserved';
      claimId = id;
      return true;
    },
    finish(id, committed) {
      if (!committed && canceled.size < 256) canceled.add(id);
      if (state === 'reserved' && claimId === id) {
        state = committed ? 'used' : 'fresh';
        claimId = null;
      }
      // Remember aborted IDs even when the cancellation arrives before the claim request.
      if (state === 'fresh' && canceled.size >= 256) state = 'used';
      if (state === 'used') canceled.clear();
    },
  };
}

export function fenceQueueSessionSends(session, admission) {
  const send = session.send;
  if (typeof send !== 'function') return false;
  try {
    session.send = async function (...args) {
      admission.admitTurn();
      return send.apply(this, args);
    };
    return true;
  } catch { return false; }
}
