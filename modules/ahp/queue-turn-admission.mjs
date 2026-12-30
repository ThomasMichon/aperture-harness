export function createQueueTurnAdmission() {
  let state = 'fresh';
  let claimId = null;
  return {
    admitTurn() {
      if (state === 'reserved') {
        throw Object.assign(new Error('Gateway is committing a Task-switch admission; retry the turn after handoff'),
          { code: 'queue-admission-pending' });
      }
      state = 'used';
    },
    claim(id, isQuiet) {
      if (state === 'reserved') return claimId === id;
      if (state !== 'fresh' || !isQuiet()) return false;
      state = 'reserved';
      claimId = id;
      return true;
    },
    finish(id) {
      if (state === 'reserved' && claimId === id) state = 'used';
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
