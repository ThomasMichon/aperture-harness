export function workbenchTab(value) {
  if (value === 'inbox') return 'forum';
  return ['forum', 'workbench', 'topology', 'observatory'].includes(value) ? value : 'forum';
}

// Serialized into the Workbench's inline module; keep browser dependencies explicit.
export function installFleetUi({ rpc, el, copyText, session, snapshot, navigate, selectForumLens, selectSession, renderTopology }) {
  const get = id => document.getElementById(id);
  const forum = get('view-forum');
  const workspace = get('session-steward');
  const topology = get('view-topology');
  const routes = { instant_answer: 'Instant Answer', new_task: 'New Task', continue_task: 'Continue Task' };
  const modes = { dedicated: 'Dedicated Agent', queued: 'Queued on Agent' };
  const live = s => s.provider === 'ahp' && !['closed', 'failed', 'error'].includes(s.status);
  const sessions = () => (snapshot()?.sessions ?? []).filter(live);
  const label = id => {
    const found = sessions().find(s => s.sessionId === id);
    return found?.title || found?.metadata?.codename || id;
  };
  const percent = n => Number.isFinite(n) ? Math.round(n * 100) + '%' : 'Not scored';
  const key = () => crypto.randomUUID();
  const array = value => Array.isArray(value) ? value : [];
  const text = value => typeof value === 'string' ? value : JSON.stringify(value);
  const names = value => value.split(',').map(s => s.trim()).filter(Boolean);
  const status = (node, message) => { node.textContent = message; };
  const pill = (value, color = '') => el('span', value, 'pill ' + color);
  const line = (value, cls = 'ep-sub') => el('div', value, cls);
  const box = (title, cls = 'fleet-card') => {
    const node = el('article', null, cls);
    node.append(el('strong', title));
    return node;
  };
  const button = (title, action, id, cls = 'small') => {
    const node = el('button', title, cls);
    node.type = 'button';
    node.dataset.fleetAction = action;
    if (id) node.dataset.recordId = id;
    return node;
  };
  const linkTask = id => button('Open Task', 'task', id);
  const linkSession = id => button('Open Session', 'session', id);
  const controls = (...nodes) => {
    const row = el('div', null, 'toolbar');
    row.append(...nodes);
    return row;
  };
  const field = (title, node) => {
    const wrapper = el('label', title, 'field');
    node.setAttribute('aria-label', title);
    wrapper.append(node);
    return wrapper;
  };
  function select(name, options) {
    const node = el('select');
    node.name = name;
    for (const [value, title] of options) {
      const option = el('option', title);
      option.value = value;
      node.append(option);
    }
    return node;
  }
  function input(name, value = '', maxLength = 1000, multiline = false) {
    const node = el(multiline ? 'textarea' : 'input');
    node.name = name;
    node.value = value;
    node.maxLength = maxLength;
    if (multiline) node.rows = 2;
    return node;
  }
  function agentSelect(exclude, chosen) {
    const node = select('agent', [['', 'Use recommendation'], ...sessions()
      .filter(s => s.sessionId !== exclude && ['active', 'idle'].includes(s.status))
      .map(s => [s.sessionId, label(s.sessionId)])]);
    if (chosen && [...node.options].some(option => option.value === chosen)) node.value = chosen;
    return node;
  }
  const showError = (node, err) => status(node, err?.message || String(err));
  async function act(control, out, run) {
    if (control.disabled) return;
    control.disabled = true;
    status(out, '');
    try { await run(); }
    catch (err) { showError(out, err); }
    finally { control.disabled = false; }
  }
  function requirements(req, source, sourceId) {
    const row = controls();
    if (source && source !== 'operator') row.append(pill(source + (sourceId ? ' · ' + sourceId : ''), 'accent'));
    if (req?.dedicatedAgent) row.append(pill('Dedicated agent required', 'warn'));
    for (const name of array(req?.requiredSpecialty)) row.append(pill('Specialty: ' + name));
    for (const criterion of array(req?.exitCriteria)) row.append(pill('Exit criterion: ' + text(criterion)));
    return row;
  }

  const latest = get('forum-preview');
  const results = get('forum-results');
  const forumStatus = get('forum-status');
  const more = get('forum-more');
  const composer = get('forum-composer');
  const tuning = get('forum-tuning');
  const posts = new Map(), intakes = new Map(), previews = new Map();
  const placementErrors = new Map(), focusedTasks = new Map();
  const pendingDecisions = new Map();
  const pendingAssignments = new Map();
  const pendingPlacements = new Map();
  const activeIntakeActions = new Set();
  const reassignKeys = new Map();
  let lens = 'all';
  let forumRead = 0;
  let continuation;
  let latestId;
  let submission;
  let focusedTaskId;
  let queueRead = 0;
  let queueSession;
  let queue = [];
  let queueComplete = true;
  let queueAgent;

  const assignedTo = threadId => {
    if (!threadId) return null;
    const id = posts.get(threadId)?.assignedSessionId
      || (snapshot()?.threads ?? []).find(t => t.threadId === threadId)?.activeSessionId;
    return sessions().some(s => s.sessionId === id) ? id : null;
  };
  const intakeTask = item => item.resultRef?.threadId;
  const committed = item => ['approved', 'overridden', 'auto_routed'].includes(item.status);
  const taskCoversIntake = item => lens === 'all' && item.status === 'dispatched' && posts.has(intakeTask(item))
    && !placementErrors.has(item.intakeId);
  const findIntake = id => intakes.get(id);
  function routeTitle(route) {
    return routes[route.routeKind] + (route.targetThreadId ? ' #' + route.targetThreadId : '');
  }
  function taskSelect(route) {
    const options = new Map();
    for (const candidate of array(route.candidates)) options.set(candidate.threadId, candidate.title || candidate.threadId);
    for (const post of posts.values()) if (post.kind === 'thread') options.set(post.threadId, post.title || post.threadId);
    if (route.targetThreadId && !options.has(route.targetThreadId)) options.set(route.targetThreadId, route.targetThreadId);
    const node = select('task', [['', 'Select a Task'], ...options]);
    node.value = route.targetThreadId || '';
    return node;
  }
  function placementFields(item, hint, replay) {
    const panel = controls();
    panel.dataset.placement = '';
    const mode = select('placement', [
      ['', 'Use proposed placement'], ['dedicated', 'Dedicated Agent'], ['queued', 'Queue on Agent…'],
    ]);
    const agent = replay ? select('agent', [[replay.target, label(replay.target)]]) : agentSelect(null, hint?.targetSessionId);
    if (replay) {
      mode.value = replay.mode;
      agent.value = replay.target;
      mode.disabled = agent.disabled = true;
    }
    panel.append(field('Placement', mode), field('Agent', agent));
    if (item.requirements?.dedicatedAgent || replay?.override) {
      const override = input('overrideDedicated');
      override.type = 'checkbox';
      override.checked = Boolean(replay?.override);
      override.disabled = Boolean(replay);
      panel.append(field('Allow queue instead of dedicated agent', override));
    }
    return panel;
  }
  function placementSummary(item, route) {
    const hint = previews.get(item.intakeId);
    const node = el('div', null, 'fleet-stack');
    node.dataset.placementSummary = '';
    if (route?.proposedAssignmentMode || hint?.assignmentMode) {
      const match = hint?.candidates?.find(c => c.sessionId === hint.targetSessionId);
      node.append(line('Placement: ' + modes[route?.proposedAssignmentMode ?? hint.assignmentMode]
        + (hint?.targetSessionId ? ' · ' + label(hint.targetSessionId) : '')
        + (match ? ' · load ' + match.loadScore : '')
        + (hint?.specialtyMatches?.length ? ' · specialties: ' + hint.specialtyMatches.join(', ') : ''), 'fleet-body'));
      if (hint?.rationale) node.append(line(hint.rationale));
    }
    return node;
  }
  function intakeCard(item) {
    const route = item.finalRoute ?? item.proposedRoute;
    const pending = item.status === 'awaiting_approval';
    const node = box(route ? (pending ? 'Proposed: ' : 'Route: ') + routeTitle(route) : 'Message');
    node.dataset.intakeId = item.intakeId;
    node.append(controls(pill(item.pendingQuiescence ? 'Waiting for worker to stop' : item.status.replaceAll('_', ' '),
      pending ? 'warn' : ''), ...(route ? [pill(percent(route.confidence) + ' confidence')] : [])));
    node.append(line(item.message, 'fleet-body'), requirements(item.requirements, item.sourceKind, item.extra?.routineId ?? item.extra?.scheduleId));
    if (route?.rationale) node.append(line(route.rationale));
    if (route?.candidates?.length) {
      const candidates = el('ul', null, 'fleet-list');
      for (const candidate of route.candidates) candidates.append(el('li', (candidate.title || candidate.threadId) + ' · ' + percent(candidate.score)));
      const details = el('details');
      details.append(el('summary', 'Candidate Tasks (' + route.candidates.length + ')'), candidates);
      node.append(details);
    }
    const hint = previews.get(item.intakeId);
    if (route?.routeKind !== 'instant_answer') node.append(placementSummary(item, route));
    const threadId = intakeTask(item);
    const owner = assignedTo(threadId) ?? sessions().find(s => s.sessionId === item.assignedSessionId)?.sessionId;
    if (threadId) node.append(controls(linkTask(threadId), ...(owner ? [linkSession(owner)] : [])));
    if (item.resultRef?.answerText) {
      const answer = box('Answer');
      answer.append(line(item.resultRef.answerText, 'fleet-body'));
      node.append(answer);
    }
    if (pending && route) {
      const override = el('details');
      override.dataset.override = '';
      const choices = select('route', Object.entries({ instant_answer: 'Just Answer', new_task: 'New Task', continue_task: 'Route to Task…' }));
      choices.value = route.routeKind;
      const target = field('Target Task', taskSelect(route));
      target.hidden = choices.value !== 'continue_task';
      const placement = placementFields(item, hint);
      placement.hidden = choices.value === 'instant_answer';
      override.append(el('summary', 'Override route or placement'), field('Route', choices), target, placement,
        controls(button('Apply Override', 'override', item.intakeId)));
      node.append(field('Feedback (optional)', input('feedback')), controls(
        button('Approve', 'approve', item.intakeId, 'primary small'), button('Dismiss', 'dismiss', item.intakeId)), override);
    } else if (route?.routeKind === 'instant_answer' && committed(item)) {
      node.append(field('Answer to record', input('answer', '', 16000, true)), button('Complete Answer', 'answer', item.intakeId));
    } else if (item.pendingQuiescence || committed(item) && route?.routeKind !== 'instant_answer' && !threadId) {
      node.append(button('Retry Delivery', 'retry-delivery', item.intakeId));
    } else if (placementErrors.has(item.intakeId) && threadId) {
      const replay = pendingPlacements.get(item.intakeId)?.selection;
      if (replay) node.append(line('Placement not confirmed. Retry sends the same assignment.'));
      node.append(placementFields(item, hint, replay), button('Retry Placement', 'retry-placement', item.intakeId));
    }
    const out = line(placementErrors.get(item.intakeId), 'fleet-status');
    out.setAttribute('role', 'status');
    node.append(out);
    return node;
  }

  async function suggest(item, mode = item.proposedRoute?.proposedAssignmentMode, threadId) {
    const result = await rpc('steward.proposeAssignment', {
      intakeId: item.intakeId, ...(threadId ? { threadId } : {}),
      ...(mode === 'dedicated' ? { requirements: { dedicatedAgent: true } } : {}),
    });
    previews.set(item.intakeId, result);
    return result;
  }
  const definitiveAssignmentRejection = err => [400, 403, 404, 409].includes(err?.status) && [
    'invalid-input', 'invalid-state', 'not-found', 'forbidden', 'conflict', 'revision-conflict',
    'specialty-required', 'dedicated-agent-required', 'queue-reclaim-pending',
  ].includes(err?.code);
  function checksState(pr) {
    if (typeof pr.checksState === 'string') return pr.checksState;
    const checks = array(pr.checks);
    if (!checks.length) return 'unknown';
    if (checks.some(check => ['failure', 'failed', 'cancelled', 'timed_out', 'action_required', 'startup_failure', 'stale', 'error']
      .includes(String(check.conclusion ?? check.state ?? check.status).toLowerCase()))) return 'failed';
    return checks.every(check => ['success', 'passed', 'neutral', 'skipped', 'succeeded']
      .includes(String(check.conclusion ?? check.state ?? check.status).toLowerCase())) ? 'passed' : 'pending';
  }
  async function place(item, selection) {
    const { intakeId } = item;
    let pending = pendingPlacements.get(intakeId);
    if (!pending) {
      const threadId = intakeTask(item);
      if (!threadId) return;
      const mode = selection.mode || item.finalRoute?.proposedAssignmentMode;
      const hint = mode && selection.target ? null : await suggest(item, mode, threadId);
      const assignmentMode = mode || hint?.assignmentMode;
      const target = selection.target || (hint?.assignmentMode === assignmentMode ? hint.targetSessionId : null);
      if (!target) throw new Error('Route saved. No compatible agent was found. Select an agent when one is available.');
      const override = Boolean(selection.override);
      pending = {
        payload: { intakeId, threadId, sessionId: target, assignmentMode,
          ...(override ? { operatorOverride: true } : {}), idempotencyKey: key() },
        selection: { mode: assignmentMode, target, override },
      };
      pendingPlacements.set(intakeId, pending);
    }
    try {
      await rpc('steward.applyAssignment', pending.payload);
    } catch (err) {
      // Only a definitive rejection of the first attempt can rule out a prior commit.
      if (!pending.uncertain && definitiveAssignmentRejection(err)) pendingPlacements.delete(intakeId);
      else pending.uncertain = true;
      throw err;
    }
    pendingPlacements.delete(intakeId);
    return pending.payload.sessionId;
  }
  function replaceIntakeCard(node, updated) {
    if (updated.revision < intakes.get(updated.intakeId)?.revision) return;
    intakes.set(updated.intakeId, updated);
    for (const card of new Set([node, ...latest.children, ...results.children])) {
      if (card.dataset.intakeId !== updated.intakeId) continue;
      if (card.parentNode === results && taskCoversIntake(updated)) card.remove();
      else card.replaceWith(intakeCard(updated));
    }
  }
  function reconcileLatest(item) {
    if (item.intakeId !== latestId || item.revision <= intakes.get(latestId)?.revision) return;
    intakes.set(latestId, item);
    latest.replaceChildren(intakeCard(item));
  }
  async function decide(node, action, item) {
    const read = name => node.querySelector('[name="' + name + '"]');
    let selected = {
      mode: action === 'approve' ? '' : read('placement')?.value,
      target: action === 'approve' ? item.proposedRoute?.proposedSessionId : read('agent')?.value,
      override: action !== 'approve' && read('overrideDedicated')?.checked,
    };
    let updated = item;
    const ref = { intakeId: item.intakeId, expectedRevision: item.revision };
    if (action === 'answer') {
      updated = await rpc('intake.completeAnswer', { ...ref, answerText: read('answer').value, idempotencyKey: key() });
    } else if (action === 'retry-delivery') {
      const pending = pendingDecisions.get(item.intakeId);
      selected = pending?.selected ?? { target: item.finalRoute?.proposedSessionId, override: item.finalRoute?.operatorOverride };
      updated = await rpc('intake.retryDelivery', ref);
    } else if (action !== 'retry-placement') {
      const verdict = { approve: 'approved', override: 'overridden', dismiss: 'dismissed' }[action];
      let overrideRoute;
      if (action === 'override') {
        const routeKind = read('route').value;
        const target = read('task').value;
        if (routeKind === 'continue_task' && !target) throw new Error('Select the Task to continue.');
        if (routeKind === 'instant_answer') { selected.mode = ''; selected.target = ''; }
        overrideRoute = { routeKind, ...(routeKind === 'continue_task' ? { targetThreadId: target } : {}),
          ...(selected.mode ? { assignmentMode: selected.mode } : {}), ...(selected.override ? { operatorOverride: true } : {}) };
      }
      const params = { ...ref, verdict, ...(overrideRoute ? { overrideRoute } : {}), feedback: read('feedback').value.trim() };
      const signature = JSON.stringify(params);
      const prior = pendingDecisions.get(item.intakeId);
      params.idempotencyKey = prior?.signature === signature ? prior.params.idempotencyKey : key();
      pendingDecisions.set(item.intakeId, { params, signature, selected });
      updated = await rpc('intake.decide', params);
    }
    if (!updated.pendingQuiescence) pendingDecisions.delete(item.intakeId);
    if (['approve', 'override', 'retry-delivery', 'retry-placement'].includes(action) && intakeTask(updated)) {
      try {
        const assignedSessionId = await place(updated, selected);
        if (assignedSessionId) updated = { ...updated, assignedSessionId };
        placementErrors.delete(updated.intakeId);
      }
      catch (err) { placementErrors.set(updated.intakeId, err.message); }
    }
    replaceIntakeCard(node, updated);
    if (lens === 'pending') await loadForum(lens);
  }
  composer.addEventListener('submit', event => {
    event.preventDefault();
    const message = composer.elements.message.value.trim();
    if (!message) return;
    const mode = composer.elements.mode.value;
    const signature = JSON.stringify([message, mode]);
    if (submission?.signature !== signature) submission = { signature, idempotencyKey: key() };
    void act(get('forum-submit'), forumStatus, async () => {
      status(forumStatus, 'Routing…');
      const item = await rpc('intake.submit', { message, sourceKind: 'operator', idempotencyKey: submission.idempotencyKey,
        ...(mode ? { requirements: { mode } } : {}) });
      submission = null;
      if (composer.elements.message.value.trim() === message) composer.elements.message.value = '';
      latestId = item.intakeId;
      intakes.set(latestId, item);
      latest.replaceChildren(intakeCard(item));
      status(forumStatus, '');
      if (item.proposedRoute?.routeKind !== 'instant_answer') {
        try {
          await suggest(item);
          if (latestId === item.intakeId && intakes.get(item.intakeId) === item) {
            latest.querySelector('[data-placement-summary]')?.replaceWith(placementSummary(item, item.proposedRoute));
          }
        } catch { /* The route proposal is still usable. */ }
      }
    });
  });

  function postCard(post, unattended = false) {
    const node = box(post.title || post.threadId || post.id || 'Post');
    if (post.threadId) node.dataset.taskId = post.threadId;
    node.tabIndex = -1;
    const state = post.status ?? post.assignmentStatus ?? post.conversationStatus ?? 'open';
    node.append(controls(...(unattended && state === 'unattended' ? [] : [pill(state.replaceAll('_', ' '))]),
      ...(unattended ? [pill('Unattended', 'warn')] : []), ...(post.priority == null ? [] : [pill('Priority ' + post.priority)])));
    node.append(requirements(post.requirements, post.sourceKind ?? post.externalOrigin?.source, post.externalOrigin?.routineId));
    const candidate = post.assignedSessionId ?? post.activeSessionId ?? assignedTo(post.threadId);
    const owner = sessions().some(s => s.sessionId === candidate) ? candidate : null;
    if (owner) node.append(controls(linkSession(owner)));
    if (post.threadId && post.threadId !== focusedTaskId) node.append(linkTask(post.threadId));
    if (unattended && post.threadId) {
      if (post.kind === 'returned_queue_item') {
        node.dataset.queueItemId = post.queueItemId ?? post.id;
        node.dataset.queueRevision = post.revision;
      }
      const assignmentId = JSON.stringify([post.kind ?? 'thread', node.dataset.queueItemId ?? post.threadId]);
      node.dataset.assignmentId = assignmentId;
      const pending = pendingAssignments.get(assignmentId);
      const locked = Boolean(pending?.uncertain);
      const agent = agentSelect(null, locked ? pending.payload.sessionId : null);
      const placement = select('placement', [['', 'Use recommendation'], ...Object.entries(modes)]);
      if (locked) {
        if ([...placement.options].some(option => option.value === pending.payload.assignmentMode)) {
          placement.value = pending.payload.assignmentMode;
        }
        agent.disabled = placement.disabled = true;
      }
      const assignment = controls(field('Agent', agent), field('Placement', placement),
        button('Assign / Route', 'assign', post.threadId, 'primary small'));
      node.append(assignment, line(locked ? 'Assignment not confirmed. Retry sends the same assignment.' : '', 'fleet-status'));
    }
    return node;
  }
  function addPosts(container, items, unattended = new Set()) {
    for (const post of items) container.append(postCard(post, unattended.has(post.id)));
  }
  const agendaGroups = {
    unattended: 'Unattended Posts', pendingRouteApprovals: 'Pending Route Approvals', pendingSteeringCards: 'Pending Steering Cards',
    activeDedicated: 'Active Dedicated Tasks', agentQueues: 'Agent Queues', blockedAndStalled: 'Blocked or Stalled',
  };
  function showAgenda(data, append, nextOffsets) {
    for (const [group, title] of Object.entries(agendaGroups)) {
      if (append && nextOffsets[group] == null) continue;
      let section = results.querySelector('[data-agenda="' + group + '"]');
      if (!section) {
        section = box(title, 'fleet-card fleet-stack');
        section.dataset.agenda = group;
        results.append(section);
      }
      const rows = array(data[group]);
      if (group === 'agentQueues') {
        for (const row of rows) {
          const entry = box(label(row.sessionId));
          entry.append(controls(pill(row.queuedCount + ' queued'), pill('Load ' + row.loadScore), linkSession(row.sessionId)));
          addPosts(entry, array(row.items).map(item => ({ ...item, assignedSessionId: row.sessionId })));
          section.append(entry);
        }
      } else if (group === 'pendingRouteApprovals') {
        for (const row of rows) {
          const entry = postCard(row);
          entry.append(button('Review Route', 'review', row.id));
          section.append(entry);
        }
      } else {
        addPosts(section, rows, group === 'unattended' ? new Set(rows.map(post => post.id)) : undefined);
      }
      if (!rows.length && !append) section.append(line('No items.'));
    }
  }
  function reconcileAssignments(unattendedPosts) {
    const active = new Map(array(unattendedPosts).map(post => [
      JSON.stringify([post.kind ?? 'thread', post.kind === 'returned_queue_item' ? (post.queueItemId ?? post.id) : post.threadId]),
      post,
    ]));
    for (const [assignmentId, pending] of pendingAssignments) {
      const livePost = active.get(assignmentId);
      if (!livePost || (pending.payload?.queueItemId && livePost.revision !== pending.payload.expectedRevision)) {
        pendingAssignments.delete(assignmentId);
      }
    }
  }
  async function loadForum(nextLens, append = false) {
    if (append && !continuation) return;
    lens = nextLens;
    const read = ++forumRead;
    const current = () => read === forumRead;
    const next = append ? continuation : null;
    if (!append) { results.replaceChildren(); continuation = null; }
    more.hidden = true;
    if (nextLens === 'steering') return;
    const calls = nextLens === 'agenda'
      ? Object.entries(append ? next.agenda : { all: 0 }).filter(([, offset]) => offset != null)
        .map(async ([group, offset]) => [group, await rpc('steward.masterAgenda', { limit: 50, offset })])
      : [
        !append || next.offset != null ? rpc('steward.snapshot', { limit: 50, offset: next?.offset ?? 0 }) : null,
        !append || next.cursor ? rpc('intake.list', { limit: 25, ...(nextLens === 'pending' ? { status: 'awaiting_approval' } : {}),
          ...(next?.cursor ? { cursor: next.cursor } : {}) }) : null,
      ];
    const replies = await Promise.allSettled(calls);
    if (!current()) return;
    if (nextLens === 'agenda') {
      const agenda = {};
      for (const reply of replies) {
        if (reply.status !== 'fulfilled') continue;
        const [group, data] = reply.value;
        if (group === 'all') {
          if (data.nextOffsets?.unattended == null) reconcileAssignments(data.unattended);
          showAgenda(data, false);
          Object.assign(agenda, data.nextOffsets);
        } else {
          showAgenda({ [group]: data[group] }, true, { [group]: next.agenda[group] });
          agenda[group] = data.nextOffsets?.[group];
        }
      }
      continuation = Object.values(agenda).some(value => value != null) ? { agenda } : null;
    } else {
      const [state, records] = replies;
      if (state.value && !append) {
        posts.clear();
        if (state.value.nextOffsets?.unattendedPosts == null) reconcileAssignments(state.value.unattendedPosts);
      }
      for (const post of array(state.value?.openPosts)) if (post.kind === 'thread') posts.set(post.threadId, post);
      const unattended = new Set(array(state.value?.unattendedPosts).map(post => post.id));
      if (['all', 'automated'].includes(nextLens)) {
        const selected = array(state.value?.openPosts).filter(post => post.kind !== 'intake'
          && (nextLens !== 'automated' || post.sourceKind !== 'operator'));
        const first = selected.filter(post => unattended.has(post.id) || post.assignmentStatus === 'unattended');
        const warnings = new Set(first.map(post => post.id));
        addPosts(results, [...first, ...selected.filter(post => !warnings.has(post.id))], warnings);
      }
      const items = array(records.value?.items);
      for (const item of items) {
        if (item.intakeId === latestId) { reconcileLatest(item); continue; }
        if (nextLens === 'automated' && item.sourceKind === 'operator' || taskCoversIntake(item)) continue;
        intakes.set(item.intakeId, item);
        results.append(intakeCard(item));
      }
      const nextCursor = records.value?.nextCursor;
      const nextOffset = state.value?.nextOffsets?.openPosts;
      continuation = nextCursor || nextLens !== 'pending' && nextOffset != null ? { cursor: nextCursor, offset: nextOffset } : null;
      if (!append && latestId && !items.some(item => item.intakeId === latestId)) {
        void rpc('intake.get', { intakeId: latestId }).then(item => {
          if (current()) reconcileLatest(item);
        }).catch(err => {
          if (current()) results.append(line('Could not reload the route preview: ' + err.message, 'fleet-status'));
        });
      }
    }
    for (const response of replies) {
      if (response.status === 'rejected') results.append(line('Could not load Forum data: ' + response.reason.message, 'fleet-status'));
    }
    if (!results.childElementCount) results.append(line('No items in this view.'));
    more.hidden = !continuation;
    if (focusedTaskId && nextLens === 'all' && focusedTasks.has(focusedTaskId)) showFocusedTask();
  }
  function showFocusedTask() {
    const pinned = get('forum-task-focus');
    const task = focusedTasks.get(focusedTaskId);
    if (!task) { pinned.replaceChildren(); return; }
    const current = posts.get(task.threadId);
    const card = postCard({ ...task, ...current }, current?.assignmentStatus === 'unattended');
    if (task.inputs?.length) {
      const history = el('details');
      history.append(el('summary', 'Task Messages'));
      for (const entry of task.inputs) if (typeof entry.body === 'string') history.append(line(entry.body, 'fleet-body'));
      card.append(history);
    }
    pinned.replaceChildren(card);
  }
  async function openTask(id) {
    focusedTaskId = id;
    navigate('forum');
    selectForumLens('all');
    const pinned = get('forum-task-focus');
    pinned.replaceChildren(line('Loading Task…'));
    try {
      const known = posts.get(id);
      const custody = snapshot()?.threads?.find(t => t.threadId === id);
      const task = await rpc('forum.threads.get', { threadId: id, historyLimit: 10 }).then(result => result.thread ?? result)
        .catch(err => { if (!known && !custody) throw err; return known ?? custody; });
      if (focusedTaskId !== id) return;
      focusedTasks.set(id, task);
      showFocusedTask();
      pinned.firstElementChild?.focus();
    } catch (err) {
      if (focusedTaskId === id) pinned.replaceChildren(line('Could not open Task: ' + err.message, 'fleet-status'));
    }
  }

  const tuningContent = get('forum-tuning-content');
  const tuningStatus = get('forum-tuning-status');
  async function loadTuning() {
    status(tuningStatus, 'Loading routing decisions…');
    try {
      const [summary, recent, policies] = await Promise.all([
        rpc('intake.tuning.summary'), rpc('intake.tuning.list', { limit: 10 }), rpc('intake.policy.get'),
      ]);
      const stats = controls(pill(summary.totalDecisions + ' samples'), pill(percent(summary.approvalRate) + ' approved'),
        pill(percent(summary.overrideRate) + ' overridden'), pill(summary.dismissed + ' dismissed'), pill(summary.autoRouted + ' auto-routed'));
      const matrix = box('Proposed → Chosen');
      for (const [from, counts] of Object.entries(summary.confusionMatrix ?? {})) {
        const group = summary.byProposedRoute?.[from];
        matrix.append(line(routes[from] + ': ' + Object.entries(counts).map(([to, count]) => routes[to] + ' ' + count).join(' · ')
          + (group ? ' · ' + group.dismissed + ' dismissed' : '')));
      }
      const decisions = box('Recent Decisions');
      if (!recent.decisions?.length) decisions.append(line('No decisions yet.'));
      for (const row of array(recent.decisions)) decisions.append(line(routes[row.proposedRouteKind] + ' → '
        + (routes[row.chosenRouteKind] ?? 'No route') + ' · ' + row.verdict + (row.feedback ? ' · ' + row.feedback : '')));
      const policy = box('Approval Policy');
      policy.append(line('Routes require approval unless you enable auto-route for their category.'));
      for (const rule of array(policies)) {
        const row = el('form', null, 'toolbar');
        row.dataset.policy = rule.routeKind;
        row.dataset.revision = rule.revision;
        const auto = input('auto');
        auto.type = 'checkbox';
        auto.checked = rule.approvalMode === 'auto_route';
        const threshold = input('confidence', rule.minConfidence);
        Object.assign(threshold, { type: 'number', min: '0', max: '1', step: 'any', required: true });
        const save = el('button', 'Save Policy', 'small');
        save.type = 'submit';
        row.append(field('Auto-route ' + routes[rule.routeKind], auto), field('Minimum confidence (0–1)', threshold), save);
        policy.append(row);
      }
      tuningContent.replaceChildren(stats, matrix, decisions, policy);
      status(tuningStatus, '');
    } catch (err) { showError(tuningStatus, err); }
  }
  tuning.addEventListener('toggle', () => { if (tuning.open) void loadTuning(); });
  tuning.addEventListener('submit', event => {
    const form = event.target;
    if (!form.dataset.policy) return;
    event.preventDefault();
    void act(event.submitter, tuningStatus, async () => {
      await rpc('intake.policy.set', { routeKind: form.dataset.policy, expectedRevision: Number(form.dataset.revision),
        approvalMode: form.elements.auto.checked ? 'auto_route' : 'require_approval', minConfidence: form.elements.confidence.valueAsNumber });
      await loadTuning();
    });
  });

  function queueCard(item, index) {
    const card = box(item.title || item.threadId);
    card.dataset.queueId = item.queueItemId;
    const up = button('Up', 'up', item.queueItemId);
    const down = button('Down', 'down', item.queueItemId);
    up.disabled = !queueComplete || queue[index - 1]?.priority !== item.priority;
    down.disabled = !queueComplete || queue[index + 1]?.priority !== item.priority;
    const target = agentSelect(queueSession);
    target.options[0].textContent = 'Select another agent';
    target.setAttribute('aria-label', 'Reassign to agent');
    card.append(controls(pill(modes[item.assignmentMode] ?? item.assignmentMode), pill(item.status), pill('Priority ' + item.priority),
      pill('Order ' + (index + 1)), linkTask(item.threadId)));
    if (item.blockerInfo) card.append(line(text(item.blockerInfo)));
    card.append(controls(up, down,
      button(item.status === 'waiting' ? 'Unpark' : 'Park', item.status === 'waiting' ? 'unpark' : 'park', item.queueItemId),
      button('Return to Forum', 'return', item.queueItemId)), controls(target, button('Reassign', 'reassign', item.queueItemId)));
    return card;
  }
  function renderWorkspace(selected) {
    const agent = queueAgent;
    const wrapper = get('session-steward-content');
    const queuePanel = box('Assigned Follow-Up Queue', 'fleet-card fleet-stack');
    if (!queue.length) queuePanel.append(line(queueComplete ? 'No assigned follow-ups.' : 'The follow-up queue is unavailable.'));
    if (!queueComplete) queuePanel.append(line('Reordering requires a complete queue snapshot.', 'fleet-status'));
    if (queue.length > 1) queuePanel.append(line('Higher priority runs first. Move items within the same priority.'));
    queuePanel.append(...queue.map(queueCard));
    const obligations = box('Obligations & Claims');
    const risks = agent?.obligations;
    if (!risks?.openPrs?.length && !risks?.claims?.length && !risks?.pendingSteeringCards?.length) obligations.append(line('No open obligations reported.'));
    for (const pr of array(risks?.openPrs)) obligations.append(line((pr.repo ?? '') + '#' + pr.number + ' · ' + (pr.title ?? '')
      + ' · Review: ' + (pr.reviewDecision ?? 'unknown') + ' · CI: ' + (pr.checksState ?? 'unknown'), 'fleet-body'));
    for (const claim of array(risks?.claims)) obligations.append(controls(pill(claim.resourceKind + ' · ' + claim.resourceId),
      pill(claim.dirtyState ?? 'Claim open', claim.dirtyState === 'dirty' ? 'warn' : ''), ...(claim.threadId ? [linkTask(claim.threadId)] : [])));
    for (const card of array(risks?.pendingSteeringCards)) obligations.append(controls(pill('Steering Card: ' + card.title, 'warn'),
      ...(card.threadId ? [linkTask(card.threadId)] : [])));
    const currentTask = agent?.admittedThreadId ?? selected.admittedThreadId;
    if (currentTask) obligations.append(controls(pill('Task execution lease'), linkTask(currentTask)));
    for (const attachment of array(selected.attachments)) if (attachment.leaseExpiresAt ?? attachment.expiresAt) {
      obligations.append(line('Venue lease: ' + attachment.venueId + ' · ' + (attachment.leaseExpiresAt ?? attachment.expiresAt)));
    }
    const context = box('Activity, Specialties & Load');
    context.append(controls(pill('Load ' + (agent?.loadScore ?? 'unknown')), pill(agent?.availability ?? selected.status)),
      line(agent?.activitySummary ?? selected.metadata?.stewardContext?.activitySummary ?? 'No activity summary.', 'fleet-body'));
    const form = el('form', null, 'fleet-stack');
    form.dataset.agentContext = selected.sessionId;
    form.dataset.revision = selected.revision ?? '';
    const save = el('button', 'Save Agent Context', 'small');
    save.type = 'submit';
    save.disabled = !live(selected) || !selected.revision;
    form.append(field('Specialties (comma-separated)', input('specialties', array(agent?.specialties ?? selected.metadata?.stewardContext?.specialties).join(', '))),
      field('Activity summary / load notes', input('activity', agent?.activitySummary ?? selected.metadata?.stewardContext?.activitySummary ?? '', 1000, true)), controls(save));
    const edit = el('details');
    edit.append(el('summary', 'Edit Agent Context'), form);
    context.append(edit);
    wrapper.replaceChildren(queuePanel, obligations, context);
  }
  async function readQueue(query, current = () => true) {
    const rows = new Map();
    const cursors = new Set();
    let cursor;
    do {
      const page = await rpc('agents.queue.list', { ...query, limit: 200, ...(cursor ? { cursor } : {}) });
      for (const item of array(page.items)) rows.set(item.queueItemId, item);
      if (!page.nextCursor) break;
      if (cursors.has(page.nextCursor) || !page.items?.length) throw new Error('Queue pagination did not advance. Reload the queue.');
      cursors.add(page.nextCursor);
      cursor = page.nextCursor;
    } while (current());
    return [...rows.values()];
  }
  async function loadWorkspace(force = false) {
    const id = session();
    const selected = snapshot()?.sessions?.find(s => s.sessionId === id);
    if (!workspace.open || !selected) return;
    const content = get('session-steward-content');
    if (!force && queueSession === id && (content.contains(document.activeElement) || content.querySelector('details[open]'))) return;
    const read = ++queueRead;
    const out = get('session-steward-status');
    if (queueSession !== id) { content.replaceChildren(); status(out, 'Loading assignment and obligations…'); }
    const queueTask = readQueue({ sessionId: id }, () => read === queueRead);
    const agentTask = (async () => {
      let offset = 0;
      do {
        const state = await rpc('steward.snapshot', { limit: 100, offset });
        const found = array(state.agents).find(a => a.sessionId === id);
        if (found) return found;
        const next = state.nextOffsets?.agents;
        if (next == null || next <= offset) return null;
        offset = next;
      } while (read === queueRead);
      return null;
    })();
    const [jobs, agent] = await Promise.allSettled([queueTask, agentTask]);
    if (read !== queueRead || session() !== id) return;
    queueSession = id;
    queueAgent = agent.value;
    queueComplete = jobs.status === 'fulfilled';
    queue = array(jobs.value ?? queueAgent?.queue?.items).sort((a, b) => b.priority - a.priority || a.position - b.position);
    status(out, [jobs, agent].filter(r => r.status === 'rejected').map(r => r.reason.message).join(' · '));
    renderWorkspace(selected);
  }
  workspace.addEventListener('toggle', () => { if (workspace.open) void loadWorkspace(true); });
  workspace.addEventListener('submit', event => {
    const form = event.target;
    if (!form.dataset.agentContext) return;
    event.preventDefault();
    void act(event.submitter, get('session-steward-status'), async () => {
      const updated = await rpc('steward.updateAgentContext', { sessionId: form.dataset.agentContext,
        expectedRevision: Number(form.dataset.revision), specialties: names(form.elements.specialties.value),
        activitySummary: form.elements.activity.value.trim() || null });
      const selected = snapshot()?.sessions?.find(s => s.sessionId === updated.sessionId);
      if (selected) {
        selected.revision = updated.revision;
        selected.metadata = { ...selected.metadata, stewardContext: updated };
      }
      await loadWorkspace(true);
    });
  });
  async function changeQueue(action, id, control) {
    if (queueSession !== session()) return;
    const index = queue.findIndex(job => job.queueItemId === id);
    if (index < 0) return;
    const item = queue[index];
    const ref = { queueItemId: id, expectedRevision: item.revision };
    if (action === 'up' || action === 'down') {
      const to = index + (action === 'up' ? -1 : 1);
      if (!queueComplete || queue[to]?.priority !== item.priority) return;
      const orderedItemIds = queue.map(job => job.queueItemId);
      [orderedItemIds[index], orderedItemIds[to]] = [orderedItemIds[to], orderedItemIds[index]];
      await rpc('agents.queue.reorder', { sessionId: queueSession, orderedItemIds,
        expectedRevisions: Object.fromEntries(queue.map(job => [job.queueItemId, job.revision])) });
    } else if (action === 'reassign') {
      const to = control.closest('[data-queue-id]').querySelector('[name="agent"]').value;
      if (!to) throw new Error('Select another agent.');
      const signature = JSON.stringify([id, item.revision, to, item.assignmentMode]);
      if (!reassignKeys.has(signature)) reassignKeys.set(signature, key());
      await rpc('steward.applyAssignment', { ...ref, sessionId: to, assignmentMode: item.assignmentMode,
        idempotencyKey: reassignKeys.get(signature) });
      reassignKeys.delete(signature);
    } else {
      await rpc('agents.queue.updateStatus', { ...ref, status: { park: 'waiting', unpark: 'queued', return: 'returned' }[action] });
    }
    await loadWorkspace(true);
  }

  async function topologyData(current, claimPrIds) {
    const projection = (async () => {
      const posts = new Map(), agents = new Map();
      let offset = 0;
      do {
        const page = await rpc('steward.snapshot', { limit: 200, offset });
        for (const post of array(page.openPosts)) posts.set(post.id, post);
        for (const agent of array(page.agents)) agents.set(agent.sessionId, agent);
        const offsets = [page.nextOffsets?.openPosts, page.nextOffsets?.agents].filter(next => next != null);
        if (!offsets.length) return { posts: [...posts.values()], agents: [...agents.values()] };
        const next = Math.min(...offsets);
        if (next <= offset) break;
        offset = next;
      } while (current());
      return { posts: [...posts.values()], agents: [...agents.values()], incomplete: true };
    })();
    const [state, jobs] = await Promise.allSettled([
      projection, readQueue({}, current),
    ]);
    const prs = new Map();
    for (const agent of array(state.value?.agents)) {
      for (const pr of array(agent.obligations?.openPrs)) prs.set(pr.prId, pr);
    }
    const missing = [...new Set(claimPrIds)].filter(id => !prs.has(id));
    let next = 0;
    await Promise.all(Array.from({ length: Math.min(6, missing.length) }, async () => {
      while (current() && next < missing.length) {
        const prId = missing[next++];
        try {
          const { pr } = await rpc('prs.get', { prId });
          if (pr && current()) prs.set(prId, { ...pr, checksState: checksState(pr) });
        } catch { /* Leave the claim visible without PR details. */ }
      }
    }));
    return { posts: array(state.value?.posts), prs, queue: array(jobs.value),
      incomplete: state.status === 'rejected' || jobs.status === 'rejected' || state.value?.incomplete };
  }

  more.addEventListener('click', () => { void loadForum(lens, true); });
  forum.addEventListener('change', event => {
    if (['agent', 'placement'].includes(event.target.name)) {
      const card = event.target.closest('[data-assignment-id]');
      if (card && !pendingAssignments.get(card.dataset.assignmentId)?.uncertain) {
        pendingAssignments.delete(card.dataset.assignmentId);
      }
    }
    if (event.target.name !== 'route') return;
    const scope = event.target.closest('[data-intake-id]');
    scope.querySelector('[name="task"]').closest('label').hidden = event.target.value !== 'continue_task';
    scope.querySelector('[data-placement]').hidden = event.target.value === 'instant_answer';
  });
  forum.addEventListener('toggle', event => {
    const panel = event.target;
    if (panel.dataset.override === undefined || !panel.open || panel.dataset.loading) return;
    panel.dataset.loading = 'true';
    const task = panel.querySelector('[name="task"]');
    void rpc('forum.threads.list', { limit: 500 }).then(threads => {
      const choices = new Set([...task.options].map(option => option.value));
      for (const thread of array(threads)) {
        if (['resolved', 'archived'].includes(thread.conversationStatus) || choices.has(thread.threadId)) continue;
        const option = el('option', thread.title || thread.threadId);
        option.value = thread.threadId;
        task.append(option);
      }
    }).catch(() => { delete panel.dataset.loading; });
  }, true);
  for (const root of [forum, workspace, topology]) root.addEventListener('click', event => {
    const btn = event.target.closest('button[data-fleet-action]');
    if (!btn || btn.disabled) return;
    const { fleetAction: action, recordId: id } = btn.dataset;
    if (action === 'task') { void openTask(id); return; }
    if (action === 'session') { selectSession(id); return; }
    if (root === workspace) { void act(btn, get('session-steward-status'), () => changeQueue(action, id, btn)); return; }
    if (action === 'export') {
      void act(btn, tuningStatus, async () => {
        const data = await rpc('intake.tuning.export');
        const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
        const anchor = el('a');
        anchor.href = url;
        anchor.download = 'routing-decisions.json';
        anchor.click();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
      });
      return;
    }
    if (action === 'copy') {
      void act(btn, tuningStatus, async () => {
        const data = await rpc('intake.tuning.export');
        copyText(array(data.decisions).map(row => JSON.stringify(row)).join('\n'), btn);
      });
      return;
    }
    if (action === 'review') {
      void act(btn, forumStatus, async () => {
        const item = await rpc('intake.get', { intakeId: id });
        intakes.set(id, item);
        latestId = id;
        latest.replaceChildren(intakeCard(item));
        latest.querySelector('button')?.focus();
      });
      return;
    }
    if (action === 'assign') {
      const node = btn.closest('[data-task-id]');
      void act(btn, node.querySelector('.fleet-status'), async () => {
        const agent = node.querySelector('[name="agent"]');
        const placement = node.querySelector('[name="placement"]');
        const { assignmentId, queueItemId, queueRevision } = node.dataset;
        const target = agent.value;
        const mode = placement.value;
        const signature = JSON.stringify([target, mode]);
        let pending = pendingAssignments.get(assignmentId);
        agent.disabled = placement.disabled = true;
        try {
          if (!pending || (!pending.uncertain && pending.signature !== signature)) {
            const ref = queueItemId ? { queueItemId } : { threadId: id };
            const hint = target && mode ? null : await rpc('steward.proposeAssignment', { ...ref,
              ...(mode === 'dedicated' ? { requirements: { dedicatedAgent: true } } : {}) });
            const assignmentMode = mode || hint.assignmentMode;
            const sessionId = target || (assignmentMode === hint.assignmentMode ? hint.targetSessionId : null);
            if (!sessionId) throw new Error('No eligible agent. Start a dedicated session or select a compatible agent.');
            const payload = { ...ref, ...(queueItemId ? { expectedRevision: Number(queueRevision) } : {}),
              sessionId, assignmentMode, idempotencyKey: key() };
            pending = { signature, payload, uncertain: false };
            pendingAssignments.set(assignmentId, pending);
          }
          const clear = () => {
            if (pendingAssignments.get(assignmentId) === pending) pendingAssignments.delete(assignmentId);
          };
          try {
            await rpc('steward.applyAssignment', pending.payload);
          } catch (err) {
            if (!pending.uncertain && definitiveAssignmentRejection(err)) {
              clear();
              if (err.code === 'revision-conflict') throw new Error(err.message + '. Reload Snapshot before retrying.');
              throw err;
            }
            pending.uncertain = true;
            if ([...agent.options].some(option => option.value === pending.payload.sessionId)) agent.value = pending.payload.sessionId;
            if ([...placement.options].some(option => option.value === pending.payload.assignmentMode)) placement.value = pending.payload.assignmentMode;
            throw err;
          }
          clear();
          if (!queueItemId && focusedTaskId === id) {
            posts.set(id, { ...posts.get(id), assignmentStatus: pending.payload.assignmentMode, assignedSessionId: pending.payload.sessionId });
            showFocusedTask();
          }
          await loadForum(lens);
        } finally {
          const locked = Boolean(pendingAssignments.get(assignmentId)?.uncertain);
          agent.disabled = placement.disabled = locked;
        }
      });
      return;
    }
    const node = btn.closest('[data-intake-id]');
    const item = findIntake(id);
    if (node && item && !activeIntakeActions.has(id)) void act(btn, node.querySelector('.fleet-status'), async () => {
      activeIntakeActions.add(id);
      try { await decide(node, action, item); }
      finally { activeIntakeActions.delete(id); }
    });
  });
  get('topo-search').addEventListener('input', renderTopology);

  return { loadForum, loadWorkspace, topologyData, openTask, linkTask, linkSession, requirements, assignedTo };
}
