const choice = (name, instructions, values) => ({
  kind: 'choice', name, instructions, options: values.map(value => ({ value })),
});
const boolean = (name, instructions) => ({ kind: 'boolean', name, instructions });
const MAX_CANDIDATES = 15;
const NO_DUPLICATE = '__none__';
const THREAD_ID = /^[a-z0-9][a-z0-9._:/-]{0,127}$/iu;
const TOPIC_KEY = /^[a-z0-9][a-z0-9_-]{0,79}$/u;
const FALLBACK_TOPICS = ['gateway', 'host-runtime', 'deployment', 'storage', 'security', 'frontend', 'testing', 'general'];

function candidates(values, pattern, excluded = null) {
  return Array.isArray(values)
    ? [...new Set(values.filter(value => typeof value === 'string' && value !== excluded && pattern.test(value)))].slice(0, MAX_CANDIDATES)
    : [];
}

const QUESTIONS = new Map([
  ['domain-routing', [
    choice('domainShard', 'Which domain owns this topic?', ['general', 'platform', 'frontend', 'backend', 'infra', 'security']),
  ]],
  ['triage-overlap', [
    choice('priorityBand', 'What is the stated urgency?', ['low', 'normal', 'high', 'urgent']),
  ]],
  ['intake-routing', []],
  ['session-affinity', [
    choice('routing', 'Does this fit the prior session without a significant scope change?', ['resume-prior', 'fresh-session']),
  ]],
  ['knowledge-gate', [
    boolean('valuable', 'Does this contain reusable context worth distilling?'),
    boolean('suggestExternalPromotion', 'Is this an independently supported reusable practice worth nominating for operator review?'),
  ]],
  ['sweep-classify', [
    choice('recommendation', 'What should the operator consider doing with this quiet thread?', ['archive', 'park', 'promote', 'keep']),
    boolean('knowledgeWorthy', 'Does this contain reusable context worth distilling?'),
  ]],
]);

const failure = (code, message) => ({ ok: false, code, message });

export async function askHostDecision(req, getDecisions) {
  const baseQuestions = QUESTIONS.get(req.task);
  if (!baseQuestions || req.stateless !== true || !Array.isArray(req.transcript) || req.transcript.length !== 0) {
    return failure('invalid-input', 'decision.ask requires a supported task and an empty stateless transcript');
  }
  const payload = req.payload ?? {};
  const text = JSON.stringify(payload);
  if (text.length > 12_000) return failure('payload-too-large', 'decision.ask payload exceeds 12000 characters');

  const questions = [...baseQuestions];
  if (req.task === 'triage-overlap') {
    const threadIds = candidates(payload.candidateThreadIds, THREAD_ID, payload.threadId);
    questions.unshift(choice('classification', 'Classify as duplicate only if one of the supplied candidate threads covers the same work.', [
      'conversational', 'actionable', ...(threadIds.length ? ['duplicate'] : []),
    ]));
    if (threadIds.length) {
      questions.push(choice('duplicateOf', 'Which supplied candidate covers the same work? Choose __none__ if none matches.', [...threadIds, NO_DUPLICATE]));
    }
  } else if (req.task === 'intake-routing') {
    const ids = candidates(Array.isArray(payload.candidates) ? payload.candidates.map(item => item?.threadId).slice(0, 5) : [], THREAD_ID);
    questions.push(choice('routeKind', 'Does this message need only an answer, new work, or input to existing work?',
      ['instant_answer', 'new_task', ...(ids.length ? ['continue_task'] : [])]));
    if (ids.length) questions.push(choice('targetThreadId', 'For continue_task, which supplied candidate covers the message?', ids));
    questions.push(
      choice('proposedMode', 'For new_task, choose Discuss for conversation, Plan for design, or Autopilot for implementation.',
        ['Discuss', 'Plan', 'Autopilot']),
      choice('proposedAssignmentMode', 'For new_task, does the work need a dedicated agent or can it be queued?',
        ['dedicated', 'queued']),
    );
  } else if (req.task === 'knowledge-gate') {
    const seed = typeof payload.topicKey === 'string' && TOPIC_KEY.test(payload.topicKey) ? payload.topicKey : 'general';
    const keys = candidates(payload.candidateTopicKeys, TOPIC_KEY, seed);
    const topics = [...new Set([...keys, seed, ...(keys.length ? [] : FALLBACK_TOPICS)])];
    questions.push(choice('topicKey', 'Reuse an existing topic that describes the same subject. Otherwise use the suggested topic key or the closest subject.', topics));
  }

  const decisions = await getDecisions();
  if (typeof decisions?.ask !== 'function') {
    return failure('decision-unavailable', 'This Host SDK does not support stateless decision models');
  }
  const response = await decisions.ask({
    context: { kind: 'text', text },
    questions,
    timeoutMs: 12_000,
  });
  const byName = new Map((Array.isArray(response?.answers) ? response.answers : []).map(answer => [answer?.name, answer]));
  const result = {};
  for (const question of questions) {
    if (question.name === 'duplicateOf' && result.classification !== 'duplicate') continue;
    if (question.name === 'topicKey' && !result.valuable) continue;
    if (question.name === 'targetThreadId' && result.routeKind !== 'continue_task') continue;
    if (['proposedMode', 'proposedAssignmentMode'].includes(question.name) && result.routeKind !== 'new_task') continue;
    const answer = byName.get(question.name);
    const probability = question.kind === 'boolean' ? answer?.probability : answer?.confidence;
    if (answer?.kind !== question.kind || !Number.isFinite(probability) || probability < 0 || probability > 1
      || (question.kind === 'choice' && !question.options.some(option => option.value === answer.value))
      || (question.name === 'duplicateOf' && answer.value === NO_DUPLICATE)) {
      return failure('invalid-router-output', `decision.ask did not return a valid answer for "${question.name}"`);
    }
    result[question.name] = question.kind === 'boolean' ? probability > 0.5 : answer.value;
    if (question.name === 'domainShard' || question.name === 'routeKind') result.confidence = probability;
    if (['targetThreadId', 'proposedMode', 'proposedAssignmentMode'].includes(question.name)) {
      result.confidence = Math.min(result.confidence, probability);
    }
  }
  if (req.task === 'intake-routing') result.rationale = ({
    instant_answer: 'The message can be answered without starting work.',
    new_task: 'The message needs new work.',
    continue_task: 'A supplied thread covers the message.',
  })[result.routeKind];
  return { ok: true, result };
}
