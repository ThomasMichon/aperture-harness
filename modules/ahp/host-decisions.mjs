const choice = (name, instructions, values) => ({
  kind: 'choice', name, instructions, options: values.map(value => ({ value })),
});
const boolean = (name, instructions) => ({ kind: 'boolean', name, instructions });

const QUESTIONS = new Map([
  ['domain-routing', [
    choice('domainShard', 'Which domain owns this topic?', ['general', 'platform', 'frontend', 'backend', 'infra', 'security']),
  ]],
  ['triage-overlap', [
    choice('classification', 'Is this conversational, actionable, or a duplicate of known work?', ['conversational', 'actionable', 'duplicate']),
    choice('priorityBand', 'What is the stated urgency?', ['low', 'normal', 'high', 'urgent']),
  ]],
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
  const questions = QUESTIONS.get(req.task);
  if (!questions || req.stateless !== true || !Array.isArray(req.transcript) || req.transcript.length !== 0) {
    return failure('invalid-input', 'decision.ask requires a supported task and an empty stateless transcript');
  }
  const text = JSON.stringify(req.payload ?? {});
  if (text.length > 12_000) return failure('payload-too-large', 'decision.ask payload exceeds 12000 characters');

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
    const answer = byName.get(question.name);
    const probability = question.kind === 'boolean' ? answer?.probability : answer?.confidence;
    if (answer?.kind !== question.kind || !Number.isFinite(probability) || probability < 0 || probability > 1
      || (question.kind === 'choice' && !question.options.some(option => option.value === answer.value))) {
      return failure('invalid-router-output', `decision.ask did not return a valid answer for "${question.name}"`);
    }
    result[question.name] = question.kind === 'boolean' ? probability > 0.5 : answer.value;
    if (question.name === 'domainShard') result.confidence = probability;
  }
  return { ok: true, result };
}
