import test from 'node:test';
import assert from 'node:assert/strict';

import {
  classifySecretName,
  evaluate,
  evaluateBranchReview,
  evaluateEnvironments,
  evaluateRecentTags,
  evaluateSecrets,
  evaluateTagRulesets,
  getBranchReviewFacts,
  overallVerdict,
} from '../lib/evaluate.mjs';
import {
  ORG_TAG_RULESET,
  findingById,
  makeEnvironment,
  makeEvidence,
  makeTagItem,
  statusMap,
} from './fixtures.mjs';

function expectStatuses(findings, expected) {
  const actual = statusMap(findings);
  for (const [id, status] of Object.entries(expected)) {
    assert.equal(actual[id], status, `${id}: expected ${status}, got ${actual[id]} (${findingById(findings, id)?.summary})`);
  }
}

function setRulesets(evidence, rulesets) {
  evidence.rulesets.all = rulesets;
}

function repoTagRuleset(overrides = {}) {
  return {
    ...ORG_TAG_RULESET,
    id: 301,
    name: 'repo-release-tags',
    source_type: 'Repository',
    source: 'acme/app',
    _origin: 'repo',
    _applicable: true,
    ...overrides,
  };
}

test('compliant fixture: deterministic controls pass and workflow controls wait for agent review', () => {
  const findings = evaluate(makeEvidence());
  expectStatuses(findings, {
    'RT-01': 'PASS',
    'RT-02': 'PASS',
    'RT-03': 'PASS',
    'RT-04': 'PASS',
    'BR-01': 'PASS',
    'EN-01': 'PASS',
    'EN-02': 'PASS',
    'WF-01': 'AGENT_REVIEW',
    'WF-02': 'AGENT_REVIEW',
    'WF-03': 'PASS',
    'SEC-01': 'PASS',
    'SEC-02': 'PASS',
    'SEC-03': 'AGENT_REVIEW',
    'TAG-01': 'PASS',
  });
  assert.equal(overallVerdict(findings), 'INCOMPLETE');

  const completed = findings.map((item) =>
    item.status === 'AGENT_REVIEW' ? { ...item, status: 'PASS' } : item,
  );
  assert.equal(overallVerdict(completed), 'PASS');
});

test('org coverage missing but repo ruleset covers: RT-01 WARN, rest pass', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [repoTagRuleset()]);
  expectStatuses(evaluateTagRulesets(evidence), {
    'RT-01': 'WARN',
    'RT-02': 'PASS',
    'RT-03': 'PASS',
    'RT-04': 'PASS',
  });
});

test('no covering tag ruleset: RT-01/02/04 fail and RT-03 warns', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, []);
  expectStatuses(evaluateTagRulesets(evidence), {
    'RT-01': 'FAIL',
    'RT-02': 'FAIL',
    'RT-03': 'WARN',
    'RT-04': 'FAIL',
  });
});

test('partial ref coverage fails RT-01 and RT-02', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [
    {
      ...ORG_TAG_RULESET,
      conditions: { ref_name: { include: ['refs/tags/release/*'], exclude: [] } },
    },
  ]);
  evidence.tags.items = [];
  expectStatuses(evaluateTagRulesets(evidence), {
    'RT-01': 'FAIL',
    'RT-02': 'FAIL',
  });
});

test('creation rule is required for RT-02', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [
    { ...ORG_TAG_RULESET, rules: [{ type: 'update' }, { type: 'deletion' }, { type: 'non_fast_forward' }] },
  ]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-02': 'FAIL', 'RT-03': 'PASS' });
});

test('update/deletion/non_fast_forward gaps warn on RT-03', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [{ ...ORG_TAG_RULESET, rules: [{ type: 'creation' }, { type: 'update' }] }]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-01': 'PASS', 'RT-02': 'PASS', 'RT-03': 'WARN' });

  setRulesets(evidence, [
    { ...ORG_TAG_RULESET, rules: [{ type: 'creation' }, { type: 'update' }, { type: 'deletion' }] },
  ]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-03': 'WARN' });
});

test('ruleset read failure yields NOT_VERIFIED for tag controls', () => {
  const evidence = makeEvidence();
  evidence.rulesets.repoList = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  const findings = evaluateTagRulesets(evidence);
  assert.deepEqual(
    findings.map((item) => item.status),
    ['NOT_VERIFIED', 'NOT_VERIFIED', 'NOT_VERIFIED', 'NOT_VERIFIED'],
  );
});

test('RT-04 rejects non-automation bypass actors and exempt mode', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [
    {
      ...ORG_TAG_RULESET,
      bypass_actors: [
        { actor_type: 'OrganizationAdmin', actor_id: null, bypass_mode: 'always' },
        { actor_type: 'RepositoryRole', actor_id: 5, bypass_mode: 'always' },
        { actor_type: 'Team', actor_id: 9, bypass_mode: 'pull_request' },
        { actor_type: 'User', actor_id: 12, bypass_mode: 'always' },
        { actor_type: 'DeployKey', actor_id: null, bypass_mode: 'always' },
        { actor_type: 'Integration', actor_id: 123, bypass_mode: 'exempt' },
      ],
    },
  ]);
  const finding = evaluateTagRulesets(evidence).find((item) => item.id === 'RT-04');
  assert.equal(finding.status, 'FAIL');
  assert.ok(finding.details.some((line) => line.includes('OrganizationAdmin')));
  assert.ok(finding.details.some((line) => line.includes('bypass_mode=exempt')));
});

test('RT-04 allowlist and hidden bypass actors', () => {
  const evidence = makeEvidence();
  evidence.config.allowedBypassActors = ['Integration:123'];
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-04': 'PASS' });

  evidence.config.allowedBypassActors = ['Integration:999'];
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-04': 'FAIL' });

  evidence.config.allowedBypassActors = [];
  setRulesets(evidence, [
    (() => {
      const ruleset = { ...ORG_TAG_RULESET };
      delete ruleset.bypass_actors;
      return ruleset;
    })(),
  ]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-04': 'NOT_VERIFIED' });
});

test('RT-04 empty bypass list warns (restrictive but automation must be added explicitly)', () => {
  const evidence = makeEvidence();
  setRulesets(evidence, [{ ...ORG_TAG_RULESET, bypass_actors: [] }]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-04': 'WARN' });
});

test('user-owned repo with repo-level tag ruleset: RT-01 WARN; without coverage: FAIL', () => {
  const evidence = makeEvidence();
  evidence.repo.data.owner = { login: 'someone', type: 'User' };
  evidence.target.org = null;
  setRulesets(evidence, [repoTagRuleset()]);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-01': 'WARN', 'RT-02': 'PASS' });
  setRulesets(evidence, []);
  expectStatuses(evaluateTagRulesets(evidence), { 'RT-01': 'FAIL', 'RT-02': 'FAIL' });
});

test('BR-01: compliant ruleset rule passes; legacy protection also passes with note', () => {
  const evidence = makeEvidence();
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'PASS' });

  evidence.branch.rules = { ok: true, data: [] };
  evidence.branch.legacyProtection = {
    ok: true,
    data: {
      required_pull_request_reviews: {
        required_approving_review_count: 1,
        dismiss_stale_reviews: true,
        require_last_push_approval: true,
      },
      enforce_admins: { enabled: true },
    },
  };
  const finding = evaluateBranchReview(evidence);
  assert.equal(finding.status, 'PASS');
  assert.ok(finding.details.some((line) => line.includes('legacy branch protection')));
});

test('BR-01: zero approvals or stale reviews allowed fails', () => {
  const evidence = makeEvidence();
  evidence.branch.rules.data[0].parameters.required_approving_review_count = 0;
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'FAIL' });

  evidence.branch.rules.data[0].parameters.required_approving_review_count = 1;
  evidence.branch.rules.data[0].parameters.dismiss_stale_reviews_on_push = false;
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'FAIL' });
});

test('BR-01: last-push approval off or broad bypass warns', () => {
  const evidence = makeEvidence();
  evidence.branch.rules.data[0].parameters.require_last_push_approval = false;
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'WARN' });

  const evidence2 = makeEvidence();
  evidence2.rulesets.all.push({
    id: 202,
    name: 'branch-main',
    target: 'branch',
    source_type: 'Organization',
    source: 'acme',
    enforcement: 'active',
    conditions: { ref_name: { include: ['~DEFAULT_BRANCH'], exclude: [] } },
    rules: [{ type: 'pull_request', parameters: {} }],
    bypass_actors: [{ actor_type: 'RepositoryRole', actor_id: 5, bypass_mode: 'always' }],
    _origin: 'org',
    _applicable: true,
    _bypassVisible: true,
  });
  expectStatuses([evaluateBranchReview(evidence2)], { 'BR-01': 'WARN' });
});

test('BR-01: missing review rule fails; unreadable sources are NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.branch.rules = { ok: true, data: [] };
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'FAIL' });

  evidence.branch.rules = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  evidence.branch.legacyProtection = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'NOT_VERIFIED' });

  evidence.branch.rules = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  evidence.branch.legacyProtection = { ok: true, data: null };
  expectStatuses([evaluateBranchReview(evidence)], { 'BR-01': 'NOT_VERIFIED' });
});

test('branch facts aggregate every pull_request rule and treat unreadable legacy protection as unknown', () => {
  const evidence = makeEvidence();
  evidence.branch.rules.data.push({
    type: 'pull_request',
    parameters: {
      required_approving_review_count: 2,
      dismiss_stale_reviews_on_push: true,
      require_last_push_approval: true,
    },
    ruleset_id: 202,
  });
  assert.equal(getBranchReviewFacts(evidence).requiredApprovingReviewCount, 2);

  const evidence2 = makeEvidence();
  evidence2.branch.rules = { ok: true, data: [] };
  evidence2.branch.legacyProtection = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses([evaluateBranchReview(evidence2)], { 'BR-01': 'NOT_VERIFIED' });
});

test('branch facts pick the stricter aggregate of ruleset and legacy protection', () => {
  const evidence = makeEvidence();
  evidence.branch.legacyProtection = {
    ok: true,
    data: {
      required_pull_request_reviews: {
        required_approving_review_count: 3,
        dismiss_stale_reviews: false,
        require_last_push_approval: false,
      },
    },
  };
  const facts = getBranchReviewFacts(evidence);
  assert.equal(facts.requiredApprovingReviewCount, 3);
  assert.equal(facts.dismissStaleReviewsOnPush, true);
  assert.equal(facts.requireLastPushApproval, true);
});

test('ENV controls: no referenced environments waits for agent review', () => {
  const evidence = makeEvidence();
  evidence.workflowScan.referencedEnvironments = [];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-01': 'AGENT_REVIEW', 'EN-02': 'AGENT_REVIEW' });
});

test('ENV controls: missing environment, missing reviewers, self-review, admin bypass', () => {
  const evidence = makeEvidence();
  evidence.workflowScan.referencedEnvironments = ['production', 'ghost'];
  let findings = evaluateEnvironments(evidence);
  expectStatuses(findings, { 'EN-01': 'FAIL', 'EN-02': 'FAIL' });

  evidence.workflowScan.referencedEnvironments = ['production'];
  evidence.environments.data = [
    makeEnvironment({
      protection_rules: [{ type: 'required_reviewers', prevent_self_review: true, reviewers: [] }],
    }),
  ];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-01': 'FAIL' });

  evidence.environments.data = [
    makeEnvironment({
      protection_rules: [
        { type: 'required_reviewers', prevent_self_review: false, reviewers: [{ type: 'User', reviewer: { login: 'a' } }] },
      ],
      can_admins_bypass: true,
    }),
  ];
  const envFinding = findingById(evaluateEnvironments(evidence), 'EN-01');
  assert.equal(envFinding.status, 'WARN');
  assert.ok(envFinding.details.some((line) => line.includes('prevent_self_review')));
  assert.ok(envFinding.details.some((line) => line.includes('can_admins_bypass')));
});

test('ENV-02: null policy fails, protected branches warn, broad tag policy fails, unmatched warns', () => {
  const evidence = makeEvidence();
  evidence.environments.data = [makeEnvironment({ deployment_branch_policy: null })];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-02': 'FAIL' });

  evidence.environments.data = [
    makeEnvironment({ deployment_branch_policy: { protected_branches: true, custom_branch_policies: false }, policies: { ok: true, data: [] } }),
  ];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-02': 'WARN' });

  evidence.environments.data = [
    makeEnvironment({ policies: { ok: true, data: [{ name: '*', type: 'tag' }] } }),
  ];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-02': 'FAIL' });

  evidence.environments.data = [
    makeEnvironment({ policies: { ok: true, data: [{ name: 'hotfix/*', type: 'tag' }] } }),
  ];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-02': 'WARN' });

  evidence.environments.data = [makeEnvironment({ policies: { ok: true, data: [] } })];
  expectStatuses(evaluateEnvironments(evidence), { 'EN-02': 'WARN' });
});

test('ENV control read failures yield NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.environments = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses(evaluateEnvironments(evidence), { 'EN-01': 'NOT_VERIFIED', 'EN-02': 'NOT_VERIFIED' });
});

test('secret classification heuristic', () => {
  assert.deepEqual(classifySecretName('AWS_ACCESS_KEY_ID'), { deployRelated: true, longLivedCloud: true });
  assert.deepEqual(classifySecretName('AWS_SECRET_ACCESS_KEY'), { deployRelated: true, longLivedCloud: true });
  assert.deepEqual(classifySecretName('DEPLOY_TOKEN'), { deployRelated: true, longLivedCloud: false });
  assert.deepEqual(classifySecretName('DATABASE_URL'), { deployRelated: true, longLivedCloud: false });
  assert.deepEqual(classifySecretName('NPM_TOKEN'), { deployRelated: true, longLivedCloud: false });
  assert.deepEqual(classifySecretName('CODECOV_TOKEN'), { deployRelated: false, longLivedCloud: false });
  assert.deepEqual(classifySecretName('SLACK_WEBHOOK_URL'), { deployRelated: false, longLivedCloud: false });
  assert.deepEqual(classifySecretName('MY_SSH_PRIVATE_KEY'), { deployRelated: true, longLivedCloud: false });
});

test('SEC controls: repo/org-wide deploy secret fails and long-lived cloud key warns', () => {
  const evidence = makeEvidence();
  evidence.secrets.repo = { ok: true, data: [{ name: 'AWS_ACCESS_KEY_ID' }, { name: 'CODECOV_TOKEN' }] };
  const findings = evaluateSecrets(evidence);
  expectStatuses(findings, { 'SEC-01': 'FAIL', 'SEC-02': 'WARN' });

  const evidence2 = makeEvidence();
  evidence2.secrets.org = {
    ok: true,
    data: [
      { name: 'AWS_SECRET_ACCESS_KEY', visibility: 'selected', accessibleToRepo: true },
      { name: 'PROD_DEPLOY_TOKEN', visibility: 'selected', accessibleToRepo: false },
    ],
  };
  expectStatuses(evaluateSecrets(evidence2), { 'SEC-01': 'FAIL', 'SEC-02': 'WARN' });
  const sec01 = findingById(evaluateSecrets(evidence2), 'SEC-01');
  assert.ok(!sec01.details.some((line) => line.includes('PROD_DEPLOY_TOKEN')));
});

test('SEC-01: org secret with unknown accessibility is NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.secrets.org = {
    ok: true,
    data: [{ name: 'PROD_DEPLOY_TOKEN', visibility: 'selected', accessibleToRepo: null }],
  };
  expectStatuses(evaluateSecrets(evidence), { 'SEC-01': 'NOT_VERIFIED', 'SEC-02': 'PASS' });
});

test('SEC-01: environment deploy secret without reviewers fails; protected environment passes', () => {
  const evidence = makeEvidence();
  evidence.environments.data = [
    makeEnvironment({
      protection_rules: [],
      secrets: { ok: true, data: [{ name: 'DEPLOY_KEY' }] },
    }),
  ];
  expectStatuses(evaluateSecrets(evidence), { 'SEC-01': 'FAIL', 'SEC-02': 'PASS' });

  const evidence2 = makeEvidence();
  evidence2.environments.data = [makeEnvironment({ secrets: { ok: true, data: [{ name: 'AWS_ACCESS_KEY_ID' }] } })];
  expectStatuses(evaluateSecrets(evidence2), { 'SEC-01': 'PASS', 'SEC-02': 'WARN' });
});

test('SEC controls: unreadable secret inventory is NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.secrets.repo = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses(evaluateSecrets(evidence), { 'SEC-01': 'NOT_VERIFIED', 'SEC-02': 'NOT_VERIFIED' });
});

test('SEC-01: environments inventory failure is NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.environments = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses(evaluateSecrets(evidence), { 'SEC-01': 'NOT_VERIFIED', 'SEC-02': 'NOT_VERIFIED' });
});

test('TAG-01 and WF-03: compliant recent tag passes', () => {
  const findings = evaluateRecentTags(makeEvidence());
  expectStatuses(findings, { 'TAG-01': 'PASS', 'WF-03': 'PASS' });
});

test('TAG-01: tag commit off the default branch fails and unexplained drift fails WF-03', () => {
  const evidence = makeEvidence();
  evidence.tags.items = [
    makeTagItem({
      compare: { ok: true, status: 'ahead', ahead_by: 2, behind_by: 0 },
      drift: { ok: true, added: ['evil.yml'], changed: [], removed: [], savedFiles: ['tag-workflows/v1.2.3/evil.yml'] },
    }),
  ];
  const findings = evaluateRecentTags(evidence);
  expectStatuses(findings, { 'TAG-01': 'FAIL', 'WF-03': 'FAIL' });
  assert.ok(findingById(findings, 'TAG-01').details.some((line) => line.includes('not on the default branch')));
});

test('TAG-01: merged PR without approval fails; no merged PR fails', () => {
  const evidence = makeEvidence();
  evidence.tags.items = [
    makeTagItem({
      pulls: {
        ok: true,
        items: [
          { number: 8, base: 'main', merged_at: '2026-12-01T00:00:00Z', user: 'dev', reviews: { ok: true, approvals: [] } },
        ],
      },
    }),
  ];
  expectStatuses(evaluateRecentTags(evidence), { 'TAG-01': 'FAIL' });

  evidence.tags.items = [
    makeTagItem({
      pulls: { ok: true, items: [{ number: 9, base: 'main', merged_at: null, user: 'dev', reviews: { ok: true, approvals: ['x'] } }] },
      drift: { ok: true, added: ['evil.yml'], changed: [], removed: [], savedFiles: [] },
    }),
  ];
  expectStatuses(evaluateRecentTags(evidence), { 'TAG-01': 'FAIL', 'WF-03': 'FAIL' });
});

test('TAG-01 uses branch required approval count as the floor', () => {
  const evidence = makeEvidence();
  evidence.branch.rules.data[0].parameters.required_approving_review_count = 2;
  expectStatuses(evaluateRecentTags(evidence), { 'TAG-01': 'FAIL', 'WF-03': 'FAIL' });
});

test('TAG-01: drift on reviewed older tags is explained and passes WF-03', () => {
  const evidence = makeEvidence();
  evidence.tags.items = [
    makeTagItem({
      drift: { ok: true, added: [], changed: ['deploy.yml'], removed: [], savedFiles: ['tag-workflows/v1.2.3/deploy.yml'] },
    }),
  ];
  const findings = evaluateRecentTags(evidence);
  expectStatuses(findings, { 'TAG-01': 'PASS', 'WF-03': 'PASS' });
  assert.ok(findingById(findings, 'WF-03').details.some((line) => line.includes('explained by TAG-01')));
});

test('TAG-01: unreadable compare/reviews is NOT_VERIFIED; disabled inspection is NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.tags.items = [makeTagItem({ compare: { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } } })];
  expectStatuses(evaluateRecentTags(evidence), { 'TAG-01': 'NOT_VERIFIED', 'WF-03': 'NOT_VERIFIED' });

  const disabled = makeEvidence();
  disabled.config.recent = 0;
  disabled.tags.skipped = true;
  expectStatuses(evaluateRecentTags(disabled), { 'TAG-01': 'NOT_VERIFIED', 'WF-03': 'NOT_VERIFIED' });

  const noTags = makeEvidence();
  noTags.tags.items = [];
  expectStatuses(evaluateRecentTags(noTags), { 'TAG-01': 'PASS', 'WF-03': 'PASS' });
});

test('TAG-01: both tag and release APIs failing is NOT_VERIFIED', () => {
  const evidence = makeEvidence();
  evidence.tags.items = [];
  evidence.tags.tags = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  evidence.tags.releases = { ok: false, error: { kind: 'forbidden', status: 403, message: 'Forbidden' } };
  expectStatuses(evaluateRecentTags(evidence), { 'TAG-01': 'NOT_VERIFIED', 'WF-03': 'NOT_VERIFIED' });
});
