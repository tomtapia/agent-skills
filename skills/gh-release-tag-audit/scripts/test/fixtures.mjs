export const ORG_TAG_RULESET = {
  id: 101,
  name: 'release-tags-restricted',
  target: 'tag',
  source_type: 'Organization',
  source: 'acme',
  enforcement: 'active',
  conditions: {
    ref_name: { include: ['refs/tags/release/*', 'refs/tags/v*'], exclude: [] },
  },
  rules: [
    { type: 'creation' },
    { type: 'update' },
    { type: 'deletion' },
    { type: 'non_fast_forward' },
  ],
  bypass_actors: [{ actor_type: 'Integration', actor_id: 123, bypass_mode: 'always' }],
  _origin: 'org',
  _applicable: true,
  _bypassVisible: true,
};

export function makeTagItem(overrides = {}) {
  return {
    name: 'v1.2.3',
    ref: 'refs/tags/v1.2.3',
    sha: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    compare: { ok: true, status: 'behind', ahead_by: 0, behind_by: 4 },
    pulls: {
      ok: true,
      items: [
        {
          number: 7,
          title: 'Release 1.2.3',
          base: 'main',
          merged_at: '2026-12-01T10:00:00Z',
          user: 'release-bot',
          reviews: { ok: true, approvals: ['reviewer-one'] },
        },
      ],
    },
    drift: { ok: true, added: [], changed: [], removed: [], savedFiles: [] },
    ...overrides,
  };
}

export function makeEnvironment(overrides = {}) {
  return {
    name: 'production',
    can_admins_bypass: false,
    protection_rules: [
      {
        type: 'required_reviewers',
        prevent_self_review: true,
        reviewers: [{ type: 'Team', reviewer: { slug: 'release-reviewers' } }],
      },
    ],
    deployment_branch_policy: { protected_branches: false, custom_branch_policies: true },
    policies: {
      ok: true,
      data: [
        { name: 'release/*', type: 'tag' },
        { name: 'v*', type: 'tag' },
      ],
    },
    secrets: { ok: true, data: [{ name: 'DEPLOY_TOKEN' }] },
    ...overrides,
  };
}

export function makeEvidence() {
  return {
    config: { recent: 5, allowedBypassActors: [] },
    target: { owner: 'acme', repo: 'app', fullName: 'acme/app', org: 'acme' },
    repo: {
      ok: true,
      data: {
        id: 42,
        name: 'app',
        full_name: 'acme/app',
        default_branch: 'main',
        private: true,
        owner: { login: 'acme', type: 'Organization' },
      },
    },
    rulesets: {
      repoList: { ok: true, data: [] },
      orgList: { ok: true, data: [ORG_TAG_RULESET] },
      all: [{ ...ORG_TAG_RULESET }],
    },
    branch: {
      rules: {
        ok: true,
        data: [
          {
            type: 'pull_request',
            parameters: {
              required_approving_review_count: 1,
              dismiss_stale_reviews_on_push: true,
              require_last_push_approval: true,
              require_code_owner_review: false,
            },
            ruleset_id: 201,
          },
        ],
      },
      legacyProtection: { ok: true, data: null },
    },
    environments: { ok: true, data: [makeEnvironment()] },
    secrets: {
      repo: { ok: true, data: [] },
      org: { ok: true, data: [] },
    },
    workflows: { ok: true, data: [] },
    workflowScan: {
      files: [],
      referencedEnvironments: ['production'],
      secretsReferenced: [],
      filesWithTagPush: [],
    },
    tags: {
      effectivePatterns: ['release/*', 'v*'],
      patternsSource: 'derived',
      releases: { ok: true, data: [{ tag_name: 'v1.2.3' }] },
      tags: { ok: true, data: [{ name: 'v1.2.3', sha: 'a'.repeat(40) }] },
      selected: ['v1.2.3'],
      skipped: false,
      items: [makeTagItem()],
    },
  };
}

export function statusMap(findings) {
  return Object.fromEntries(findings.map((item) => [item.id, item.status]));
}

export function findingById(findings, id) {
  return findings.find((item) => item.id === id);
}
