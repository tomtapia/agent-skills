// Deterministic evaluation of collected evidence.
// Workflow source judgments (WF-01, WF-02, SEC-03) are intentionally left as
// AGENT_REVIEW: they require reading the YAML and cannot be reduced to a regex.

import {
  fnmatch,
  isBroadTagPolicy,
  isOrgLevelRuleset,
  refMatchesRuleset,
  rulesetAppliesToRepo,
  tagPatternRef,
} from './refs.mjs';

export const CONTROL_DEFINITIONS = {
  'RT-01': {
    title: 'Organization-wide release tag ruleset covers release tags',
    severity: 'High',
  },
  'RT-02': {
    title: 'Release tag creation is restricted by covering rulesets',
    severity: 'High',
  },
  'RT-03': {
    title: 'Release tags are protected against update and deletion',
    severity: 'Medium',
  },
  'RT-04': {
    title: 'Tag ruleset bypass actors are limited to release automation',
    severity: 'High',
  },
  'BR-01': {
    title: 'Default branch requires approved pull requests with stale review dismissal',
    severity: 'High',
  },
  'EN-01': {
    title: 'Deployment environments require reviewer approval',
    severity: 'High',
  },
  'EN-02': {
    title: 'Environment deployment policy restricts refs to release tags',
    severity: 'High',
  },
  'WF-01': {
    title: 'Deployment workflow verifies the tag commit is on the default branch',
    severity: 'High',
  },
  'WF-02': {
    title: 'Deployment workflow verifies reviewed or approved provenance',
    severity: 'High',
  },
  'WF-03': {
    title: 'Workflow files at release tags come from reviewed commits',
    severity: 'Medium',
  },
  'SEC-01': {
    title: 'Deployment secrets are scoped to protected environments',
    severity: 'High',
  },
  'SEC-02': {
    title: 'CI/CD avoids long-lived cloud credentials',
    severity: 'Medium',
  },
  'SEC-03': {
    title: 'Deployment workflows are hardened against poisoning and injection',
    severity: 'Medium',
  },
  'TAG-01': {
    title: 'Recent release tags point to reviewed commits on the default branch',
    severity: 'High',
  },
};

export const CONTROL_ORDER = Object.keys(CONTROL_DEFINITIONS);

const AGENT_REVIEW_IDS = ['WF-01', 'WF-02', 'SEC-03'];

function finding(id, status, summary, details = []) {
  const definition = CONTROL_DEFINITIONS[id];
  return {
    id,
    title: definition.title,
    severity: definition.severity,
    status,
    summary,
    details: details.filter((line) => typeof line === 'string' && line.length > 0),
  };
}

function unique(values) {
  return [...new Set(values)];
}

function labelRuleset(ruleset) {
  const level = isOrgLevelRuleset(ruleset) ? 'organization' : 'repository';
  return `"${ruleset.name}" (id ${ruleset.id}, ${level}-level, enforcement ${ruleset.enforcement})`;
}

function hasRuleType(ruleset, type) {
  return Array.isArray(ruleset.rules) && ruleset.rules.some((rule) => rule?.type === type);
}

function sectionIssue(section) {
  if (!section) return 'section missing';
  if (section.ok) return null;
  return `${section.error?.kind ?? 'error'}${section.error?.status ? ` (HTTP ${section.error.status})` : ''}: ${section.error?.message ?? 'failed'}`;
}

function prepareTagRulesets(evidence) {
  const repo = evidence.repo?.data ?? {};
  const rulesets = Array.isArray(evidence.rulesets?.all) ? evidence.rulesets.all : [];
  const prepared = rulesets
    .filter((ruleset) => ruleset && ruleset.target === 'tag')
    .map((ruleset) => {
      let applicable = ruleset._applicable;
      if (applicable === undefined) {
        applicable = ruleset._origin === 'repo-list' ? true : rulesetAppliesToRepo(ruleset, repo);
      }
      return { ...ruleset, _applicableResolved: applicable };
    });
  const active = prepared.filter(
    (ruleset) => ruleset.enforcement === 'active' && ruleset._applicableResolved !== false,
  );
  return {
    all: prepared,
    activeCountable: active.filter((ruleset) => ruleset._applicableResolved === true),
    unknownApplicability: active.filter((ruleset) => ruleset._applicableResolved === null),
  };
}

function coverageRefsFor(evidence) {
  const patterns = Array.isArray(evidence.tags?.effectivePatterns)
    ? evidence.tags.effectivePatterns
    : [];
  const refs = patterns.map(tagPatternRef);
  for (const item of evidence.tags?.items ?? []) {
    if (item?.name) refs.push(`refs/tags/${item.name}`);
  }
  if (refs.length === 0) {
    for (const pattern of ['release/*', 'v*']) refs.push(tagPatternRef(pattern));
  }
  return unique(refs);
}

function coveringTagRulesets(prepared, ref) {
  return prepared.activeCountable.filter((ruleset) =>
    refMatchesRuleset(ruleset, ref, { target: 'tag' }),
  );
}

export function evaluateTagRulesets(evidence) {
  const repo = evidence.repo?.data ?? {};
  const repoListOk = evidence.rulesets?.repoList?.ok === true;
  const orgList = evidence.rulesets?.orgList;
  const orgListIssue = orgList && !orgList.skipped ? sectionIssue(orgList) : null;
  const permissionNotes = [];
  if (!repoListOk) {
    const issue = sectionIssue(evidence.rulesets?.repoList);
    return ['RT-01', 'RT-02', 'RT-03', 'RT-04'].map((id) =>
      finding(id, 'NOT_VERIFIED', `Repository rulesets could not be read: ${issue}.`, [
        'A token with read access to the repository rulesets is required; rerun with the appropriate gh scopes.',
      ]),
    );
  }
  if (orgList && !orgList.ok && !orgList.skipped) {
    permissionNotes.push(
      `Organization ruleset enumeration failed (${orgListIssue}); applicability relies on repository rulesets with includes_parents=true.`,
    );
  }

  const prepared = prepareTagRulesets(evidence);
  const refs = coverageRefsFor(evidence);
  const orgRepo = repo.owner?.type === 'Organization' || Boolean(evidence.target?.org);
  const findings = [];

  if (prepared.unknownApplicability.length > 0) {
    permissionNotes.push(
      `${prepared.unknownApplicability.length} active tag ruleset(s) target repositories by custom properties and cannot be matched to this repository: ${prepared.unknownApplicability
        .map((ruleset) => `#${ruleset.id} ${ruleset.name}`)
        .join(', ')}.`,
    );
  }

  // RT-01: org-level coverage.
  {
    const missingOrg = [];
    const missingAll = [];
    const repoOnly = [];
    for (const ref of refs) {
      const covering = coveringTagRulesets(prepared, ref);
      const orgCovering = covering.filter((ruleset) => isOrgLevelRuleset(ruleset));
      if (orgCovering.length === 0) missingOrg.push(ref);
      if (covering.length === 0) missingAll.push(ref);
      else if (orgCovering.length === 0) repoOnly.push(ref);
    }

    let status;
    let summary;
    if (!orgRepo) {
      if (missingAll.length > 0) {
        status = 'FAIL';
        summary = 'No active tag ruleset covers all release tag patterns for this repository.';
      } else {
        status = 'WARN';
        summary =
          'User-owned repository: organization-wide rulesets are not applicable; coverage comes from repository-level tag rulesets.';
      }
    } else if (missingOrg.length === 0) {
      status = 'PASS';
      summary = 'An active organization-level tag ruleset covers every release tag pattern and inspected release tag.';
    } else if (missingAll.length === 0) {
      status = 'WARN';
      summary =
        'Release tags are covered only by repository-level rulesets; no active organization-level tag ruleset covers them.';
    } else {
      status = 'FAIL';
      summary = 'No active organization-level tag ruleset covers every release tag pattern.';
    }

    const details = [];
    for (const ref of refs) {
      const covering = coveringTagRulesets(prepared, ref);
      if (covering.length === 0) details.push(`${ref}: no active applicable tag ruleset covers this ref.`);
      else details.push(`${ref}: covered by ${covering.map(labelRuleset).join('; ')}.`);
    }
    if (repoOnly.length > 0 && orgRepo) {
      details.push(`Covered only at repository level: ${repoOnly.join(', ')}.`);
    }
    if (missingAll.length > 0) details.push(`Uncovered refs: ${missingAll.join(', ')}.`);
    details.push(...permissionNotes);

    findings.push(finding('RT-01', status, summary, details));
  }

  // RT-02: creation rule.
  {
    const missing = [];
    const unknown = [];
    for (const ref of refs) {
      const covering = coveringTagRulesets(prepared, ref);
      if (covering.length === 0) {
        missing.push(`${ref} (no covering ruleset)`);
        continue;
      }
      if (covering.some((ruleset) => hasRuleType(ruleset, 'creation'))) continue;
      if (covering.some((ruleset) => !Array.isArray(ruleset.rules))) {
        unknown.push(ref);
      } else {
        missing.push(`${ref} (covering rulesets have no creation rule)`);
      }
    }
    let status = 'PASS';
    let summary = 'Every release tag ref is covered by an active ruleset with a creation rule.';
    if (missing.length > 0) {
      status = 'FAIL';
      summary = 'Some release tag refs are not covered by an active ruleset that restricts tag creation.';
    } else if (unknown.length > 0) {
      status = 'NOT_VERIFIED';
      summary = 'Ruleset rules could not be read for some release tag refs, so creation restrictions are unverified.';
    }
    findings.push(
      finding('RT-02', status, summary, [
        ...missing.map((entry) => `Missing creation rule: ${entry}.`),
        ...unknown.map((ref) => `Unknown rules (ruleset detail unavailable): ${ref}.`),
      ]),
    );
  }

  // RT-03: immutability (update, deletion, non-fast-forward).
  {
    const missingCore = [];
    const advisory = [];
    const unknown = [];
    for (const ref of refs) {
      const covering = coveringTagRulesets(prepared, ref);
      if (covering.length === 0) {
        missingCore.push(`${ref}: no covering tag ruleset.`);
        continue;
      }
      const rulesKnown = covering.some((ruleset) => Array.isArray(ruleset.rules));
      if (!rulesKnown) {
        unknown.push(ref);
        continue;
      }
      const types = new Set();
      for (const ruleset of covering) {
        for (const rule of ruleset.rules ?? []) types.add(rule?.type);
      }
      const absent = ['update', 'deletion', 'non_fast_forward'].filter((type) => !types.has(type));
      if (absent.includes('update') || absent.includes('deletion')) {
        missingCore.push(`${ref}: missing ${absent.filter((type) => type !== 'non_fast_forward').join(', ')}.`);
      } else if (absent.includes('non_fast_forward')) {
        advisory.push(`${ref}: no non_fast_forward rule.`);
      }
    }
    let status = 'PASS';
    let summary = 'Covering rulesets restrict update, deletion, and non-fast-forward operations on release tags.';
    if (missingCore.length > 0) {
      status = 'WARN';
      summary = 'Some release tags are missing update or deletion restrictions (or any covering tag ruleset).';
    } else if (unknown.length > 0) {
      status = 'NOT_VERIFIED';
      summary = 'Ruleset rules could not be read for some refs, so tag immutability is unverified.';
    } else if (advisory.length > 0) {
      status = 'WARN';
      summary = 'Update and deletion are restricted, but non_fast_forward is not configured on every release tag.';
    }
    findings.push(finding('RT-03', status, summary, [...missingCore, ...advisory, ...unknown.map((ref) => `Unknown rules: ${ref}.`)]));
  }

  // RT-04: bypass actors.
  {
    const relevant = [];
    const seen = new Set();
    for (const ref of refs) {
      for (const ruleset of coveringTagRulesets(prepared, ref)) {
        const key = `${ruleset.source_type ?? 'Repository'}:${ruleset.id}`;
        if (!seen.has(key)) {
          seen.add(key);
          relevant.push(ruleset);
        }
      }
    }
    const allowList = Array.isArray(evidence.config?.allowedBypassActors)
      ? evidence.config.allowedBypassActors
      : [];

    if (relevant.length === 0) {
      findings.push(
        finding(
          'RT-04',
          'FAIL',
          'No active covering release tag ruleset exists, so bypass cannot be limited to approved release automation.',
          [],
        ),
      );
    } else {
      const violations = [];
      const unverified = [];
      const empty = [];
      const allowedIntegrations = [];
      const notes = [];

      for (const ruleset of relevant) {
        const label = labelRuleset(ruleset);
        const bypassVisible =
          Object.prototype.hasOwnProperty.call(ruleset, 'bypass_actors') &&
          Array.isArray(ruleset.bypass_actors);
        if (!bypassVisible) {
          unverified.push(
            `${label}: bypass_actors is hidden; reading it requires write access to the ruleset (admin permission).`,
          );
          continue;
        }
        const actors = ruleset.bypass_actors;
        if (actors.length === 0) {
          empty.push(label);
          continue;
        }
        for (const actor of actors) {
          const type = actor?.actor_type;
          const id = actor?.actor_id;
          const mode = actor?.bypass_mode ?? 'always';
          const actorLabel = `${type ?? 'unknown'}:${id ?? 'null'}`;
          if (mode !== 'always') {
            violations.push(`${label}: ${actorLabel} uses bypass_mode=${mode} (only always is acceptable on tag rulesets).`);
          }
          if (type === 'Integration') {
            const allowed =
              allowList.length === 0 ||
              allowList.includes('Integration') ||
              allowList.includes(`Integration:${id}`);
            if (!allowed) {
              violations.push(`${label}: GitHub App integration ${id} is not on the allowed bypass list.`);
            } else {
              allowedIntegrations.push(`${id} (${label})`);
            }
          } else {
            violations.push(
              `${label}: non-automation bypass actor ${actorLabel}${mode === 'exempt' ? ' (silent exempt mode)' : ''}.`,
            );
          }
        }
      }

      let status;
      let summary;
      if (violations.length > 0) {
        status = 'FAIL';
        summary = 'Tag ruleset bypass is broader than approved release automation.';
      } else if (unverified.length > 0) {
        status = 'NOT_VERIFIED';
        summary = 'Bypass actors could not be verified for every covering tag ruleset.';
      } else if (allowedIntegrations.length > 0) {
        status = 'PASS';
        summary = 'Bypass on covering tag rulesets is limited to GitHub App automation.';
      } else {
        status = 'WARN';
        summary =
          'Covering tag rulesets have no bypass actors: only ruleset administrators can create release tags. Add the release GitHub App explicitly if automation needs to tag.';
      }
      if (
        status === 'PASS' &&
        allowList.length === 0
      ) {
        notes.push(
          'No --allow-bypass list was provided; confirm the listed GitHub App IDs are the intended release automation.',
        );
      }
      notes.push(
        'GitHub App bypass actor_id is the integration/App ID; resolve it before creating or editing a ruleset.',
      );
      notes.push('Rulesets must be changed in a repository/org where the token has admin permissions; this audit is read-only.');

      findings.push(
        finding('RT-04', status, summary, [
          ...violations,
          ...unverified,
          ...empty.map((label) => `${label}: bypass_actors is empty.`),
          ...allowedIntegrations.map((entry) => `Allowed automation bypass: Integration ${entry}.`),
          ...notes,
        ]),
      );
    }
  }

  return findings;
}

export function getBranchReviewFacts(evidence) {
  const ruleSection = evidence.branch?.rules;
  const legacySection = evidence.branch?.legacyProtection;
  const facts = {
    present: false,
    rulesAvailable: ruleSection?.ok === true,
    legacyAvailable: legacySection?.ok === true,
    requiredApprovingReviewCount: 0,
    dismissStaleReviewsOnPush: false,
    requireLastPushApproval: false,
    requireCodeOwnerReview: false,
    sources: [],
    enforceAdmins: null,
    legacyConfigured: false,
    rulesets: [],
    broadBypass: [],
    hiddenBypass: [],
  };

  if (facts.rulesAvailable && Array.isArray(ruleSection.data)) {
    const pullRequestRules = ruleSection.data.filter((rule) => rule?.type === 'pull_request');
    for (const pullRequestRule of pullRequestRules) {
      const params = pullRequestRule.parameters ?? {};
      facts.present = true;
      if (!facts.sources.includes('ruleset')) facts.sources.push('ruleset');
      facts.requiredApprovingReviewCount = Math.max(
        facts.requiredApprovingReviewCount,
        Number(params.required_approving_review_count ?? 0) || 0,
      );
      facts.dismissStaleReviewsOnPush =
        facts.dismissStaleReviewsOnPush || params.dismiss_stale_reviews_on_push === true;
      facts.requireLastPushApproval =
        facts.requireLastPushApproval || params.require_last_push_approval === true;
      facts.requireCodeOwnerReview =
        facts.requireCodeOwnerReview || params.require_code_owner_review === true;
      facts.rulesets.push({
        type: 'aggregate-branch-rules',
        rulesetId: pullRequestRule.ruleset_id ?? null,
        sourceType: pullRequestRule.ruleset_source_type ?? null,
      });
    }
  }

  if (facts.legacyAvailable && legacySection.data) {
    const legacy = legacySection.data;
    const required = legacy.required_pull_request_reviews;
    if (required) {
      facts.present = true;
      facts.legacyConfigured = true;
      facts.sources.push('legacy');
      facts.requiredApprovingReviewCount = Math.max(
        facts.requiredApprovingReviewCount,
        Number(required.required_approving_review_count ?? 0) || 0,
      );
      facts.dismissStaleReviewsOnPush =
        facts.dismissStaleReviewsOnPush || required.dismiss_stale_reviews === true;
      facts.requireLastPushApproval =
        facts.requireLastPushApproval || required.require_last_push_approval === true;
      facts.requireCodeOwnerReview =
        facts.requireCodeOwnerReview || required.require_code_owner_reviews === true;
    }
    if (typeof legacy.enforce_admins?.enabled === 'boolean') {
      facts.enforceAdmins = legacy.enforce_admins.enabled;
    }
  }

  // Bypass actors on branch rulesets that apply to the default branch.
  const defaultBranch = evidence.repo?.data?.default_branch ?? 'main';
  const repo = evidence.repo?.data ?? {};
  const rulesets = Array.isArray(evidence.rulesets?.all) ? evidence.rulesets.all : [];
  for (const ruleset of rulesets) {
    if (!ruleset || ruleset.target !== 'branch' || ruleset.enforcement !== 'active') continue;
    let applicable = ruleset._applicable;
    if (applicable === undefined) {
      applicable = ruleset._origin === 'repo-list' ? true : rulesetAppliesToRepo(ruleset, repo);
    }
    if (applicable !== true) continue;
    if (
      !refMatchesRuleset(ruleset, `refs/heads/${defaultBranch}`, {
        target: 'branch',
        defaultBranch,
      })
    ) {
      continue;
    }
    const visible =
      Object.prototype.hasOwnProperty.call(ruleset, 'bypass_actors') &&
      Array.isArray(ruleset.bypass_actors);
    if (!visible) {
      facts.hiddenBypass.push(labelRuleset(ruleset));
      continue;
    }
    for (const actor of ruleset.bypass_actors ?? []) {
      if (actor?.actor_type !== 'Integration') {
        facts.broadBypass.push(`${labelRuleset(ruleset)}: ${actor?.actor_type}:${actor?.actor_id}`);
      }
    }
  }

  return facts;
}

export function evaluateBranchReview(evidence) {
  const facts = getBranchReviewFacts(evidence);
  const ruleIssue = sectionIssue(evidence.branch?.rules);
  const legacyIssue =
    evidence.branch?.legacyProtection?.ok === true ? null : sectionIssue(evidence.branch?.legacyProtection);

  if (!facts.present && !facts.rulesAvailable) {
    return finding(
      'BR-01',
      'NOT_VERIFIED',
      'Default-branch rulesets and legacy branch protection could not be read, so required reviews are unverified.',
      [`Branch rules: ${ruleIssue ?? 'unavailable'}.`, `Legacy branch protection: ${legacyIssue ?? 'unavailable'}.`],
    );
  }

  if (!facts.present) {
    if (!facts.legacyAvailable) {
      return finding(
        'BR-01',
        'NOT_VERIFIED',
        'No pull request rule was found in branch rulesets, but legacy branch protection could not be read and may still require reviews.',
        [
          'Branch rules were readable; legacy branch protection returned an error.',
          `Legacy branch protection: ${legacyIssue ?? 'unavailable'}.`,
        ],
      );
    }
    return finding(
      'BR-01',
      'FAIL',
      'The default branch has no pull request rule requiring an approved review.',
      [
        'Without a review requirement on the default branch, a tag pointing to a commit on the default branch does not prove that the commit was reviewed.',
        ...(legacyIssue ? [`Legacy branch protection: ${legacyIssue}.`] : []),
      ],
    );
  }

  const details = [
    `Required approving reviews: ${facts.requiredApprovingReviewCount}.`,
    `Dismiss stale reviews on push: ${facts.dismissStaleReviewsOnPush ? 'yes' : 'no'}.`,
    `Require approval of the most recent push: ${facts.requireLastPushApproval ? 'yes' : 'no'}.`,
    `Require code owner review: ${facts.requireCodeOwnerReview ? 'yes' : 'no'}.`,
    `Source: ${facts.sources.includes('ruleset') ? 'branch rulesets / rules API' : 'legacy branch protection'}${facts.sources.includes('legacy') ? ' (legacy branch protection also configured)' : ''}.`,
  ];
  if (facts.hiddenBypass.length > 0) {
    details.push(
      `Bypass actors could not be read for: ${facts.hiddenBypass.join('; ')}.`,
    );
  }

  const problems = [];
  if (facts.requiredApprovingReviewCount < 1) {
    problems.push('At least one approving review is not required (required_approving_review_count is 0).');
  }
  if (!facts.dismissStaleReviewsOnPush) {
    problems.push('Stale review approvals are not dismissed when new commits are pushed.');
  }
  if (problems.length > 0) {
    return finding(
      'BR-01',
      'FAIL',
      'Default-branch review requirements do not guarantee that the tagged commit is approved.',
      [...problems, ...details],
    );
  }

  const warnings = [];
  if (!facts.requireLastPushApproval) {
    warnings.push('Approval of the most recent push is not required (require_last_push_approval is off); an unreviewed push can reuse an earlier approval.');
  }
  if (facts.broadBypass.length > 0) {
    warnings.push(
      `Branch review rules can be bypassed by non-automation actors: ${facts.broadBypass.join('; ')}.`,
    );
  }
  if (!facts.sources.includes('ruleset')) {
    details.push('Only legacy branch protection provides the review requirement; move it to a ruleset for consistent enforcement.');
  }

  if (warnings.length > 0) {
    return finding(
      'BR-01',
      'WARN',
      'Default-branch approvals are required, but a supporting safeguard is missing or bypass is broad.',
      [...warnings, ...details],
    );
  }

  return finding(
    'BR-01',
    'PASS',
    'The default branch requires approved pull requests and dismisses stale approvals on new pushes.',
    details,
  );
}

function requiredReviewersRule(environment) {
  const rules = Array.isArray(environment?.protection_rules) ? environment.protection_rules : [];
  const rule = rules.find((entry) => entry?.type === 'required_reviewers');
  if (!rule) return { present: false, reviewerCount: 0, preventSelfReview: false };
  const reviewers = Array.isArray(rule.reviewers) ? rule.reviewers : [];
  return {
    present: true,
    reviewerCount: reviewers.length,
    preventSelfReview: rule.prevent_self_review === true,
  };
}

export function environmentHasRequiredReviewers(environment) {
  const rule = requiredReviewersRule(environment);
  return rule.present && rule.reviewerCount > 0;
}

export function classifySecretName(name) {
  const upper = String(name ?? '').toUpperCase();
  const longLivedCloud =
    /^(AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|AWS_ACCESS_KEY|AZURE_CLIENT_SECRET|AZURE_CREDENTIALS|ARM_CLIENT_SECRET|ARM_CLIENT_ID|GOOGLE_APPLICATION_CREDENTIALS|GCP_SA_KEY|GCP_CREDENTIALS|GOOGLE_CREDENTIALS|KUBECONFIG|KUBE_CONFIG|DOCKER_CONFIG|DOCKER_AUTH_CONFIG|SSH_PRIVATE_KEY|DEPLOY_SSH_KEY|PRIVATE_KEY|SERVICE_ACCOUNT_KEY|DO_ACCESS_TOKEN|DIGITALOCEAN_ACCESS_TOKEN|HEROKU_API_KEY|CF_API_TOKEN|CLOUDFLARE_API_TOKEN|VERCEL_TOKEN|NETLIFY_AUTH_TOKEN|FLY_API_TOKEN|RAILWAY_TOKEN|RENDER_API_KEY)$/.test(
      upper,
    ) ||
    /AWS_ACCESS_KEY|AWS_SECRET_ACCESS_KEY|AZURE_CLIENT_SECRET|GCP_SA_KEY|GOOGLE_APPLICATION_CREDENTIALS|SERVICE_ACCOUNT/.test(
      upper,
    );

  const DEPLOY_TOKENS = new Set([
    'DEPLOY',
    'DEPLOYMENT',
    'PROD',
    'PRODUCTION',
    'RELEASE',
    'STAGING',
    'PREPROD',
    'PREVIEW',
    'AWS',
    'AZURE',
    'ARM',
    'GCP',
    'GOOGLE',
    'GKE',
    'KUBE',
    'K8S',
    'KUBERNETES',
    'DOCKER',
    'REGISTRY',
    'GHCR',
    'ECR',
    'GCR',
    'ACR',
    'CLOUDFLARE',
    'CF',
    'VERCEL',
    'NETLIFY',
    'HEROKU',
    'FLY',
    'RAILWAY',
    'RENDER',
    'STRIPE',
    'DATABASE',
    'DB',
    'POSTGRES',
    'PGPASSWORD',
    'MYSQL',
    'MONGO',
    'REDIS',
    'SMTP',
    'MAIL',
    'SIGNING',
    'CERT',
    'TLS',
    'SSL',
    'SSH',
    'ARTIFACT',
    'NPM',
    'PYPI',
    'NUGET',
    'MAVEN',
    'PUBLISH',
    'INFRA',
    'TERRAFORM',
    'ANSIBLE',
  ]);
  const tokens = upper.split(/[^A-Z0-9]+/).filter(Boolean);
  const deployRelated =
    longLivedCloud ||
    tokens.some((token) => DEPLOY_TOKENS.has(token)) ||
    /(?:SERVICE_ACCOUNT|PRIVATE_KEY|CREDENTIALS?)/.test(upper);

  return { deployRelated, longLivedCloud };
}

export function evaluateEnvironments(evidence) {
  const referenced = Array.isArray(evidence.workflowScan?.referencedEnvironments)
    ? evidence.workflowScan.referencedEnvironments
    : [];
  const envSection = evidence.environments;

  if (referenced.length === 0) {
    return ['EN-01', 'EN-02'].map((id) =>
      finding(
        id,
        'AGENT_REVIEW',
        'No environment reference was detected by the workflow heuristic; confirm deployment jobs during workflow review.',
        [
          'If a deployment job does not set environment:, the environment protection controls do not apply: mark this control FAIL.',
          'Environment protection and deployment policy facts, when present, are listed in evidence.json.',
        ],
      ),
    );
  }

  if (!envSection?.ok) {
    return ['EN-01', 'EN-02'].map((id) =>
      finding(id, 'NOT_VERIFIED', `Deployment environments could not be read: ${sectionIssue(envSection)}.`, [
        'Environment, environment secret, and deployment policy endpoints require repository read access; protected environment features may require a paid plan for private repositories.',
      ]),
    );
  }

  const environments = Array.isArray(envSection.data) ? envSection.data : [];
  const byName = new Map(environments.map((environment) => [environment.name, environment]));
  const inspectedTagNames = (evidence.tags?.items ?? []).map((item) => item.name).filter(Boolean);

  const en01Failures = [];
  const en01Warnings = [];
  const en01Notes = [];
  const en02Failures = [];
  const en02Warnings = [];
  const en02Notes = [];
  const en02Unverified = [];

  for (const name of referenced) {
    const environment = byName.get(name);
    if (!environment) {
      en01Failures.push(`Environment "${name}" does not exist; a job referencing it has no protection rules.`);
      en02Failures.push(`Environment "${name}" has no deployment branch/tag policy.`);
      continue;
    }

    // EN-01
    const rule = requiredReviewersRule(environment);
    if (!rule.present || rule.reviewerCount === 0) {
      en01Failures.push(`Environment "${name}" has no required_reviewers protection rule.`);
    } else {
      en01Notes.push(
        `Environment "${name}": ${rule.reviewerCount} required reviewer(s)${rule.preventSelfReview ? ', self-review prevented' : ''}.`,
      );
      if (!rule.preventSelfReview) {
        en01Warnings.push(`Environment "${name}" allows the deployment initiator to review their own deployment (prevent_self_review is off).`);
      }
      if (environment.can_admins_bypass === true) {
        en01Warnings.push(`Environment "${name}" allows repository admins to bypass protection rules (can_admins_bypass is true).`);
      }
    }

    // EN-02
    const policy = environment.deployment_branch_policy;
    if (!policy) {
      en02Failures.push(`Environment "${name}" has deployment_branch_policy=null; any branch or tag can deploy.`);
      continue;
    }
    if (policy.custom_branch_policies === true) {
      const policiesSection = environment.policies;
      if (!policiesSection?.ok) {
        en02Unverified.push(`Environment "${name}" deployment policies could not be read: ${sectionIssue(policiesSection)}.`);
        continue;
      }
      const policies = Array.isArray(policiesSection.data) ? policiesSection.data : [];
      const tagPolicies = policies.filter((entry) => entry?.type === 'tag');
      const branchPolicies = policies.filter((entry) => entry?.type === 'branch');
      const broad = tagPolicies.filter((entry) => isBroadTagPolicy(entry.name));
      if (broad.length > 0) {
        en02Failures.push(
          `Environment "${name}" has broad tag deployment policy: ${broad.map((entry) => `"${entry.name}"`).join(', ')}.`,
        );
      }
      if (tagPolicies.length === 0) {
        en02Warnings.push(
          `Environment "${name}" uses custom policies but has no tag policy (${branchPolicies.length} branch policy/policies); tag deployments are blocked unless a tag policy is added.`,
        );
      } else if (broad.length === 0) {
        const matched = inspectedTagNames.filter((tag) =>
          tagPolicies.some((entry) => fnmatch(entry.name, tag)),
        );
        if (inspectedTagNames.length > 0 && matched.length === 0) {
          en02Warnings.push(
            `Environment "${name}" tag policies (${tagPolicies.map((entry) => entry.name).join(', ')}) match none of the inspected release tags.`,
          );
        } else {
          en02Notes.push(
            `Environment "${name}": custom tag policies ${tagPolicies
              .map((entry) => `"${entry.name}"`)
              .join(', ')}.`,
          );
        }
        if (branchPolicies.length > 0) {
          en02Notes.push(
            `Environment "${name}" also allows ${branchPolicies.length} custom branch policy pattern(s); branch deployments are outside the tag-deployment policy check.`,
          );
        }
      }
    } else if (policy.protected_branches === true) {
      en02Warnings.push(
        `Environment "${name}" allows only protected branches; tag deployments are not covered by this policy (tags are not branches).`,
      );
    } else {
      en02Notes.push(`Environment "${name}" has an unrecognized deployment_branch_policy shape.`);
      en02Unverified.push(`Environment "${name}" deployment_branch_policy could not be interpreted.`);
    }
  }

  const aggregate = (failures, warnings, unverified, notes, passSummary, failSummary, warnSummary, unverifiedSummary) => {
    if (failures.length > 0) return { status: 'FAIL', summary: failSummary, details: [...failures, ...warnings, ...unverified, ...notes] };
    if (unverified.length > 0) return { status: 'NOT_VERIFIED', summary: unverifiedSummary, details: [...warnings, ...unverified, ...notes] };
    if (warnings.length > 0) return { status: 'WARN', summary: warnSummary, details: [...warnings, ...notes] };
    return { status: 'PASS', summary: passSummary, details: notes };
  };

  const en01 = aggregate(
    en01Failures,
    en01Warnings,
    [],
    en01Notes,
    'Every referenced deployment environment requires reviewer approval.',
    'One or more referenced deployment environments are not protected by required reviewers.',
    'Deployment environments require reviewers, but a supporting safeguard is missing.',
    'Deployment environment protection is unverified.',
  );
  const en02 = aggregate(
    en02Failures,
    en02Warnings,
    en02Unverified,
    en02Notes,
    'Environment deployment policies restrict tag deployments to release tag patterns.',
    'One or more referenced environments allows broad or unrestricted deployments.',
    'Environment deployment policies need review (tag policies missing, unmatched, or only protected branches allowed).',
    'One or more environment deployment policies could not be verified.',
  );

  return [
    finding('EN-01', en01.status, en01.summary, [
      ...en01.details,
      'Environment references come from workflow heuristics; confirm the mapping during the workflow source review.',
    ]),
    finding('EN-02', en02.status, en02.summary, [
      ...en02.details,
      'If a deployment job omits environment:, mark this control FAIL during the final workflow review.',
    ]),
  ];
}

export function evaluateSecrets(evidence) {
  const repoSection = evidence.secrets?.repo;
  const orgSection = evidence.secrets?.org;
  const envSection = evidence.environments;
  const hasOrgContext = orgSection !== null && orgSection !== undefined && !orgSection.skipped;

  let deployUnknown = false;
  let longLivedUnknown = false;

  const repoDeploy = [];
  const repoLongLived = [];
  if (repoSection?.ok) {
    for (const secret of repoSection.data ?? []) {
      const classification = classifySecretName(secret.name);
      if (classification.deployRelated) repoDeploy.push(secret.name);
      if (classification.longLivedCloud) repoLongLived.push(`repo:${secret.name}`);
    }
  } else {
    deployUnknown = true;
    longLivedUnknown = true;
  }

  const orgDeploy = [];
  const orgLongLived = [];
  const orgUnknownAccess = [];
  if (hasOrgContext) {
    if (orgSection.ok) {
      for (const secret of orgSection.data ?? []) {
        const classification = classifySecretName(secret.name);
        if (!classification.deployRelated && !classification.longLivedCloud) continue;
        if (secret.accessibleToRepo === false) continue;
        if (secret.accessibleToRepo === null || secret.accessibleToRepo === undefined) {
          deployUnknown = true;
          if (classification.deployRelated) orgUnknownAccess.push(secret.name);
          if (classification.longLivedCloud) longLivedUnknown = true;
          continue;
        }
        if (classification.deployRelated) orgDeploy.push(secret.name);
        if (classification.longLivedCloud) orgLongLived.push(`org:${secret.name}`);
      }
    } else {
      deployUnknown = true;
      longLivedUnknown = true;
    }
  }

  const envDeploy = [];
  const envLongLived = [];
  const envViolations = [];
  if (envSection?.ok) {
    for (const environment of envSection.data ?? []) {
      const secretsSection = environment.secrets;
      if (!secretsSection?.ok) {
        deployUnknown = true;
        longLivedUnknown = true;
        continue;
      }
      for (const secret of secretsSection.data ?? []) {
        const classification = classifySecretName(secret.name);
        if (!classification.deployRelated && !classification.longLivedCloud) continue;
        if (classification.deployRelated) envDeploy.push(`${environment.name}:${secret.name}`);
        if (classification.longLivedCloud) envLongLived.push(`env:${environment.name}:${secret.name}`);
        if (classification.deployRelated && !environmentHasRequiredReviewers(environment)) {
          envViolations.push(
            `Environment "${environment.name}" stores deploy-related secret ${secret.name} without required reviewers.`,
          );
        }
      }
    }
  } else {
    deployUnknown = true;
    longLivedUnknown = true;
  }

  const sec01Failures = [
    ...repoDeploy.map((name) => `Repository-level secret ${name} is accessible to workflows on any ref, including tags.`),
    ...orgDeploy.map((name) => `Organization-level secret ${name} is accessible to this repository and to workflows on any ref.`),
    ...envViolations,
  ];

  let sec01;
  if (sec01Failures.length > 0) {
    sec01 = finding(
      'SEC-01',
      'FAIL',
      'Deployment credentials are exposed outside protected environments.',
      [
        ...sec01Failures,
        ...envDeploy
          .filter((entry) => !envViolations.some((violation) => violation.includes(entry.split(':').pop())))
          .map((entry) => `Environment-scoped deploy-related secret: ${entry}.`),
      ],
    );
  } else if (deployUnknown) {
    sec01 = finding(
      'SEC-01',
      'NOT_VERIFIED',
      'Secret inventory is incomplete, so repository/organization-wide deployment secrets cannot be ruled out.',
      [
        sectionIssue(repoSection) && `Repository secrets: ${sectionIssue(repoSection)}.`,
        hasOrgContext && !orgSection.ok && `Organization secrets: ${sectionIssue(orgSection)}.`,
        orgUnknownAccess.length > 0 &&
          `Organization secrets with unknown repository access (selected repositories could not be listed): ${orgUnknownAccess.join(', ')}.`,
        !envSection?.ok && 'Deployment environments (and environment secrets) could not be read.',
        'One or more environment secret inventories could not be read.',
      ].filter(Boolean),
    );
  } else {
    sec01 = finding(
      'SEC-01',
      'PASS',
      'No deploy-related secrets were found at repository or organization scope; environment-scoped deploy secrets sit behind required reviewers.',
      [
        ...envDeploy.map((entry) => `Environment-scoped deploy-related secret: ${entry}.`),
        envDeploy.length === 0
          ? 'No deploy-related secret names were detected in environment scope either; confirm secret references in the workflow source review.'
          : 'Confirm in the workflow source review that deployment jobs reference environments and do not fall back to repository-scoped secrets.',
      ],
    );
  }

  const longLived = [...repoLongLived, ...orgLongLived, ...envLongLived];
  let sec02;
  if (longLived.length > 0) {
    sec02 = finding(
      'SEC-02',
      'WARN',
      'Long-lived cloud credentials appear to be stored as Actions secrets; prefer OIDC federation with short-lived credentials.',
      longLived.map((entry) => `Long-lived credential candidate: ${entry}.`),
    );
  } else if (longLivedUnknown) {
    sec02 = finding(
      'SEC-02',
      'NOT_VERIFIED',
      'Secret inventory is incomplete, so long-lived cloud credentials cannot be ruled out.',
      [],
    );
  } else {
    sec02 = finding(
      'SEC-02',
      'PASS',
      'No long-lived cloud credential secret names were detected by the inventory heuristic.',
      ['Confirm in the workflow source review that cloud authentication uses OIDC (id-token: write, role-to-assume) or short-lived credentials.'],
    );
  }

  return [sec01, sec02];
}

export function evaluateTagProvenance(item, requiredApprovals, defaultBranch) {
  const reasons = [];
  if (!item || item.error) return { status: 'UNKNOWN', reasons: [item?.error ?? 'tag was not collected'] };
  if (item.compare?.ok !== true) {
    reasons.push(`compare with default branch failed (${item.compare?.error?.message ?? 'unknown error'})`);
    return { status: 'UNKNOWN', reasons };
  }
  let onDefault = false;
  if (item.compare.status === 'behind' || item.compare.status === 'identical') onDefault = true;
  else if (item.compare.ahead_by === 0 && item.compare.status) onDefault = true;
  if (!onDefault) return { status: 'FAIL', reasons: [`tag commit is not on the default branch (compare status ${item.compare.status}, ahead_by ${item.compare.ahead_by})`] };

  if (item.pulls?.ok !== true) {
    reasons.push(`associated pull requests could not be read (${item.pulls?.error?.message ?? 'unknown error'})`);
    return { status: 'UNKNOWN', reasons };
  }
  const merged = (item.pulls.items ?? []).filter(
    (pull) => pull?.merged_at && pull?.base === defaultBranch,
  );
  if (merged.length === 0) {
    return { status: 'FAIL', reasons: ['no merged pull request targeting the default branch is associated with the tag commit'] };
  }
  let best = null;
  let reviewFetchFailed = false;
  for (const pull of merged) {
    if (pull.reviews?.ok !== true) {
      reviewFetchFailed = true;
      continue;
    }
    const approvals = Array.isArray(pull.reviews.approvals) ? pull.reviews.approvals.length : 0;
    if (!best || approvals > best.approvals) best = { number: pull.number, approvals, approvalsList: pull.reviews.approvals };
  }
  if (!best) {
    reasons.push(
      reviewFetchFailed
        ? 'reviews for merged pull requests could not be read'
        : 'no merged pull request targeting the default branch is associated with the tag commit',
    );
    return { status: reviewFetchFailed ? 'UNKNOWN' : 'FAIL', reasons };
  }
  if (best.approvals < requiredApprovals) {
    return {
      status: 'FAIL',
      reasons: [`merged PR #${best.number} has ${best.approvals} approval(s); ${requiredApprovals} required`],
    };
  }
  return {
    status: 'PASS',
    reasons: [`merged PR #${best.number} with ${best.approvals} approval(s)`],
  };
}

export function evaluateRecentTags(evidence) {
  const tags = evidence.tags ?? {};
  const items = Array.isArray(tags.items) ? tags.items : [];
  const tagsEnabled = Number(evidence.config?.recent ?? 10) > 0 && tags.skipped !== true;

  const prepareEmpty = (status, summary, details = []) => [
    finding('TAG-01', status, summary, details),
    finding('WF-03', status === 'FAIL' ? 'FAIL' : status === 'NOT_VERIFIED' ? 'NOT_VERIFIED' : status, summary, details),
  ];

  if (!tagsEnabled) {
    return prepareEmpty(
      'NOT_VERIFIED',
      'Recent release tag inspection was disabled (--recent 0); existing tags were not checked.',
      ['Ruleset changes do not retroactively protect tags already created; rerun with --recent <n> to inspect recent tags.'],
    );
  }

  const tagsSourceOk = tags.tags?.ok === true;
  const releasesSourceOk = tags.releases?.ok === true;
  if (!tagsSourceOk && !releasesSourceOk) {
    return prepareEmpty(
      'NOT_VERIFIED',
      'Release tags and releases could not be read, so provenance of existing tags is unverified.',
      [
        `Tags API: ${sectionIssue(tags.tags) ?? 'unavailable'}.`,
        `Releases API: ${sectionIssue(tags.releases) ?? 'unavailable'}.`,
      ],
    );
  }

  if (items.length === 0) {
    const noTags = finding('TAG-01', 'PASS', 'No release tags matched the protected patterns or releases list.', [
      `Effective tag patterns: ${(tags.effectivePatterns ?? []).map((pattern) => `refs/tags/${pattern}`).join(', ') || '(none)'}.`,
    ]);
    const noDrift = finding('WF-03', 'PASS', 'No release tags were available to compare workflow files.', []);
    return [noTags, noDrift];
  }

  const facts = getBranchReviewFacts(evidence);
  const requiredApprovals = Math.max(1, facts.requiredApprovingReviewCount || 0);
  const defaultBranch = evidence.repo?.data?.default_branch ?? 'main';

  const results = [];
  const tagDetails = [];
  for (const item of items) {
    const result = evaluateTagProvenance(item, requiredApprovals, defaultBranch);
    results.push({ item, result });
    const drift = item.drift;
    let driftLabel = 'not checked';
    if (drift?.ok === true) {
      const parts = [];
      if (drift.added?.length) parts.push(`added ${drift.added.join(', ')}`);
      if (drift.changed?.length) parts.push(`changed ${drift.changed.join(', ')}`);
      if (drift.removed?.length) parts.push(`removed ${drift.removed.join(', ')}`);
      driftLabel = parts.length > 0 ? parts.join('; ') : 'none';
    } else if (drift && drift.ok !== true) {
      driftLabel = `unavailable (${drift.error?.message ?? 'error'})`;
    }
    tagDetails.push(
      `${item.name} (${item.sha ? `${item.sha.slice(0, 12)}...` : 'unresolved'}): ${result.status} - ${result.reasons.join('; ')}; workflow drift: ${driftLabel}.`,
    );
  }

  const failed = results.filter((entry) => entry.result.status === 'FAIL');
  const unknown = results.filter((entry) => entry.result.status === 'UNKNOWN');
  let tag01Status;
  let tag01Summary;
  if (failed.length > 0) {
    tag01Status = 'FAIL';
    tag01Summary = `${failed.length} of ${results.length} inspected release tag(s) do not resolve to a reviewed pull request on the default branch.`;
  } else if (unknown.length > 0) {
    tag01Status = 'NOT_VERIFIED';
    tag01Summary = 'Provenance could not be verified for one or more inspected release tags.';
  } else {
    tag01Status = 'PASS';
    tag01Summary = `All ${results.length} inspected release tag(s) point to commits on the default branch with merged, sufficiently approved pull requests.`;
  }
  const tag01 = finding('TAG-01', tag01Status, tag01Summary, [
    `Required approvals used: ${requiredApprovals} (from default-branch review rules, minimum 1).`,
    ...tagDetails,
  ]);

  // WF-03: workflow files at tag commits must come from reviewed default-branch
  // history. Drift versus current main is expected on older reviewed tags; it is
  // a finding only when the tag commit itself is not reviewed/on the default branch.
  const driftResults = [];
  for (const { item, result } of results) {
    const drift = item.drift;
    if (!drift) continue;
    if (drift.ok !== true) {
      driftResults.push({
        item,
        verdict: 'UNKNOWN',
        hasDrift: false,
        reason: `workflow listing failed (${drift.error?.message ?? 'error'})`,
      });
      continue;
    }
    const hasDrift =
      (drift.added?.length ?? 0) + (drift.changed?.length ?? 0) + (drift.removed?.length ?? 0) > 0;
    if (result.status === 'FAIL') {
      driftResults.push({
        item,
        verdict: 'FAIL',
        hasDrift,
        reason: `${hasDrift ? 'unreviewed tag commit with workflow drift' : 'tag commit is not a reviewed commit on the default branch'} (${result.reasons.join('; ')})`,
      });
    } else if (result.status === 'UNKNOWN') {
      driftResults.push({ item, verdict: 'UNKNOWN', hasDrift, reason: 'tag commit provenance is unverified' });
    } else if (hasDrift) {
      driftResults.push({
        item,
        verdict: 'PASS',
        hasDrift,
        reason: 'drift matches the reviewed commit (explained by TAG-01)',
      });
    } else {
      driftResults.push({ item, verdict: 'PASS', hasDrift, reason: 'no drift' });
    }
  }
  const driftFailed = driftResults.filter((entry) => entry.verdict === 'FAIL');
  const driftUnknown = driftResults.filter((entry) => entry.verdict === 'UNKNOWN');
  let wf03Status;
  let wf03Summary;
  const wf03Details = [];

  if (driftFailed.length > 0) {
    wf03Status = 'FAIL';
    wf03Summary =
      'One or more release tags point to commits whose workflow files are not from reviewed default-branch history.';
  } else if (driftUnknown.length > 0) {
    wf03Status = 'NOT_VERIFIED';
    wf03Summary = 'Workflow files and provenance at release-tag commits could not be fully evaluated.';
  } else {
    wf03Status = 'PASS';
    wf03Summary =
      'Workflow files at inspected release tags come from reviewed commits on the default branch (drift on older reviewed tags is expected).';
  }
  for (const entry of driftResults) {
    if (entry.verdict === 'PASS' && !entry.hasDrift) continue;
    const drift = entry.item.drift;
    const parts = [];
    if (entry.hasDrift && drift?.ok === true) {
      if (drift.added?.length) parts.push(`added: ${drift.added.join(', ')}`);
      if (drift.changed?.length) parts.push(`changed: ${drift.changed.join(', ')}`);
      if (drift.removed?.length) parts.push(`removed: ${drift.removed.join(', ')}`);
    }
    wf03Details.push(
      `${entry.item.name}: ${parts.length > 0 ? `${parts.join('; ')} - ` : ''}${entry.verdict}: ${entry.reason}.`,
    );
    if (entry.hasDrift && drift?.ok === true && drift.savedFiles?.length) {
      wf03Details.push(`Tag workflow snapshot(s): ${drift.savedFiles.join(', ')}.`);
    }
  }
  wf03Details.push(
    'Drift versus the current default branch is expected on older reviewed tags; WF-03 fails when the tag commit is not a reviewed commit on the default branch.',
  );
  const wf03 = finding('WF-03', wf03Status, wf03Summary, wf03Details);

  return [tag01, wf03];
}

function agentReviewFinding(id) {
  return finding(id, 'AGENT_REVIEW', 'Pending workflow source review (see references/workflow-review.md).', []);
}

/**
 * Produce the deterministic findings matrix plus AGENT_REVIEW placeholders for
 * controls that require reading workflow YAML.
 */
export function evaluate(evidence) {
  const findings = [
    ...evaluateTagRulesets(evidence),
    evaluateBranchReview(evidence),
    ...evaluateEnvironments(evidence),
    agentReviewFinding('WF-01'),
    agentReviewFinding('WF-02'),
    ...evaluateRecentTags(evidence),
    ...evaluateSecrets(evidence),
    agentReviewFinding('SEC-03'),
  ];
  const order = new Map(CONTROL_ORDER.map((id, index) => [id, index]));
  return findings.sort((a, b) => (order.get(a.id) ?? 99) - (order.get(b.id) ?? 99));
}

/** Overall verdict: FAIL > INCOMPLETE (not verified or still pending review) > WARN > PASS. */
export function overallVerdict(findings) {
  if (findings.some((item) => item.status === 'FAIL')) return 'FAIL';
  if (findings.some((item) => item.status === 'NOT_VERIFIED' || item.status === 'AGENT_REVIEW')) {
    return 'INCOMPLETE';
  }
  if (findings.some((item) => item.status === 'WARN')) return 'WARN';
  return 'PASS';
}

export { AGENT_REVIEW_IDS };
