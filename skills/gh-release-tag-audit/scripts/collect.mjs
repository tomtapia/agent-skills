#!/usr/bin/env node
// Read-only GitHub release-tag security audit collector.
// Usage: node scripts/collect.mjs --repo OWNER/REPO [options]
// Every GitHub request is an HTTP GET through `gh api`.

import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import process from 'node:process';

import {
  capture,
  ghGet,
  ghGetPagedArray,
  ghGetPagedKey,
  ghGetPagedPages,
  mapLimit,
  sanitizeText,
} from './lib/gh.mjs';
import {
  deriveTagPatterns,
  isOrgLevelRuleset,
  normalizeTagPattern,
  rulesetAppliesToRepo,
  selectReleaseTags,
} from './lib/refs.mjs';
import { scanWorkflowFiles } from './lib/hints.mjs';
import { evaluate, overallVerdict } from './lib/evaluate.mjs';
import { renderDraftReport } from './lib/report.mjs';

const TOOL_VERSION = '1.0.0';
const WORKFLOW_RE = /\.ya?ml$/i;

const USAGE = `Read-only GitHub release-tag security audit (gh CLI)

Usage:
  node scripts/collect.mjs --repo OWNER/REPO [options]

Options:
  --repo OWNER/REPO         Target repository (required)
  --org ORG                 Organization context (default: owner when the owner is an org)
  --tag-pattern PATTERN     Release tag pattern, repeatable (e.g. "release/*" or "refs/tags/release/*")
                            Default: derived from observed release/tag names (falls back to release/* and v*)
  --recent N                Number of recent release tags to inspect (0-100, default 10; 0 disables)
  --allow-bypass ENTRY      Allowed bypass actor, repeatable: Integration:APP_ID or numeric app ID
  --out DIR                 Evidence output directory (default: fresh dir under the OS temp directory)
  -h, --help                Show this help

The collector only issues GET requests through gh api, writes evidence under --out,
and never reads or prints secret values.`;

function normalizeBypassEntry(input) {
  const value = String(input ?? '').trim();
  if (/^\d+$/.test(value)) return `Integration:${value}`;
  if (/^Integration(?::\d+)?$/.test(value)) return value;
  throw new Error(`--allow-bypass only allows approved automation (Integration[:APP_ID] or a numeric app ID), got "${input}"`);
}

function parseArgs(argv) {
  const config = {
    repo: null,
    org: null,
    tagPatterns: [],
    recent: 10,
    allowBypass: [],
    out: null,
    help: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    let arg = argv[i];
    let inlineValue = null;
    if (arg.startsWith('--') && arg.includes('=')) {
      const index = arg.indexOf('=');
      inlineValue = arg.slice(index + 1);
      arg = arg.slice(0, index);
    }
    const value = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      if (i >= argv.length) throw new Error(`Missing value for ${arg}`);
      return argv[i];
    };

    switch (arg) {
      case '-h':
      case '--help':
        config.help = true;
        break;
      case '--repo':
        config.repo = value().trim();
        break;
      case '--org': {
        const org = value().trim();
        config.org = org || null;
        break;
      }
      case '--tag-pattern':
        config.tagPatterns.push(normalizeTagPattern(value()));
        break;
      case '--recent': {
        const raw = value();
        const recent = Number(raw);
        if (!Number.isInteger(recent) || recent < 0 || recent > 100) {
          throw new Error('--recent must be an integer between 0 and 100');
        }
        config.recent = recent;
        break;
      }
      case '--allow-bypass':
        config.allowBypass.push(normalizeBypassEntry(value()));
        break;
      case '--out':
        config.out = value();
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }

  if (config.help) return config;

  if (!config.repo) throw new Error('--repo OWNER/REPO is required');
  const match = /^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+)$/.exec(config.repo);
  if (!match) throw new Error('--repo must be in OWNER/REPO format');
  config.owner = match[1];
  config.repoName = match[2];
  config.repo = `${config.owner}/${config.repoName}`;

  config.tagPatterns = [...new Set(config.tagPatterns)];
  config.allowBypass = [...new Set(config.allowBypass)];
  return config;
}

const progress = (message) => {
  if (process.stderr.isTTY) process.stderr.write(`[collect] ${message}\n`);
};

const enc = (value) => encodeURIComponent(String(value));

function safeName(value) {
  return String(value ?? 'unknown').replace(/[^A-Za-z0-9._-]+/g, '_').slice(0, 120) || 'unknown';
}

function compactProtectionRules(rules) {
  if (!Array.isArray(rules)) return [];
  return rules.map((rule) => ({
    type: rule?.type ?? null,
    prevent_self_review: rule?.prevent_self_review,
    wait_timer: rule?.wait_timer,
    reviewers: Array.isArray(rule?.reviewers)
      ? rule.reviewers
          .filter(Boolean)
          .map((entry) => ({
            type: entry?.type ?? null,
            reviewer:
              entry?.reviewer && typeof entry.reviewer === 'object'
                ? {
                    id: entry.reviewer.id ?? null,
                    login: entry.reviewer.login ?? null,
                    slug: entry.reviewer.slug ?? null,
                    name: entry.reviewer.name ?? null,
                    type: entry.reviewer.type ?? null,
                  }
                : null,
          }))
      : undefined,
  }));
}

function summarizeApprovals(reviews, authorLogin) {
  const latestByUser = new Map();
  const ordered = [...(Array.isArray(reviews) ? reviews : [])].sort((a, b) =>
    String(a?.submitted_at ?? '').localeCompare(String(b?.submitted_at ?? '')),
  );
  for (const review of ordered) {
    const login = review?.user?.login;
    const state = review?.state;
    if (!login || !state || state === 'PENDING') continue;
    latestByUser.set(login, state);
  }
  return [...latestByUser.entries()]
    .filter(([login, state]) => state === 'APPROVED' && login !== authorLogin)
    .map(([login]) => login)
    .sort();
}

async function main() {
  let config;
  try {
    config = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`ERROR: ${sanitizeText(error?.message ?? String(error))}`);
    console.error('');
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  if (config.help) {
    console.log(USAGE);
    return;
  }

  const startedAt = new Date();
  const { owner, repoName } = config;
  const repoPath = `repos/${owner}/${repoName}`;

  const repoResult = await capture(() => ghGet(repoPath));
  if (!repoResult.ok) {
    const error = repoResult.error;
    console.error(
      `FATAL: cannot read repository ${config.repo}: ${error.message} (${error.kind}${error.status ? `, HTTP ${error.status}` : ''})`,
    );
    if (error.kind === 'gh_not_found') console.error('Install GitHub CLI (gh) and ensure it is on PATH.');
    else if (error.kind === 'unauthenticated') console.error('Authenticate first: gh auth login');
    else if (error.kind === 'forbidden') console.error('The active gh account cannot read this repository.');
    else if (error.kind === 'not_found') console.error('Check the OWNER/REPO spelling (or your access to the private repository).');
    process.exitCode = 1;
    return;
  }

  const repoRaw = repoResult.data;
  const repo = {
    id: repoRaw.id,
    name: repoRaw.name,
    full_name: repoRaw.full_name,
    html_url: repoRaw.html_url,
    private: repoRaw.private === true,
    visibility: repoRaw.visibility ?? (repoRaw.private ? 'private' : 'public'),
    fork: repoRaw.fork === true,
    archived: repoRaw.archived === true,
    default_branch: repoRaw.default_branch,
    owner: {
      login: repoRaw.owner?.login ?? owner,
      type: repoRaw.owner?.type ?? 'User',
      id: repoRaw.owner?.id ?? null,
    },
    permissions: repoRaw.permissions ?? null,
  };

  const defaultBranch = repo.default_branch || 'main';
  const fullName = repo.full_name ?? config.repo;
  const org =
    config.org ?? (repoRaw.owner?.type === 'Organization' ? repoRaw.owner.login : null);

  const outDir = config.out
    ? path.resolve(config.out)
    : path.join(os.tmpdir(), 'release-tag-audit', `${owner}-${repoName}-${startedAt.getTime()}`);
  await fs.mkdir(path.join(outDir, 'workflows'), { recursive: true });

  // ------------------------------------------------------------------ rulesets
  progress('rulesets');
  const repoRulesets = await capture(() =>
    ghGetPagedArray(`${repoPath}/rulesets?includes_parents=true&per_page=100`),
  );
  const orgRulesets = org
    ? await capture(() => ghGetPagedArray(`orgs/${enc(org)}/rulesets?per_page=100`))
    : {
        ok: false,
        skipped: true,
        error: { kind: 'skipped', status: null, message: 'No organization context' },
      };

  const mergedRulesets = new Map();
  const mergeRuleset = (ruleset, origin) => {
    if (!ruleset || typeof ruleset !== 'object' || ruleset.id === undefined) return;
    const sourceType = ruleset.source_type ?? (origin === 'org' ? 'Organization' : 'Repository');
    const key = `${sourceType}:${ruleset.source ?? ''}:${ruleset.id}`;
    const applicable =
      origin === 'repo'
        ? true
        : sourceType === 'Repository'
          ? null
          : rulesetAppliesToRepo(ruleset, repo);
    const existing = mergedRulesets.get(key);
    if (existing) {
      if (existing._applicable !== true && applicable === true) existing._applicable = true;
      return;
    }
    mergedRulesets.set(key, {
      ...ruleset,
      source_type: sourceType,
      _origin: origin,
      _applicable: applicable,
    });
  };
  if (repoRulesets.ok) for (const ruleset of repoRulesets.data ?? []) mergeRuleset(ruleset, 'repo');
  if (orgRulesets.ok) for (const ruleset of orgRulesets.data ?? []) mergeRuleset(ruleset, 'org');

  const rulesetsWithDetails = await mapLimit([...mergedRulesets.values()], 4, async (ruleset) => {
    if (!['tag', 'branch'].includes(ruleset.target)) {
      return {
        ...ruleset,
        _bypassVisible:
          Object.prototype.hasOwnProperty.call(ruleset, 'bypass_actors') &&
          Array.isArray(ruleset.bypass_actors),
      };
    }
    const endpoints = [];
    if (isOrgLevelRuleset(ruleset) && org) endpoints.push(`orgs/${enc(org)}/rulesets/${ruleset.id}`);
    endpoints.push(`${repoPath}/rulesets/${ruleset.id}?includes_parents=true`);
    let detailError = null;
    for (const endpoint of endpoints) {
      const detail = await capture(() => ghGet(endpoint));
      if (detail.ok && detail.data) {
        const combined = { ...ruleset, ...detail.data, _origin: ruleset._origin };
        combined._applicable = ruleset._applicable;
        combined._bypassVisible = Array.isArray(detail.data.bypass_actors);
        combined._detailFetched = true;
        return combined;
      }
      detailError = detail.error;
    }
    return {
      ...ruleset,
      _detailFetched: false,
      _detailError: detailError,
      _bypassVisible:
        Object.prototype.hasOwnProperty.call(ruleset, 'bypass_actors') &&
        Array.isArray(ruleset.bypass_actors),
    };
  });

  // -------------------------------------------------------- branch protections
  progress('branch rules');
  const branchRules = await capture(() =>
    ghGetPagedArray(`${repoPath}/rules/branches/${enc(defaultBranch)}?per_page=100`),
  );
  let legacyProtection = await capture(() =>
    ghGet(`${repoPath}/branches/${enc(defaultBranch)}/protection`),
  );
  if (!legacyProtection.ok && legacyProtection.error?.kind === 'not_found') {
    legacyProtection = { ok: true, data: null };
  }

  // -------------------------------------------------------------- environments
  progress('environments and environment secrets');
  const environmentsResult = await capture(async () => {
    const pages = await ghGetPagedPages(`${repoPath}/environments?per_page=100`);
    const items = [];
    for (const page of pages) {
      if (page && Array.isArray(page.environments)) items.push(...page.environments);
    }
    return items;
  });

  let environmentsData = [];
  if (environmentsResult.ok) {
    environmentsData = await mapLimit(environmentsResult.data, 4, async (environment) => {
      const policy = environment.deployment_branch_policy ?? null;
      let policies = { ok: true, data: [], skipped: true };
      if (policy?.custom_branch_policies === true) {
        policies = await capture(() =>
          ghGetPagedArray(
            `${repoPath}/environments/${enc(environment.name)}/deployment-branch-policies?per_page=100`,
          ),
        );
        if (policies.ok) {
          policies.data = (policies.data ?? []).map((entry) => ({
            id: entry.id,
            name: entry.name,
            type: entry.type,
          }));
        }
      }
      const secretsResult = await capture(() =>
        ghGetPagedKey(`${repoPath}/environments/${enc(environment.name)}/secrets?per_page=100`, 'secrets'),
      );
      const secrets = secretsResult.ok
        ? {
            ok: true,
            data: (secretsResult.data ?? []).map((secret) => ({
              name: secret.name,
              updated_at: secret.updated_at ?? null,
            })),
          }
        : secretsResult;
      return {
        name: environment.name,
        html_url: environment.html_url ?? null,
        can_admins_bypass: environment.can_admins_bypass ?? null,
        protection_rules: compactProtectionRules(environment.protection_rules),
        deployment_branch_policy: policy,
        policies,
        secrets,
      };
    });
  }
  const environments = environmentsResult.ok
    ? { ok: true, data: environmentsData }
    : environmentsResult;

  // ------------------------------------------------------------------- secrets
  progress('repository and organization secrets');
  const repoSec = await capture(async () => {
    const items = await ghGetPagedKey(`${repoPath}/actions/secrets?per_page=100`, 'secrets');
    return items.map((secret) => ({ name: secret.name, updated_at: secret.updated_at ?? null }));
  });

  let orgSec = null;
  if (org) {
    orgSec = await capture(async () => {
      const items = await ghGetPagedKey(`orgs/${enc(org)}/actions/secrets?per_page=100`, 'secrets');
      return mapLimit(items, 4, async (secret) => {
        let accessibleToRepo = null;
        if (secret.visibility === 'all') accessibleToRepo = true;
        else if (secret.visibility === 'private') accessibleToRepo = repo.private === true;
        else if (secret.visibility === 'selected') {
          const selected = await capture(() =>
            ghGetPagedArray(
              `orgs/${enc(org)}/actions/secrets/${enc(secret.name)}/repositories?per_page=100`,
            ),
          );
          if (selected.ok) {
            accessibleToRepo = (selected.data ?? []).some(
              (entry) =>
                Number(entry.id) === Number(repo.id) ||
                String(entry.full_name ?? '').toLowerCase() === fullName.toLowerCase(),
            );
          }
        }
        return {
          name: secret.name,
          visibility: secret.visibility ?? null,
          accessibleToRepo,
          updated_at: secret.updated_at ?? null,
        };
      });
    });
  }

  // ----------------------------------------------------------------- workflows
  progress('workflow files on default branch');
  const fetchContentFile = async (filePath, ref) => {
    const encodedPath = String(filePath)
      .split('/')
      .map(enc)
      .join('/');
    const data = await ghGet(`${repoPath}/contents/${encodedPath}?ref=${enc(ref)}`);
    if (!data || data.type !== 'file' || data.encoding !== 'base64' || typeof data.content !== 'string') {
      throw new Error(`unsupported content response for ${filePath} at ${ref}`);
    }
    return {
      text: Buffer.from(data.content.replace(/\n/g, ''), 'base64').toString('utf8'),
      sha: data.sha ?? null,
      size: data.size ?? null,
    };
  };

  const workflowDirResult = await capture(() =>
    ghGetPagedArray(`${repoPath}/contents/.github/workflows?ref=${enc(defaultBranch)}`),
  );
  let workflowsSection;
  const defaultShaMap = new Map();
  const defaultWorkflowFiles = [];
  const scannedTexts = [];

  if (!workflowDirResult.ok) {
    if (workflowDirResult.error?.kind === 'not_found') {
      workflowsSection = { ok: true, data: [], directoryMissing: true };
    } else {
      workflowsSection = workflowDirResult;
    }
  } else {
    const entries = (workflowDirResult.data ?? []).filter(
      (entry) => entry?.type === 'file' && WORKFLOW_RE.test(entry.name ?? ''),
    );
    const downloaded = await mapLimit(entries, 4, async (entry) => {
      defaultShaMap.set(entry.name, entry.sha ?? null);
      const content = await capture(() => fetchContentFile(entry.path, defaultBranch));
      if (!content.ok) {
        return {
          name: entry.name,
          path: entry.path,
          sha: entry.sha ?? null,
          size: entry.size ?? null,
          ok: false,
          error: content.error,
        };
      }
      const localPath = path.join(outDir, 'workflows', safeName(entry.name));
      await fs.writeFile(localPath, content.data.text, 'utf8');
      scannedTexts.push({ path: entry.path, text: content.data.text });
      return {
        name: entry.name,
        path: entry.path,
        sha: entry.sha ?? content.data.sha ?? null,
        size: content.data.size ?? entry.size ?? null,
        ok: true,
        relativePath: path.relative(outDir, localPath).split(path.sep).join('/'),
        localPath,
      };
    });
    defaultWorkflowFiles.push(...downloaded);
    workflowsSection = { ok: true, data: downloaded };
  }

  const workflowScan = scanWorkflowFiles(scannedTexts);

  // ------------------------------------------------------------- releases/tags
  progress('releases and tags');
  const releasesResult = await capture(async () => {
    const data = await ghGet(`${repoPath}/releases?per_page=100`);
    if (!Array.isArray(data)) throw new Error('unexpected releases response');
    return data.map((release) => ({
      tag_name: release.tag_name,
      name: release.name ?? null,
      draft: release.draft === true,
      prerelease: release.prerelease === true,
      created_at: release.created_at ?? null,
      published_at: release.published_at ?? null,
    }));
  });
  const tagsResult = await capture(async () => {
    const data = await ghGet(`${repoPath}/tags?per_page=100`);
    if (!Array.isArray(data)) throw new Error('unexpected tags response');
    return data.map((tag) => ({ name: tag.name, sha: tag.commit?.sha ?? null }));
  });

  const releaseNames = releasesResult.ok
    ? releasesResult.data.map((release) => release.tag_name).filter(Boolean)
    : [];
  const tagEntries = tagsResult.ok ? tagsResult.data : [];
  const tagNames = tagEntries.map((tag) => tag.name).filter(Boolean);
  const knownTagShas = new Map(tagEntries.map((tag) => [tag.name, tag.sha]));

  const derivedPatterns = deriveTagPatterns({
    explicit: config.tagPatterns,
    tagNames: [...new Set([...tagNames, ...releaseNames])],
    releaseNames,
  });
  const effectivePatterns = derivedPatterns.patterns;
  const selectedTagNames = selectReleaseTags({
    releaseNames,
    tagNames,
    patterns: effectivePatterns,
    limit: config.recent,
  });

  async function resolveTagCommit(tagName) {
    const knownSha = knownTagShas.get(tagName) ?? null;
    let ref;
    try {
      ref = await ghGet(
        `${repoPath}/git/ref/tags/${tagName
          .split('/')
          .map(enc)
          .join('/')}`,
      );
    } catch (error) {
      if (knownSha) return { sha: knownSha, annotated: null, source: 'tags-list' };
      throw error;
    }
    let object = ref?.object ?? null;
    let annotated = false;
    let guard = 0;
    while (object && object.type === 'tag' && guard < 3) {
      annotated = true;
      guard += 1;
      const tagObject = await ghGet(`${repoPath}/git/tags/${object.sha}`);
      object = tagObject?.object ?? null;
    }
    if (object?.type === 'commit' && object.sha) {
      return { sha: object.sha, annotated, source: 'git-ref' };
    }
    if (knownSha) return { sha: knownSha, annotated: annotated || null, source: 'tags-list-fallback' };
    throw new Error(`tag ${tagName} does not resolve to a commit`);
  }

  async function collectTag(tagName) {
    const baseItem = {
      name: tagName,
      ref: `refs/tags/${tagName}`,
      isRelease: releaseNames.includes(tagName) || (releasesResult.ok && releasesResult.data.some((r) => r.tag_name === tagName)),
    };

    const resolved = await capture(() => resolveTagCommit(tagName));
    if (!resolved.ok) {
      return {
        ...baseItem,
        sha: null,
        error: resolved.error.message,
        compare: { ok: false, error: resolved.error },
        pulls: { ok: false, items: [], error: resolved.error },
        drift: { ok: false, error: resolved.error },
      };
    }
    const { sha, annotated, source } = resolved.data;

    const commitResult = await capture(() => ghGet(`${repoPath}/commits/${sha}`));
    let commit = null;
    if (commitResult.ok && commitResult.data) {
      const data = commitResult.data;
      commit = {
        message: String(data.commit?.message ?? '').split(/\r?\n/)[0].slice(0, 160),
        author: data.commit?.author?.name ?? null,
        committer: data.commit?.committer?.name ?? null,
        date: data.commit?.committer?.date ?? data.commit?.author?.date ?? null,
        verified: data.commit?.verification?.verified === true,
        verificationReason: data.commit?.verification?.reason ?? null,
      };
    }

    const compareResult = await capture(async () => {
      const data = await ghGet(
        `${repoPath}/compare/${enc(defaultBranch)}...${sha}?per_page=1`,
      );
      return {
        status: data?.status ?? null,
        ahead_by: data?.ahead_by ?? null,
        behind_by: data?.behind_by ?? null,
      };
    });
    const compare = compareResult.ok
      ? { ok: true, ...compareResult.data }
      : { ok: false, error: compareResult.error };

    let pulls = { ok: false, items: [], error: null };
    const pullsResult = await capture(() =>
      ghGetPagedArray(`${repoPath}/commits/${sha}/pulls?per_page=100`),
    );
    if (!pullsResult.ok) {
      pulls = { ok: false, items: [], error: pullsResult.error };
    } else {
      const merged = (pullsResult.data ?? [])
        .filter((pull) => pull?.merged_at && pull?.base?.ref === defaultBranch)
        .slice(0, 3);
      const items = await mapLimit(merged, 3, async (pull) => {
        const reviewsResult = await capture(() =>
          ghGetPagedArray(`${repoPath}/pulls/${pull.number}/reviews?per_page=100`),
        );
        return {
          number: pull.number,
          title: pull.title ?? '',
          base: pull.base?.ref ?? null,
          merged_at: pull.merged_at ?? null,
          user: pull.user?.login ?? null,
          html_url: pull.html_url ?? null,
          reviews: reviewsResult.ok
            ? { ok: true, approvals: summarizeApprovals(reviewsResult.data, pull.user?.login ?? null) }
            : { ok: false, error: reviewsResult.error },
        };
      });
      pulls = { ok: true, items };
    }

    // Workflow drift at the tag commit compared with the current default branch.
    let drift;
    const tagDirResult = await capture(() =>
      ghGetPagedArray(`${repoPath}/contents/.github/workflows?ref=${enc(sha)}`),
    );
    if (tagDirResult.ok) {
      const entries = (tagDirResult.data ?? []).filter(
        (entry) => entry?.type === 'file' && WORKFLOW_RE.test(entry.name ?? ''),
      );
      const tagMap = new Map(entries.map((entry) => [entry.name, entry.sha ?? null]));
      const added = entries.filter((entry) => !defaultShaMap.has(entry.name)).map((entry) => entry.name);
      const changed = entries
        .filter((entry) => defaultShaMap.has(entry.name) && defaultShaMap.get(entry.name) !== entry.sha)
        .map((entry) => entry.name);
      const removed = [...defaultShaMap.keys()].filter((name) => !tagMap.has(name));
      drift = { ok: true, added, changed, removed, savedFiles: [] };
      for (const fileName of [...added, ...changed].slice(0, 10)) {
        const content = await capture(() =>
          fetchContentFile(`.github/workflows/${fileName}`, sha),
        );
        if (!content.ok) continue;
        const tagDir = path.join(outDir, 'tag-workflows', safeName(tagName));
        const localPath = path.join(tagDir, safeName(fileName));
        await fs.mkdir(tagDir, { recursive: true });
        await fs.writeFile(localPath, content.data.text, 'utf8');
        drift.savedFiles.push(path.relative(outDir, localPath).split(path.sep).join('/'));
      }
    } else if (tagDirResult.error?.kind === 'not_found') {
      drift = {
        ok: true,
        added: [],
        changed: [],
        removed: [...defaultShaMap.keys()],
        savedFiles: [],
        note: 'No .github/workflows directory at the tag commit.',
      };
    } else {
      drift = { ok: false, error: tagDirResult.error };
    }

    return {
      ...baseItem,
      sha,
      annotated: annotated === true,
      shaSource: source,
      commit,
      compare,
      pulls,
      drift,
    };
  }

  progress(`inspecting ${selectedTagNames.length} release tag(s)`);
  const tagItems =
    config.recent === 0
      ? []
      : await mapLimit(selectedTagNames, 3, (tagName) => collectTag(tagName));

  const evidence = {
    schemaVersion: 1,
    tool: { name: 'gh-release-tag-audit', version: TOOL_VERSION },
    generatedAt: startedAt.toISOString(),
    outDir,
    target: {
      owner,
      repo: repoName,
      fullName,
      org,
    },
    config: {
      recent: config.recent,
      tagPatterns: config.tagPatterns,
      allowedBypassActors: config.allowBypass,
    },
    repo: { ok: true, data: repo },
    rulesets: {
      repoList: repoRulesets,
      orgList: orgRulesets,
      all: rulesetsWithDetails,
    },
    branch: {
      rules: branchRules,
      legacyProtection: legacyProtection,
    },
    environments,
    secrets: {
      repo: repoSec,
      org: orgSec,
    },
    workflows: workflowsSection,
    workflowScan,
    tags: {
      effectivePatterns,
      patternsSource: derivedPatterns.source,
      releases: releasesResult,
      tags: tagsResult,
      selected: selectedTagNames,
      skipped: config.recent === 0,
      items: tagItems,
    },
  };

  // ------------------------------------------------------------------ evaluate
  progress('evaluating controls');
  const findings = evaluate(evidence);
  const verdict = overallVerdict(findings);
  const draftReport = renderDraftReport(evidence, findings);

  await fs.writeFile(path.join(outDir, 'evidence.json'), `${JSON.stringify(evidence, null, 2)}\n`, 'utf8');
  await fs.writeFile(path.join(outDir, 'draft-report.md'), `${draftReport}\n`, 'utf8');

  console.log(`OUT_DIR=${outDir}`);
  console.log(`REPO=${fullName}`);
  console.log(`DEFAULT_BRANCH=${defaultBranch}`);
  console.log(`TAG_PATTERNS=${effectivePatterns.join(',')}`);
  console.log(`DRAFT_VERDICT=${verdict}`);
  console.log(`FINDINGS=${findings.map((item) => `${item.id}:${item.status}`).join(',')}`);
  console.log(
    `PENDING_AGENT_REVIEW=${findings
      .filter((item) => item.status === 'AGENT_REVIEW')
      .map((item) => item.id)
      .join(',') || 'none'}`,
  );
}

main().catch((error) => {
  console.error(`FATAL: ${sanitizeText(error?.stack ?? error?.message ?? String(error))}`);
  process.exitCode = 1;
});
