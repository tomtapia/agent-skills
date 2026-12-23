import test from 'node:test';
import assert from 'node:assert/strict';

import {
  deriveTagPatterns,
  fnmatch,
  isBroadTagPolicy,
  normalizeTagPattern,
  refMatchesRuleset,
  rulesetAppliesToRepo,
  selectReleaseTags,
  tagPatternRef,
} from '../lib/refs.mjs';

test('fnmatch: single star does not cross slash', () => {
  assert.equal(fnmatch('refs/tags/release/*', 'refs/tags/release/1.0'), true);
  assert.equal(fnmatch('refs/tags/release/*', 'refs/tags/release/2026/1.0'), false);
  assert.equal(fnmatch('refs/tags/release/*', 'refs/tags/release/'), true);
});

test('fnmatch: double star crosses slashes', () => {
  assert.equal(fnmatch('refs/tags/release/**', 'refs/tags/release/2026/1.0'), true);
  assert.equal(fnmatch('refs/tags/release/**', 'refs/tags/release/1.0'), true);
  assert.equal(fnmatch('**/hotfix-*', 'refs/tags/a/b/hotfix-1'), true);
  assert.equal(fnmatch('qa/**/*', 'qa/foo/bar'), true);
  assert.equal(fnmatch('qa/**/*', 'qa/foo'), true);
});

test('fnmatch: question mark, character classes, and escapes', () => {
  assert.equal(fnmatch('refs/tags/v?.?.?', 'refs/tags/v1.2.3'), true);
  assert.equal(fnmatch('refs/tags/v?.?.?', 'refs/tags/v10.2.3'), false);
  assert.equal(fnmatch('refs/tags/v[0-9].*', 'refs/tags/v7.0'), true);
  assert.equal(fnmatch('refs/tags/v[!0-9].*', 'refs/tags/vA.0'), true);
  assert.equal(fnmatch('refs/tags/v[!0-9].*', 'refs/tags/v7.0'), false);
  assert.equal(fnmatch('refs/tags/a\\*b', 'refs/tags/a*b'), true);
  assert.equal(fnmatch('refs/tags/a\\*b', 'refs/tags/axb'), false);
});

test('normalizeTagPattern strips refs/tags and rejects other ref namespaces', () => {
  assert.equal(normalizeTagPattern('refs/tags/release/*'), 'release/*');
  assert.equal(normalizeTagPattern('/release/*'), 'release/*');
  assert.equal(tagPatternRef('release/*'), 'refs/tags/release/*');
  assert.throws(() => normalizeTagPattern('refs/heads/main'), /must target tags/);
  assert.throws(() => normalizeTagPattern('  '), /must not be empty/);
});

test('deriveTagPatterns: explicit patterns win', () => {
  const result = deriveTagPatterns({ explicit: ['refs/tags/release/*', 'release/*'], tagNames: ['v1.0.0'] });
  assert.deepEqual(result, { patterns: ['release/*'], source: 'cli' });
});

test('deriveTagPatterns: derives families from observed tags and releases', () => {
  const result = deriveTagPatterns({
    tagNames: ['v1.2.3', 'release/1.0', 'build/2026/01', 'latest'],
    releaseNames: ['v1.2.3'],
  });
  assert.equal(result.source, 'derived');
  assert.ok(result.patterns.includes('v*'));
  assert.ok(result.patterns.includes('release/*'));
  assert.ok(result.patterns.includes('build/**'));
  assert.ok(result.patterns.includes('latest'));
  assert.ok(result.patterns.includes('build/*'));
});

test('deriveTagPatterns: falls back to release/* and v* when nothing is observed', () => {
  assert.deepEqual(deriveTagPatterns({}), { patterns: ['release/*', 'v*'], source: 'default' });
});

test('selectReleaseTags: releases first, then pattern matches, deduped and limited', () => {
  const selected = selectReleaseTags({
    releaseNames: ['v2.0.0', 'v1.5.0'],
    tagNames: ['v1.4.0', 'release/1.4', 'nightly/2026-12-01', 'v2.0.0'],
    patterns: ['release/*', 'v*'],
    limit: 3,
  });
  assert.deepEqual(selected, ['v2.0.0', 'v1.5.0', 'v1.4.0']);
});

test('refMatchesRuleset: target, include, exclude and special refs', () => {
  const tagRuleset = {
    target: 'tag',
    conditions: {
      ref_name: {
        include: ['refs/tags/release/*'],
        exclude: ['refs/tags/release/rc*'],
      },
    },
  };
  assert.equal(refMatchesRuleset(tagRuleset, 'refs/tags/release/1.0'), true);
  assert.equal(refMatchesRuleset(tagRuleset, 'refs/tags/release/rc1'), false);
  assert.equal(refMatchesRuleset(tagRuleset, 'refs/tags/v1.0'), false);
  assert.equal(refMatchesRuleset(tagRuleset, 'refs/heads/release/1.0'), false);

  const allTags = { target: 'tag', conditions: { ref_name: { include: ['~ALL'] } } };
  assert.equal(refMatchesRuleset(allTags, 'refs/tags/anything/here'), true);

  const defaultBranch = { target: 'branch', conditions: { ref_name: { include: ['~DEFAULT_BRANCH'] } } };
  assert.equal(
    refMatchesRuleset(defaultBranch, 'refs/heads/main', { target: 'branch', defaultBranch: 'main' }),
    true,
  );
  assert.equal(
    refMatchesRuleset(defaultBranch, 'refs/heads/feature', { target: 'branch', defaultBranch: 'main' }),
    false,
  );
  assert.equal(refMatchesRuleset(defaultBranch, 'refs/tags/main', { target: 'tag', defaultBranch: 'main' }), false);

  const emptyInclude = { target: 'tag', conditions: { ref_name: { include: [] } } };
  assert.equal(refMatchesRuleset(emptyInclude, 'refs/tags/v1'), false);
});

test('rulesetAppliesToRepo: name, id and property conditions', () => {
  const repo = { id: 42, name: 'payments-api', full_name: 'acme/payments-api' };

  assert.equal(
    rulesetAppliesToRepo(
      { conditions: { repository_name: { include: ['payments-*'], exclude: [] } } },
      repo,
    ),
    true,
  );
  assert.equal(
    rulesetAppliesToRepo(
      { conditions: { repository_name: { include: ['billing-*'], exclude: [] } } },
      repo,
    ),
    false,
  );
  assert.equal(
    rulesetAppliesToRepo(
      { conditions: { repository_name: { include: ['~ALL'], exclude: ['payments-*'] } } },
      repo,
    ),
    false,
  );
  assert.equal(
    rulesetAppliesToRepo({ conditions: { repository_id: { repository_ids: [42] } } }, repo),
    true,
  );
  assert.equal(
    rulesetAppliesToRepo({ conditions: { repository_id: { repository_ids: [43] } } }, repo),
    false,
  );
  assert.equal(
    rulesetAppliesToRepo(
      { conditions: { repository_property: { include: [{ name: 'team', property_values: ['platform'] }] } } },
      repo,
    ),
    null,
  );
  assert.equal(rulesetAppliesToRepo({ conditions: {} }, repo), true);
});

test('isBroadTagPolicy flags wildcard-only deployment tag policies', () => {
  for (const pattern of ['*', '**', '*/*', '**/**', '?*', '', 'refs/tags/*']) {
    assert.equal(isBroadTagPolicy(pattern), true, pattern);
  }
  for (const pattern of ['release/*', 'v*', 'production', 'release-*', 'refs/tags/release/*']) {
    assert.equal(isBroadTagPolicy(pattern), false, pattern);
  }
});
