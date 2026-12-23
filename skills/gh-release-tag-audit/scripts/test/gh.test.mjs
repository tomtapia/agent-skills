import test from 'node:test';
import assert from 'node:assert/strict';

import { buildApiArgs, classifyGhError, sanitizeText } from '../lib/gh.mjs';

test('buildApiArgs always uses GET with the pinned API version', () => {
  const args = buildApiArgs('/repos/acme/app');
  assert.deepEqual(args.slice(0, 3), ['api', '--method', 'GET']);
  assert.ok(args.includes('X-GitHub-Api-Version: 2026-03-10'));
  assert.equal(args.at(-1), 'repos/acme/app');
  assert.ok(!args.includes('--paginate'));
});

test('buildApiArgs adds pagination flags only on request', () => {
  const args = buildApiArgs('repos/acme/app/tags?per_page=100', { paginate: true });
  assert.ok(args.includes('--paginate'));
  assert.ok(args.includes('--slurp'));
  assert.ok(args.includes('--method'));
  assert.equal(args[args.indexOf('--method') + 1], 'GET');
});

test('buildApiArgs rejects URLs and option-looking paths', () => {
  assert.throws(() => buildApiArgs('https://api.github.com/repos/acme/app'), /relative to the GitHub API/);
  assert.throws(() => buildApiArgs('--method'), /must not start with/);
  assert.throws(() => buildApiArgs('   '), /required/);
});

test('classifyGhError maps gh stderr to stable kinds', () => {
  assert.deepEqual(classifyGhError('gh: Forbidden (HTTP 403)'), {
    kind: 'forbidden',
    status: 403,
    message: 'gh: Forbidden (HTTP 403)',
  });
  assert.equal(classifyGhError('gh: Not Found (HTTP 404)').kind, 'not_found');
  assert.equal(classifyGhError('gh: API rate limit exceeded (HTTP 403)').kind, 'rate_limit');
  assert.equal(classifyGhError('gh: Requires authentication').kind, 'unauthenticated');
  assert.equal(classifyGhError('spawn gh ENOENT').kind, 'gh_not_found');
  assert.equal(classifyGhError('socket hang up').kind, 'error');
});

test('sanitizeText redacts token-shaped strings', () => {
  const raw = 'failed Authorization: Bearer gho_abcdefghijklmnopqrstuvwxyz0123456789 token=github_pat_11ABCDEF0123456789';
  const cleaned = sanitizeText(raw);
  assert.ok(!cleaned.includes('gho_abcdefghijklmnopqrstuvwxyz0123456789'));
  assert.ok(!cleaned.includes('github_pat_11ABCDEF0123456789'));
  assert.ok(cleaned.includes('[redacted-token]'));
  assert.ok(cleaned.includes('Authorization: [redacted]'));
});
