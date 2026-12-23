// Read-only GitHub API access through the GitHub CLI (`gh`).
// This module intentionally exposes GET-only helpers: the audit must never
// create, update, or delete anything on GitHub.

import { spawn } from 'node:child_process';

export const API_VERSION = '2026-03-10';

export class GhError extends Error {
  constructor(message, { kind = 'error', status = null, stderr = '' } = {}) {
    super(message);
    this.name = 'GhError';
    this.kind = kind;
    this.status = status;
    this.stderr = stderr;
  }
}

/** Remove anything that looks like a credential before it reaches logs or reports. */
export function sanitizeText(text) {
  return String(text ?? '')
    .replace(/\b(gh[pousr]_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/g, '[redacted-token]')
    .replace(/Authorization:\s*[^\s"']+/gi, 'Authorization: [redacted]')
    .replace(/\s+/g, ' ')
    .trim();
}

/** Classify a `gh` failure without exposing token values. */
export function classifyGhError(raw) {
  const clean = sanitizeText(raw);
  const match = /\(HTTP (\d{3})\)|HTTP (\d{3})/.exec(clean);
  const status = match ? Number(match[1] ?? match[2]) : null;

  let kind = 'error';
  if (/rate limit/i.test(clean)) kind = 'rate_limit';
  else if (status === 401 || status === 403) kind = 'forbidden';
  else if (status === 404) kind = 'not_found';
  else if (/could not resolve to a repository|not found/i.test(clean)) kind = 'not_found';
  else if (/authentication|not logged in|gh auth login/i.test(clean)) kind = 'unauthenticated';
  else if (/ENOENT|not recognized as an internal or external command|executable file not found/i.test(clean)) {
    kind = 'gh_not_found';
  }

  return { kind, status, message: clean || 'gh command failed' };
}

/** Build a `gh api` invocation. Only GET is representable. */
export function buildApiArgs(restPath, { paginate = false } = {}) {
  const normalized = String(restPath ?? '').trim().replace(/^\/+/, '');
  if (!normalized) throw new Error('API path is required');
  if (normalized.startsWith('-')) throw new Error('API path must not start with "-"');
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(normalized)) {
    throw new Error('API path must be relative to the GitHub API');
  }

  const args = [
    'api',
    '--method',
    'GET',
    '-H',
    'Accept: application/vnd.github+json',
    '-H',
    `X-GitHub-Api-Version: ${API_VERSION}`,
  ];
  if (paginate) args.push('--paginate', '--slurp');
  args.push(normalized);
  return args;
}

export function runGh(args, { timeoutMs = 120_000 } = {}) {
  return new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn('gh', args, {
        shell: false,
        windowsHide: true,
        env: {
          ...process.env,
          GH_PROMPT_DISABLED: '1',
          GH_NO_UPDATE_NOTIFIER: '1',
          NO_COLOR: '1',
        },
      });
    } catch (error) {
      const info = classifyGhError(error?.message ?? String(error));
      reject(new GhError(info.message, info));
      return;
    }

    const stdout = [];
    const stderr = [];
    let settled = false;

    const finish = (callback) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      callback();
    };

    const timer = setTimeout(() => {
      child.kill();
      finish(() => reject(new GhError(`gh timed out after ${timeoutMs} ms`, { kind: 'timeout' })));
    }, timeoutMs);

    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));

    child.on('error', (error) => {
      const info = classifyGhError(`${error?.message ?? error} ${error?.code ?? ''}`);
      finish(() => reject(new GhError(info.message, info)));
    });

    child.on('close', (code) => {
      const out = Buffer.concat(stdout).toString('utf8');
      const err = Buffer.concat(stderr).toString('utf8');
      if (code === 0) {
        finish(() => resolve({ stdout: out, stderr: err }));
        return;
      }
      const info = classifyGhError(err || out || `gh exited with code ${code}`);
      finish(() => reject(new GhError(info.message, { ...info, stderr: sanitizeText(err) })));
    });
  });
}

function parseJson(stdout) {
  const text = stdout.trim();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new GhError('gh api returned invalid JSON', { kind: 'error' });
  }
}

/** GET a single JSON object. */
export async function ghGet(restPath) {
  const { stdout } = await runGh(buildApiArgs(restPath));
  return parseJson(stdout);
}

/** GET all pages with `--paginate --slurp`; returns the array of page payloads. */
export async function ghGetPagedPages(restPath) {
  const { stdout } = await runGh(buildApiArgs(restPath, { paginate: true }));
  const parsed = parseJson(stdout);
  if (!Array.isArray(parsed)) {
    throw new GhError('unexpected paginated response shape from gh api', { kind: 'error' });
  }
  return parsed;
}

/** GET all pages of an endpoint whose pages are arrays (or single objects). */
export async function ghGetPagedArray(restPath) {
  const pages = await ghGetPagedPages(restPath);
  const items = [];
  for (const page of pages) {
    if (Array.isArray(page)) items.push(...page);
    else if (page && typeof page === 'object') items.push(page);
  }
  return items;
}

/** GET all pages of an endpoint shaped as `{ <key>: [...] }` and flatten the key. */
export async function ghGetPagedKey(restPath, key) {
  const pages = await ghGetPagedPages(restPath);
  const items = [];
  for (const page of pages) {
    if (Array.isArray(page)) items.push(...page);
    else if (page && Array.isArray(page[key])) items.push(...page[key]);
  }
  return items;
}

/** Convert a promise outcome into a section result so one failure never aborts the audit. */
export async function capture(fn) {
  try {
    return { ok: true, data: await fn() };
  } catch (error) {
    if (error instanceof GhError) {
      return {
        ok: false,
        error: { kind: error.kind, status: error.status, message: error.message },
      };
    }
    return {
      ok: false,
      error: { kind: 'error', status: null, message: sanitizeText(error?.message ?? String(error)) },
    };
  }
}

/** Run async work over a list with bounded concurrency while preserving order. */
export async function mapLimit(items, limit, worker) {
  const results = new Array(items.length);
  let next = 0;
  const runners = Array.from({ length: Math.min(Math.max(1, limit), items.length) }, async () => {
    while (true) {
      const index = next;
      next += 1;
      if (index >= items.length) return;
      results[index] = await worker(items[index], index);
    }
  });
  await Promise.all(runners);
  return results;
}
