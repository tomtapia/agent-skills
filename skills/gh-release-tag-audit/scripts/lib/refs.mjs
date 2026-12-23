// Pure reference-pattern and tag-selection helpers.
// GitHub rulesets and deployment policies use Ruby File.fnmatch-style patterns
// with FNM_PATHNAME: `*`, `?` and character classes never match `/`, while
// `**` can span path segments.

const regexCache = new Map();
const REGEX_SPECIAL = new Set(['\\', '^', '$', '.', '|', '+', '(', ')', '{', '}', '[', ']', '*', '?']);

function escapeLiteral(ch) {
  return REGEX_SPECIAL.has(ch) ? `\\${ch}` : ch;
}

/** Convert an fnmatch-style pattern into an anchored RegExp. */
export function globToRegExp(pattern) {
  const key = String(pattern);
  if (regexCache.has(key)) return regexCache.get(key);

  let source = '';
  let i = 0;
  while (i < key.length) {
    const ch = key[i];

    if (ch === '*') {
      let j = i;
      while (key[j] === '*') j += 1;
      const stars = j - i;
      if (stars >= 2) {
        if (key[j] === '/') {
          // `**/` matches zero or more complete path segments.
          source += '(?:.*/)?';
          i = j + 1;
        } else {
          // A bare `**` may cross `/`.
          source += '.*';
          i = j;
        }
      } else {
        source += '[^/]*';
        i = j;
      }
      continue;
    }

    if (ch === '?') {
      source += '[^/]';
      i += 1;
      continue;
    }

    if (ch === '[') {
      let j = i + 1;
      let negate = false;
      if (key[j] === '!' || key[j] === '^') {
        negate = true;
        j += 1;
      }
      let body = '';
      let closed = false;
      while (j < key.length) {
        const c = key[j];
        if (c === ']' && body.length > 0) {
          closed = true;
          j += 1;
          break;
        }
        if (c === '\\' && j + 1 < key.length) {
          body += `\\${key[j + 1]}`;
          j += 2;
          continue;
        }
        body += c;
        j += 1;
      }
      if (!closed) {
        source += '\\[';
        i += 1;
      } else {
        // Under FNM_PATHNAME a bracket expression does not match `/`.
        source += negate ? `[^${body}/]` : `[${body}]`;
        i = j;
      }
      continue;
    }

    if (ch === '\\') {
      if (i + 1 < key.length) {
        source += escapeLiteral(key[i + 1]);
        i += 2;
      } else {
        source += '\\\\';
        i += 1;
      }
      continue;
    }

    source += escapeLiteral(ch);
    i += 1;
  }

  const regex = new RegExp(`^${source}$`);
  regexCache.set(key, regex);
  return regex;
}

/** Ruby File.fnmatch with FNM_PATHNAME semantics (case-sensitive). */
export function fnmatch(pattern, value) {
  if (typeof pattern !== 'string' || typeof value !== 'string') return false;
  return globToRegExp(pattern).test(value);
}

/** Normalize a user-provided or derived release tag pattern to a tag name pattern. */
export function normalizeTagPattern(input) {
  let pattern = String(input ?? '').trim();
  if (!pattern) throw new Error('Tag pattern must not be empty');
  if (pattern.startsWith('refs/tags/')) pattern = pattern.slice('refs/tags/'.length);
  else if (pattern.startsWith('refs/')) {
    throw new Error(`Tag pattern must target tags, got "${input}"`);
  }
  pattern = pattern.replace(/^\/+/, '');
  if (!pattern) throw new Error(`Tag pattern must not be empty: "${input}"`);
  return pattern;
}

export function tagPatternRef(pattern) {
  return `refs/tags/${normalizeTagPattern(pattern)}`;
}

/** Match a ruleset include/exclude pattern against a full ref. */
export function refPatternMatches(pattern, ref, { target = 'branch', defaultBranch = 'main' } = {}) {
  if (typeof pattern !== 'string') return false;
  if (pattern === '~ALL') return true;
  if (pattern === '~DEFAULT_BRANCH') {
    return target === 'branch' && ref === `refs/heads/${defaultBranch}`;
  }
  return fnmatch(pattern, ref);
}

/** True when a ruleset condition selects `ref` for the given target. */
export function refMatchesRuleset(ruleset, ref, { target = ruleset?.target, defaultBranch = 'main' } = {}) {
  if (!ruleset || ruleset.target !== target) return false;
  const refName = ruleset.conditions?.ref_name;
  const include = refName?.include;
  if (!Array.isArray(include) || include.length === 0) return false;
  if (!include.some((pattern) => refPatternMatches(pattern, ref, { target, defaultBranch }))) return false;
  const exclude = Array.isArray(refName?.exclude) ? refName.exclude : [];
  if (exclude.some((pattern) => refPatternMatches(pattern, ref, { target, defaultBranch }))) return false;
  return true;
}

/**
 * Decide whether an organization ruleset targets this repository.
 * Returns true, false, or null when the ruleset relies on repository properties
 * that this audit cannot evaluate.
 */
export function rulesetAppliesToRepo(ruleset, repo) {
  const conditions = ruleset?.conditions ?? {};
  const nameCondition = conditions.repository_name;
  const idCondition = conditions.repository_id;
  const propertyCondition = conditions.repository_property;

  if (nameCondition) {
    const repoName = String(repo?.name ?? repo?.full_name?.split('/').pop() ?? '').toLowerCase();
    const match = (pattern) => {
      if (pattern === '~ALL') return true;
      return fnmatch(String(pattern).toLowerCase(), repoName);
    };
    const exclude = Array.isArray(nameCondition.exclude) ? nameCondition.exclude : [];
    if (exclude.some(match)) return false;
    const include = Array.isArray(nameCondition.include) ? nameCondition.include : [];
    if (include.length > 0 && !include.some(match)) return false;
  }

  if (idCondition) {
    const ids = Array.isArray(idCondition.repository_ids) ? idCondition.repository_ids : [];
    if (ids.length > 0 && !ids.includes(Number(repo?.id))) return false;
  }

  if (propertyCondition) {
    // Repository custom properties are not fetched by this collector.
    return null;
  }

  return true;
}

export function isOrgLevelRuleset(ruleset) {
  return ruleset?.source_type === 'Organization' || ruleset?.source_type === 'Enterprise';
}

/**
 * Work out the release tag patterns to protect.
 * Explicit patterns win. Otherwise derive families from release names and tags
 * observed in the repository, falling back to `release/*` and `v*`.
 */
export function deriveTagPatterns({ explicit = [], tagNames = [], releaseNames = [] } = {}) {
  if (Array.isArray(explicit) && explicit.length > 0) {
    return {
      patterns: [...new Set(explicit.map(normalizeTagPattern))],
      source: 'cli',
    };
  }

  const names = [...new Set([...releaseNames, ...tagNames].filter((name) => typeof name === 'string' && name.length > 0))];
  if (names.length === 0) {
    return { patterns: ['release/*', 'v*'], source: 'default' };
  }

  const patterns = [];
  const add = (pattern) => {
    if (!patterns.includes(pattern)) patterns.push(pattern);
  };

  const slashDepths = new Map();
  for (const name of names) {
    if (name.includes('/')) {
      const parts = name.split('/');
      const first = parts[0];
      if (first) {
        const depth = parts.length;
        slashDepths.set(first, Math.max(slashDepths.get(first) ?? 0, depth));
      }
    }
  }
  for (const [first, depth] of slashDepths) {
    if (depth >= 3) add(`${first}/**`);
    add(`${first}/*`);
  }

  for (const name of names) {
    if (name.includes('/')) continue;
    if (/^v\d/.test(name)) add('v*');
    else if (/^release(?:[-_.]|$)/i.test(name)) add('release*');
    else add(name);
  }

  if (patterns.length === 0) {
    return { patterns: ['release/*', 'v*'], source: 'default' };
  }
  return { patterns, source: 'derived' };
}

/** Pick recent release tags: released tags first, then tags matching protected patterns. */
export function selectReleaseTags({ releaseNames = [], tagNames = [], patterns = [], limit = 10 } = {}) {
  const max = Number.isFinite(limit) ? Math.max(0, Math.floor(limit)) : 10;
  if (max === 0) return [];

  const normalized = patterns.map(normalizeTagPattern);
  const selected = [];
  const seen = new Set();
  const push = (name) => {
    if (typeof name !== 'string' || seen.has(name)) return;
    seen.add(name);
    selected.push(name);
  };

  for (const name of releaseNames) push(name);
  for (const name of tagNames) {
    const ref = `refs/tags/${name}`;
    if (normalized.some((pattern) => fnmatch(`refs/tags/${pattern}`, ref))) push(name);
  }

  return selected.slice(0, max);
}

/**
 * A deployment tag policy is broad when it contains no literal characters
 * besides wildcards and `/` (for example `*`, `**`, or `*` followed by `/` and `*`).
 */
export function isBroadTagPolicy(name) {
  let pattern = String(name ?? '').trim();
  if (pattern.startsWith('refs/tags/')) pattern = pattern.slice('refs/tags/'.length);
  if (!pattern) return true;
  return /^[*?/]+$/.test(pattern);
}
