// Lightweight, heuristic hints for GitHub Actions workflow YAML.
// These hints only tell the reviewing agent where to look. They are not used as
// verdicts: workflow files are read and judged by the agent during the review.

function uniq(values) {
  return [...new Set(values.filter((value) => typeof value === 'string' && value.length > 0))];
}

function cleanScalar(raw) {
  let value = String(raw ?? '').trim();
  value = value.replace(/\s+#.*$/, '').trim();
  if (
    (value.startsWith("'") && value.endsWith("'")) ||
    (value.startsWith('"') && value.endsWith('"'))
  ) {
    value = value.slice(1, -1);
  }
  return value.trim();
}

function extractEnvironments(lines) {
  const found = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const match = /^(\s*)environment:\s*(.*)$/.exec(line);
    if (!match) continue;
    const indent = match[1].length;
    let value = cleanScalar(match[2]);
    const inlineObject = /^\{?\s*name:\s*(.+?)\s*\}?$/.exec(value);
    if (inlineObject) value = cleanScalar(inlineObject[1]);

    if (!value) {
      for (let j = i + 1; j < lines.length; j += 1) {
        const next = lines[j];
        if (!next.trim() || next.trim().startsWith('#')) continue;
        const nextIndent = next.length - next.trimStart().length;
        if (nextIndent <= indent) break;
        const nameMatch = /^\s*name:\s*(.+)$/.exec(next);
        if (nameMatch) {
          value = cleanScalar(nameMatch[1]);
          break;
        }
      }
    }

    if (value && !value.includes('${{') && !value.startsWith('{')) found.push(value);
  }
  return uniq(found);
}

function extractEvents(text) {
  const events = [];
  const re = /^\s{0,2}(push|pull_request|pull_request_target|workflow_dispatch|workflow_run|release|schedule|workflow_call|issue_comment|repository_dispatch)\s*:/gm;
  let match;
  while ((match = re.exec(text)) !== null) events.push(match[1]);

  // Inline trigger lists such as `on: workflow_dispatch` or `on: [push, pull_request]`.
  const inlineRe = /^\s{0,2}on:\s*\[?([^#\n]+)$/gm;
  while ((match = inlineRe.exec(text)) !== null) {
    for (const token of match[1].split(/[,\s{}[\]]+/)) {
      const name = token.trim();
      if (
        [
          'push',
          'pull_request',
          'pull_request_target',
          'workflow_dispatch',
          'workflow_run',
          'release',
          'schedule',
          'workflow_call',
          'issue_comment',
          'repository_dispatch',
        ].includes(name)
      ) {
        events.push(name);
      }
    }
  }
  return uniq(events);
}

function collectLines(text, regex) {
  const results = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    regex.lastIndex = 0;
    if (regex.test(lines[i])) results.push({ line: i + 1, text: lines[i].trim() });
  }
  return results;
}

/** Produce heuristic hints for a single workflow YAML document. */
export function scanWorkflowText(text) {
  const source = String(text ?? '');
  const lines = source.split(/\r?\n/);

  const secrets = [];
  const secretRe = /secrets(?:\.([A-Za-z_][A-Za-z0-9_]*)|\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\])/g;
  let secretMatch;
  while ((secretMatch = secretRe.exec(source)) !== null) {
    secrets.push(secretMatch[1] ?? secretMatch[2]);
  }

  const events = extractEvents(source);
  const tagsTriggerLines = collectLines(source, /^\s+tags\s*:/).map((entry) => entry.text);

  const unpinnedActions = [];
  for (let i = 0; i < lines.length; i += 1) {
    const match = /^\s*(?:-\s*)?uses:\s*['"]?([^\s'"#]+)/.exec(lines[i]);
    if (!match) continue;
    const value = match[1];
    if (value.startsWith('./') || value.startsWith('docker://')) continue;
    const atIndex = value.lastIndexOf('@');
    const ref = atIndex === -1 ? '' : value.slice(atIndex + 1);
    const pinned = /^[0-9a-f]{40}$/i.test(ref) || /^[0-9a-f]{64}$/i.test(ref);
    if (!pinned) unpinnedActions.push({ line: i + 1, value });
  }

  const broadPermissions = collectLines(source, /^\s*permissions:\s*write-all\s*$/);
  const failOpenMarkers = collectLines(
    source,
    /continue-on-error:\s*true|\|\|\s*(?:true|:|exit\s+0)\b|if:\s*.*\balways\(\)/,
  );

  const hasAncestorCheck = /--is-ancestor\b|merge-base\b/.test(source);
  const hasFullHistory = /fetch-depth:\s*['"]?0\b/.test(source);
  const apiCompare = /\/compare\//.test(source);
  const prProvenanceLookup =
    /\/commits\/[^\s'"`]*\/pulls\b/.test(source) || /gh\s+pr\s+view\b/.test(source);
  const reviewsLookup = /\/pulls\/[^\s'"`]*\/reviews\b/.test(source) || /associatedPullRequests/.test(source);
  const oidc = /id-token:\s*write\b/.test(source) || /role-to-assume\b/.test(source);
  const secretsInherit = /^\s*secrets:\s*inherit\s*$/m.test(source);

  return {
    environmentNames: extractEnvironments(lines),
    secretsReferenced: uniq(secrets),
    secretsInherit,
    events,
    tagsTriggerLines,
    unpinnedActions,
    broadPermissions,
    failOpenMarkers,
    signals: {
      hasFullHistory,
      hasAncestorCheck,
      apiCompare,
      prProvenanceLookup,
      reviewsLookup,
      oidc,
      hasPullRequestTarget: events.includes('pull_request_target'),
      hasWorkflowRun: events.includes('workflow_run'),
      hasWorkflowDispatch: events.includes('workflow_dispatch'),
      hasRelease: events.includes('release'),
      hasTagPushTrigger: events.includes('push') && tagsTriggerLines.length > 0,
    },
  };
}

/**
 * Scan a set of workflow files.
 * @param {{path: string, text: string}[]} files
 */
export function scanWorkflowFiles(files) {
  const scanned = files.map((file) => ({
    path: file.path,
    hints: scanWorkflowText(file.text),
  }));
  const referencedEnvironments = uniq(scanned.flatMap((entry) => entry.hints.environmentNames));
  const secretsReferenced = uniq(scanned.flatMap((entry) => entry.hints.secretsReferenced));
  const filesWithTagPush = scanned
    .filter((entry) => entry.hints.signals.hasTagPushTrigger)
    .map((entry) => entry.path);

  return {
    files: scanned,
    referencedEnvironments,
    secretsReferenced,
    filesWithTagPush,
  };
}
