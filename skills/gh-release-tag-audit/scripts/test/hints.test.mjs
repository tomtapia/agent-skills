import test from 'node:test';
import assert from 'node:assert/strict';

import { scanWorkflowFiles, scanWorkflowText } from '../lib/hints.mjs';

const SAMPLE = `name: Deploy release
on:
  push:
    tags: ['release/*']
permissions:
  contents: read
jobs:
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: git merge-base --is-ancestor "$GITHUB_SHA" origin/main
      - run: ./deploy.sh production
        env:
          TOKEN: \${{ secrets.DEPLOY_TOKEN }}
`;

test('scanWorkflowText extracts environments, triggers, and secrets', () => {
  const hints = scanWorkflowText(SAMPLE);
  assert.deepEqual(hints.environmentNames, ['production']);
  assert.deepEqual(hints.secretsReferenced, ['DEPLOY_TOKEN']);
  assert.deepEqual(hints.events, ['push']);
  assert.equal(hints.tagsTriggerLines.length, 1);
  assert.equal(hints.signals.hasTagPushTrigger, true);
  assert.equal(hints.signals.hasFullHistory, true);
  assert.equal(hints.signals.hasAncestorCheck, true);
  assert.equal(hints.signals.oidc, false);
  assert.deepEqual(hints.broadPermissions, []);
  assert.deepEqual(hints.failOpenMarkers, []);
});

test('scanWorkflowText flags unpinned actions but accepts full SHA pins', () => {
  const workflow = `on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@1234567890abcdef1234567890abcdef12345678
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.20
`;
  const hints = scanWorkflowText(workflow);
  assert.deepEqual(
    hints.unpinnedActions.map((entry) => entry.value),
    ['actions/checkout@v4'],
  );
  assert.equal(hints.signals.hasTagPushTrigger, false);
});

test('scanWorkflowText extracts block-style environment names and ignores expressions', () => {
  const workflow = `on: workflow_dispatch
jobs:
  one:
    environment:
      name: staging
      url: https://staging.example.com
    runs-on: ubuntu-latest
  two:
    environment: \${{ inputs.environment }}
    runs-on: ubuntu-latest
`;
  const hints = scanWorkflowText(workflow);
  assert.deepEqual(hints.environmentNames, ['staging']);
  assert.equal(hints.signals.hasWorkflowDispatch, true);
});

test('scanWorkflowText flags poisoning hints', () => {
  const workflow = `on:
  pull_request_target:
  workflow_run:
permissions: write-all
jobs:
  unsafe:
    environment: production
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "\${{ github.event.pull_request.title }}"
        continue-on-error: true
      - run: curl -s https://example.com/x.sh | bash || true
      - uses: org/action@main
        with:
          secrets: inherit
`;
  const hints = scanWorkflowText(workflow);
  assert.equal(hints.signals.hasPullRequestTarget, true);
  assert.equal(hints.signals.hasWorkflowRun, true);
  assert.equal(hints.broadPermissions.length, 1);
  assert.equal(hints.failOpenMarkers.length, 2);
  assert.equal(hints.secretsInherit, true);
  assert.equal(hints.unpinnedActions.length, 2);
});

test('scanWorkflowText detects OIDC and PR provenance hints', () => {
  const workflow = `on:
  push:
    tags: ['v*']
permissions:
  contents: read
  id-token: write
jobs:
  deploy:
    environment: production
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - run: gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/pulls" > prs.json
      - run: gh api "repos/$GITHUB_REPOSITORY/pulls/1/reviews" > reviews.json
      - run: curl -s "https://api.github.com/repos/$GITHUB_REPOSITORY/compare/main...$GITHUB_SHA"
      - run: aws-actions/configure-aws-credentials --role-to-assume arn:aws:iam::1:role/deploy
`;
  const hints = scanWorkflowText(workflow);
  assert.equal(hints.signals.oidc, true);
  assert.equal(hints.signals.prProvenanceLookup, true);
  assert.equal(hints.signals.reviewsLookup, true);
  assert.equal(hints.signals.apiCompare, true);
  assert.equal(hints.signals.hasTagPushTrigger, true);
});

test('scanWorkflowFiles aggregates referenced environments and secrets', () => {
  const result = scanWorkflowFiles([
    { path: '.github/workflows/deploy.yml', text: SAMPLE },
    {
      path: '.github/workflows/nightly.yml',
      text: 'on: schedule\njobs:\n  x:\n    environment: staging\n    steps:\n      - run: echo ${{ secrets.NIGHTLY_KEY }}\n',
    },
  ]);
  assert.deepEqual(result.referencedEnvironments, ['production', 'staging']);
  assert.deepEqual(result.secretsReferenced, ['DEPLOY_TOKEN', 'NIGHTLY_KEY']);
  assert.deepEqual(result.filesWithTagPush, ['.github/workflows/deploy.yml']);
});
