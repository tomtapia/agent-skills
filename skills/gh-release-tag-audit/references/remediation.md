# Remediation proposals

These are proposals, not automated actions. Apply them only when the user explicitly asks and confirms the exact payloads and commands. Validate in a non-production repository or with a pilot ruleset first. The audit itself is read-only.

Recommended order:

1. Restrict release tag creation and bypass (stops the primary attack path).
2. Protect deployment environments and restrict deployment refs.
3. Move deploy secrets into protected environments; rotate anything exposed.
4. Add workflow verification and least-privilege hardening.
5. Check existing release tags separately (`TAG-01`); rulesets do not change tags that already exist.

## 1. Organization-wide release tag ruleset

Use GitHub App ID (not installation ID or bot username) for `Integration` bypass actors. Keep only the release automation app that must create tags.

`release-tags-ruleset.json`:

```json
{
  "name": "release-tags-restricted",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_type": "Integration",
      "actor_id": "<RELEASE_GITHUB_APP_ID>",
      "bypass_mode": "always"
    }
  ],
  "conditions": {
    "ref_name": {
      "include": [
        "refs/tags/release/*",
        "refs/tags/v*"
      ],
      "exclude": []
    },
    "repository_name": {
      "include": [
        "~ALL"
      ],
      "exclude": []
    }
  },
  "rules": [
    { "type": "creation" },
    { "type": "update" },
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ]
}
```

Adjust the tag patterns and repository targeting:

- `*` does not cross `/`. For tags like `release/2026/1.0`, add `refs/tags/release/**` or use `refs/tags/release/**` to cover both single and nested names. Do not add `refs/tags/*` or `refs/tags/**` unless every tag in every targeted repository is really release-controlled.
- Narrow `repository_name.include` to the specific repositories or patterns that should get this policy; `~ALL` applies to every repository in the organization (forks in the organization are also subject to organization rulesets).
- Remove `bypass_actors` (or leave the list empty) if no automation should create tags; then only organization owners/ruleset admins can change tags. Add automation explicitly only if it needs to tag.
- `creation` blocks new matching tags; `update` blocks re-pointing; `deletion` blocks deletion; `non_fast_forward` blocks force-moving tags. Rules from multiple rulesets aggregate; adding a second creation rule does not loosen an existing one, but overlapping rulesets make bypass harder to reason about - prefer extending the existing org tag ruleset when one is present.

Read current rulesets first (read-only):

```sh
gh api --paginate --slurp "orgs/ORG/rulesets" > org-rulesets-before.json
gh ruleset list --org ORG
gh ruleset view RULESET_ID --org ORG
```

Proposed create (requires org owner or `admin:org`; confirm first):

```sh
gh api --method POST "orgs/ORG/rulesets" --input release-tags-ruleset.json
```

Repository-level fallback when the repo is not in an organization or the org policy cannot be changed (this is weaker than an org-wide ruleset and will show up as RT-01 `WARN`):

```json
{
  "name": "release-tags-restricted",
  "target": "tag",
  "enforcement": "active",
  "bypass_actors": [
    {
      "actor_type": "Integration",
      "actor_id": "<RELEASE_GITHUB_APP_ID>",
      "bypass_mode": "always"
    }
  ],
  "conditions": {
    "ref_name": {
      "include": ["refs/tags/release/*", "refs/tags/v*"],
      "exclude": []
    }
  },
  "rules": [
    { "type": "creation" },
    { "type": "update" },
    { "type": "deletion" },
    { "type": "non_fast_forward" }
  ]
}
```

```sh
gh api --method POST "repos/OWNER/REPO/rulesets" --input repo-release-tags-ruleset.json
```

To change an existing ruleset, fetch its full detail (`GET /orgs/ORG/rulesets/ID` or `/repos/OWNER/REPO/rulesets/ID`), edit the JSON, and send the whole payload with `PUT`; a partial body can drop rules or bypass actors. `enforcement: "evaluate"` is Enterprise-only; do not assume it is available on smaller plans. Verify after creation:

```sh
gh ruleset view NEW_RULESET_ID --org ORG
gh api --method GET "repos/OWNER/REPO/rulesets?includes_parents=true&per_page=100"
```

Rollback: keep `org-rulesets-before.json`; delete the newly created ruleset by ID only if it was added by this change (`DELETE /orgs/ORG/rulesets/ID`), or restore the previous full payload via `PUT`. A `disabled` enforcement also stops it immediately.

## 2. Protected deployment environments

For each production/deployment environment, require reviewers, keep the deployment policy custom and tag-restricted, and read the current settings before overwriting (the `PUT` endpoint replaces the environment's protection configuration, including wait timers and reviewers).

```sh
gh api --method GET "repos/OWNER/REPO/environments/production" > environment-production-before.json
```

`environment-production.json`:

```json
{
  "wait_timer": 0,
  "prevent_self_review": true,
  "reviewers": [
    { "type": "Team", "id": "<REVIEWER_TEAM_ID>" }
  ],
  "deployment_branch_policy": {
    "protected_branches": false,
    "custom_branch_policies": true
  }
}
```

Proposed update (preserve any existing `wait_timer` and custom rules from the prior GET):

```sh
gh api --method PUT "repos/OWNER/REPO/environments/production" --input environment-production.json
```

Then add custom tag policies (branch policies do not restrict tags). Example policy body:

```json
{ "name": "release/*", "type": "tag" }
```

```sh
gh api --method POST "repos/OWNER/REPO/environments/production/deployment-branch-policies" --input tag-policy-release.json
gh api --method POST "repos/OWNER/REPO/environments/production/deployment-branch-policies" --input tag-policy-v.json
```

Notes:

- Switching to `custom_branch_policies: true` can remove the old policy set; re-check and recreate needed branch/tag policies afterward.
- `deployment_branch_policy: null` allows any branch or tag. `protected_branches: true` only covers branches; tags are not branches.
- Environment protection (required reviewers, wait timers) for private repositories depends on the GitHub plan. If the feature is unavailable on the repo's plan, the API will not store reviewers; an unprotectable environment cannot hold deploy secrets safely - use a plan that supports it or move the deployment to a repository/plan that does.
- Reviewer teams/users need at least read access to the repository.

## 3. Move deploy secrets and rotate

List names and scopes (values are never readable):

```sh
gh secret list --repo OWNER/REPO
gh secret list --org ORG
gh secret list --env production --repo OWNER/REPO
```

Goal: deployment credentials exist only as environment secrets on protected environments. Repository or accessible organization secrets can be read by any workflow running on any ref, including a tag pointing at an attacker-modified workflow file.

Proposed migration for each deploy credential (replace names and environment):

```sh
# Provide the value from a file/stdin, not as a command-line argument.
gh secret set PROD_DEPLOY_TOKEN --env production --repo OWNER/REPO < secret-value.txt
gh secret list --env production --repo OWNER/REPO

# After every workflow that used the old scope is updated and verified:
gh secret delete PROD_DEPLOY_TOKEN --repo OWNER/REPO
gh secret delete PROD_DEPLOY_TOKEN --org ORG
```

If the earlier tag ruleset and workflow checks are not yet confirmed, or any credential may have been reachable from an unreviewed tag, rotate it after migration rather than assuming it is safe. Remove temporary secret files when done.

Prefer OIDC over stored cloud keys:

```yaml
permissions:
  id-token: write
  contents: read
jobs:
  deploy:
    environment: production
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<FULL_COMMIT_SHA>
        with:
          fetch-depth: 0
      # ... ancestry and provenance verification ...
      - uses: aws-actions/configure-aws-credentials@<FULL_COMMIT_SHA>
        with:
          role-to-assume: arn:aws:iam::123456789012:role/github-release-deploy
          aws-region: us-east-1
      # ... deploy ...
```

Configure the cloud trust policy to accept only the intended repository and environment (for example `repo:OWNER/REPO:environment:production`) and short-lived sessions. Pin third-party actions to full commit SHAs.

## 4. Deployment workflow patch

Baseline from the incident example, with the environment, fail-closed ancestry check, and an explicit reviewed-PR check before deploy. The environment protections and tag ruleset must still exist in GitHub settings: the `environment:` line alone enables nothing.

```yaml
name: Deploy production
on:
  push:
    tags: ['release/*']          # keep aligned with the protected tag patterns
permissions:
  contents: read                 # add id-token: write only if using OIDC

concurrency:
  group: production-deploy
  cancel-in-progress: false

jobs:
  deploy:
    environment: production      # requires API-configured reviewers + custom tag policy
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<FULL_COMMIT_SHA>
        with:
          fetch-depth: 0         # full history so origin/<default> exists

      - name: Verify tag commit is on the default branch
        run: |
          set -euo pipefail
          branch="${{ github.event.repository.default_branch }}"
          git merge-base --is-ancestor HEAD "origin/${branch}"

      - name: Verify tag commit came from a merged, approved pull request
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          sha="$(git rev-parse HEAD)"
          branch="${{ github.event.repository.default_branch }}"
          required=1             # replace with required_approving_review_count from the branch rules
          work="$(mktemp -d)"
          gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/commits/${sha}/pulls" > "${work}/prs.json"
          prs="$(jq -r --arg b "${branch}" '
            add? // . | map(select(.merged_at != null and .base.ref == $b)) | map(.number) | unique | .[]
          ' "${work}/prs.json")"
          test -n "${prs}"
          for pr in ${prs}; do
            gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/pulls/${pr}" > "${work}/pr.json"
            gh api --paginate --slurp "repos/${GITHUB_REPOSITORY}/pulls/${pr}/reviews" > "${work}/reviews.json"
            author="$(jq -r '.[0].user.login // empty' "${work}/pr.json")"
            approvals="$(jq -r --arg author "${author}" '
              add? // . | map(select(.state != "PENDING"))
              | sort_by(.submitted_at // "")
              | group_by(.user.login)
              | map(.[-1])
              | map(select(.state == "APPROVED" and .user.login != $author))
              | length
            ' "${work}/reviews.json")"
            if [ "${approvals}" -ge "${required}" ]; then
              echo "Commit ${sha} approved via PR #${pr} (${approvals} approval(s))."
              exit 0
            fi
          done
          echo "No merged PR with ${required} approval(s) found for commit ${sha}." >&2
          exit 1

      - name: Deploy
        run: ./deploy.sh production
```

Caveats for the proposed snippet:

- It is illustrative. Test it in a non-production repository/PR first. Replace `required=1` with the real branch-rule approval count and decide whether bot approvals count in your policy (the check excludes the PR author, not bots).
- `jq` is preinstalled on GitHub-hosted Ubuntu runners. `gh api --paginate --slurp` and `add? // .` flatten pages.
- The workflow file executes from the tagged commit, so this check can be removed by anyone who can create release tags at arbitrary commits. The tag ruleset and restricted bypass are the primary control; the workflow check is defense-in-depth.
- Branch name interpolation `${{ github.event.repository.default_branch }}` is a default-branch name from GitHub, not user input, but avoid putting untrusted event fields (`github.event.pull_request.*`, issue bodies, refs) into `run:` blocks. Use `env:` variables for anything event-derived.
- Keep `actions/checkout` and any third-party actions pinned to full commit SHAs in real deployments; update pins deliberately.
- If you deploy via `workflow_dispatch` instead of tag push, do not accept an arbitrary ref input without the same ancestry and review checks on the resolved commit.

## 5. Verification and rollback

After applying changes:

1. Re-run this skill (`node scripts/collect.mjs --repo OWNER/REPO --recent 10`) and confirm RT-01/RT-02/RT-03/RT-04, EN-01/EN-02, SEC-01/SEC-02, TAG-01, and the workflow findings are resolved.
2. Test negative cases in a sandbox repository or with a non-bypass account: direct push of a matching tag should be rejected by the ruleset; a tag outside the allowed policy should not deploy; a deployment should wait for a reviewer.
3. Check the organization/repository audit log for tag ruleset changes and deployment approvals; confirm the only bypass actor is the intended Release GitHub App ID.
4. Rotate any credential that was at repository/org scope or might have been reachable during the exposure window.
5. Rollback: restore saved environment/ruleset payloads from the `*-before.json` files; if a new ruleset was created, delete it by ID or disable it. Workflow changes revert through a reviewed pull request.
