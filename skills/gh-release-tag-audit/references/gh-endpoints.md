# GitHub endpoints and permissions

The collector (`scripts/collect.mjs`) calls only these REST endpoints, always via `gh api --method GET` with headers `Accept: application/vnd.github+json` and `X-GitHub-Api-Version: 2026-03-10`. Paginated endpoints use `gh api --paginate --slurp` and are flattened by the collector. No GraphQL, no mutations, no secret values.

## Endpoint map

| Purpose | Endpoint (`GET`) | Collector section |
|---|---|---|
| Repository metadata | `/repos/{owner}/{repo}` | `repo` |
| Repository rulesets incl. parents | `/repos/{owner}/{repo}/rulesets?includes_parents=true&per_page=100` | `rulesets.repoList` |
| Organization rulesets | `/orgs/{org}/rulesets?per_page=100` | `rulesets.orgList` |
| Ruleset detail | `/orgs/{org}/rulesets/{id}` or `/repos/{owner}/{repo}/rulesets/{id}?includes_parents=true` | `rulesets.all` |
| Active rules aggregated on default branch | `/repos/{owner}/{repo}/rules/branches/{branch}?per_page=100` | `branch.rules` |
| Legacy branch protection | `/repos/{owner}/{repo}/branches/{branch}/protection` | `branch.legacyProtection` |
| Environments | `/repos/{owner}/{repo}/environments?per_page=100` | `environments` |
| Custom deployment policies | `/repos/{owner}/{repo}/environments/{environment}/deployment-branch-policies?per_page=100` | `environments[].policies` |
| Environment secrets (names only) | `/repos/{owner}/{repo}/environments/{environment}/secrets?per_page=100` | `environments[].secrets` |
| Repository secrets (names only) | `/repos/{owner}/{repo}/actions/secrets?per_page=100` | `secrets.repo` |
| Organization secrets (names, visibility) | `/orgs/{org}/actions/secrets?per_page=100` | `secrets.org` |
| Selected repos for an org secret | `/orgs/{org}/actions/secrets/{name}/repositories?per_page=100` | `secrets.org[].accessibleToRepo` |
| Workflows directory on default branch | `/repos/{owner}/{repo}/contents/.github/workflows?ref={branch}` | `workflows` |
| Workflow file content | `/repos/{owner}/{repo}/contents/{path}?ref={branch}` (base64 JSON) | `workflows[].localPath` |
| Workflows directory at tag commit | `/repos/{owner}/{repo}/contents/.github/workflows?ref={sha}` | `tags.items[].drift` |
| Releases | `/repos/{owner}/{repo}/releases?per_page=100` (first page) | `tags.releases` |
| Tags | `/repos/{owner}/{repo}/tags?per_page=100` (first page) | `tags.tags` |
| Tag ref / annotated tag peel | `/repos/{owner}/{repo}/git/ref/tags/{tag}` then `/repos/{owner}/{repo}/git/tags/{sha}` | `tags.items[].sha` |
| Commit details | `/repos/{owner}/{repo}/commits/{sha}` | `tags.items[].commit` |
| Commit ancestry vs default branch | `/repos/{owner}/{repo}/compare/{default}...{sha}?per_page=1` | `tags.items[].compare` |
| PRs associated with commit | `/repos/{owner}/{repo}/commits/{sha}/pulls?per_page=100` | `tags.items[].pulls` |
| PR reviews | `/repos/{owner}/{repo}/pulls/{number}/reviews?per_page=100` | `tags.items[].pulls.items[].reviews` |

`compare` accepts statuses `behind` / `identical` (commit is an ancestor of the default branch) or `ahead` / `diverged` (not on it). `per_page=1` is used because only `status`, `ahead_by`, and `behind_by` are needed and a full diff can be huge.

## Access needed for full results

Classic `gh auth login` tokens typically have `repo` and `read:org`. Fine-grained tokens need equivalent read access. Some data is only returned to admins; the audit must mark those sections `NOT_VERIFIED` rather than guess.

| Data | Typical requirement | If missing |
|---|---|---|
| Repo, rulesets that apply to repo, active branch rules, environments, workflow files, releases, tags, commits, compare, PRs, reviews | Read access (`repo` scope for private repos) | Endpoint error; section becomes `NOT_VERIFIED` or `FAIL` only when absence is provable |
| Org rulesets list/detail | Organization owner, or `admin:org` scope; fine-grained org "Administration" read | `rulesets.orgList` error; rulesets applying to the repo still come from `rulesets?includes_parents=true` |
| `bypass_actors` on a ruleset | Write access to that ruleset (repository admin for repo rulesets; org owner for org rulesets) | Field absent; RT-04 becomes `NOT_VERIFIED` (not PASS, not FAIL) |
| Repo secret names | Repo admin or fine-grained "Secrets: read" / Actions secrets read as required by the API message | `secrets.repo` error; SEC-01/SEC-02 `NOT_VERIFIED` |
| Org secret names/visibility, selected repositories | Org admin and `admin:org` | `secrets.org` error; SEC-01/SEC-02 `NOT_VERIFIED` |
| Environment secret names | Repo collaborator/admin with secrets read access | `environments[].secrets` error; SEC-01/SEC-02 `NOT_VERIFIED` |
| Protected environments (required reviewers, deployment policies) | Repo read; some protection features on private repositories depend on the GitHub plan | No protection rules in API response -> EN-01 `FAIL` with a note about plan availability when applicable |

If the token lacks scopes, the user can grant classic scopes themselves (interactive browser flow; never run this automatically):

```sh
gh auth refresh -h github.com -s admin:org
```

Never ask the user to paste a token into chat, and never run `gh auth refresh` or `gh auth login` on your own initiative.

## Error classification

`gh` stderr is classified into:

- `forbidden` (401/403): missing permission or scope -> section `NOT_VERIFIED`.
- `not_found` (404): for `/branches/{branch}/protection`, this means "no legacy protection configured" (a valid fact). For `/contents/.github/workflows`, it means no workflows directory at that ref (valid). For repository, ruleset detail, or org APIs it is an unavailable section.
- `rate_limit`: GitHub rate limit reached -> report and retry later; the collector does not retry automatically.
- `unauthenticated`, `gh_not_found`, `timeout`, `error`: fatal for repository lookup; per-section `NOT_VERIFIED` otherwise.
- Errors are sanitized before printing; token-shaped strings are replaced with `[redacted-token]`.

## Manual spot checks

Use these only for read-only verification after reviewing evidence; they are equivalent to what the collector already did.

```sh
# Auth and scopes visible to gh
gh auth status

# Rulesets: list and view (view supports org rulesets)
gh ruleset list --repo OWNER/REPO --parents
gh ruleset view RULESET_ID --repo OWNER/REPO
gh ruleset list --org ORG
gh ruleset view RULESET_ID --org ORG
# Note: `gh ruleset check` only evaluates branch rules; it does not evaluate tag rules.

# Branch review rules and legacy protection
gh api --method GET "repos/OWNER/REPO/rules/branches/main?per_page=100"
gh api --method GET "repos/OWNER/REPO/branches/main/protection"

# Environments and deployment policies (names only; no secret values)
gh api --method GET "repos/OWNER/REPO/environments?per_page=100"
gh api --method GET "repos/OWNER/REPO/environments/production/deployment-branch-policies?per_page=100"

# Secret names only (scope check)
gh secret list --repo OWNER/REPO
gh secret list --org ORG
gh secret list --env production --repo OWNER/REPO
```

Use `--paginate` when running raw `gh api` manually on list endpoints; the collector already does. Quote branch/environment/tag names containing `/` as shown in the collector (it URL-encodes path and query values). `gh api` examples for changes live in `remediation.md`; they are mutations and must not be run as part of an audit.
