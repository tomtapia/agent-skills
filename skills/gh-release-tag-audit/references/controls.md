# Control catalog

Statuses used across the audit:

| Status | Meaning |
|---|---|
| `PASS` | Positive evidence shows the control is satisfied. |
| `WARN` | The core protection exists, but a supporting safeguard is missing, bypass is broad, or verification needs follow-up. |
| `FAIL` | Evidence shows the control is missing or defeated. |
| `NOT_VERIFIED` | The control could not be evaluated (permissions, unavailable feature, missing section). Never treat as PASS. |
| `AGENT_REVIEW` | Draft placeholder for a control that requires reading workflow sources. Must be replaced before the final verdict. |

Final verdict precedence: any `FAIL` -> **FAIL**; else any `NOT_VERIFIED` or unresolved `AGENT_REVIEW` -> **INCOMPLETE**; else any `WARN` -> **WARN**; else **PASS**.

Severity: **High** means the gap directly enables release-tag or deploy poisoning; **Medium** is a defense-in-depth or credential-hygiene gap.

"Coverage refs" for release tags are the effective tag-pattern refs (for example `refs/tags/release/*`) plus the concrete refs of every inspected recent tag. A ruleset covers a ref when it is `target: tag`, `enforcement: active`, applicable to the repository, its `conditions.ref_name.include` matches the ref, and `exclude` does not. `~ALL` matches all refs of the target. Organization rulesets requiring custom repository properties cannot be matched by this audit and are reported as unknown applicability.

## Release tag rulesets

### RT-01 - Organization-wide release tag ruleset covers release tags (High)

The organization provides an active tag ruleset covering this repository and every release tag pattern/ref.

- `PASS`: every coverage ref is covered by at least one active, applicable ruleset whose `source_type` is `Organization` (or `Enterprise`).
- `WARN`: all coverage refs are covered only by repository-level tag rulesets, or the repository is user-owned (organization rulesets are not applicable) and repository-level tag rulesets cover every ref.
- `FAIL`: any coverage ref has no active applicable tag ruleset.
- `NOT_VERIFIED`: repository rulesets could not be read.
- Evidence: ruleset names, IDs, level, matched refs, effective pattern source (`--tag-pattern`, derived, or default).
- Nuance: branch rulesets and legacy branch protection do not restrict tags. Classic tag protection rules are deprecated; tag rulesets are required.

### RT-02 - Release tag creation is restricted by covering rulesets (High)

- `PASS`: every coverage ref is covered by at least one active tag ruleset that contains the `creation` rule.
- `FAIL`: any coverage ref has covering rulesets but none has `creation`, or has no covering ruleset.
- `NOT_VERIFIED`: rules could not be read for a covering ruleset.
- Evidence: uncovered refs or covering rulesets lacking `creation`.

### RT-03 - Release tags are protected against update and deletion (Medium)

- `PASS`: for every coverage ref, the union of covering active tag rulesets contains `update`, `deletion`, and `non_fast_forward`.
- `WARN`: `update` or `deletion` is missing for any coverage ref (or no covering ruleset exists), or only `non_fast_forward` is missing.
- `NOT_VERIFIED`: rules could not be read for a covering ruleset and no definitive gap was found.
- Evidence: the missing rules per ref.

### RT-04 - Tag ruleset bypass actors are limited to release automation (High)

Evaluated on every active, applicable tag ruleset covering at least one release ref.

For each bypass actor:

- `actor_type` must be `Integration` (a GitHub App). `actor_id` is the GitHub App ID.
- If `--allow-bypass` entries were provided, each integration must match `Integration:APP_ID` (or the generic `Integration` entry). Numeric inputs are normalized to `Integration:APP_ID`.
- `bypass_mode` must be `always` (default). `exempt` is silent and unacceptable; `pull_request` is not valid for tag rulesets.
- Any of `OrganizationAdmin`, `RepositoryRole`, `Team`, `User`, or `DeployKey` is a failure: these are broad or human bypasses, not release automation.

Statuses:

- `PASS`: bypass actors are visible, contain at least one allowed `Integration`, and no violations exist.
- `WARN`: bypass actors are visible and empty on every covering ruleset (no actor can bypass except ruleset administrators; if release automation must create tags, add its GitHub App explicitly).
- `FAIL`: any non-automation actor, disallowed integration when an allowlist is set, or non-`always` bypass mode; or no covering tag ruleset exists at all.
- `NOT_VERIFIED`: `bypass_actors` is omitted for any relevant ruleset. The REST API only returns `bypass_actors` to callers with write access to the ruleset (repo/org admin); no retry with the same token helps.
- If no `--allow-bypass` list was supplied, `PASS` means "all bypass actors are GitHub App integrations"; the report must tell the user to confirm those app IDs are the intended release automation.

## Default-branch review requirement

### BR-01 - Default branch requires approved pull requests with stale review dismissal (High)

Facts come from `GET /repos/{owner}/{repo}/rules/branches/{branch}` (aggregate active rules) and the legacy branch protection endpoint. Ruleset and legacy requirements are combined using the stricter value (maximum required approvals; dismissal and last-push-approval are logical ORs).

- `FAIL`: no pull request requirement on the default branch; `required_approving_review_count` is 0; or `dismiss_stale_reviews_on_push` is off. Without these, a commit on the default branch does not prove it was reviewed.
- `WARN`: approvals are required and stale reviews dismissed, but `require_last_push_approval` is off (an unreviewed push can reuse an earlier approval), or a non-Integration (human/admin/team/role) bypass actor can bypass active branch rulesets covering the default branch.
- `PASS`: at least one approval required, stale reviews dismissed, last-push approval required where visible, and no broad branch-ruleset bypass was found.
- `NOT_VERIFIED`: neither aggregate branch rules nor legacy protection could be read. If branch rules are readable and show no pull request rule, that is `FAIL`, not `NOT_VERIFIED`.
- Notes: legacy-only protection still counts as a review requirement but should be migrated to rulesets. Hidden branch ruleset bypass actors are noted; do not fail solely because the token cannot see them, but do not claim bypass is verified either.

## Deployment environments

The collector and evaluator use environment references detected by the workflow heuristic. During source review, confirm the real job-to-environment mapping and override EN-01/EN-02 if needed.

### EN-01 - Deployment environments require reviewer approval (High)

For every environment referenced by a deployment job:

- `FAIL`: the environment does not exist, has no `required_reviewers` protection rule, or has zero reviewers.
- `WARN`: required reviewers exist, but `prevent_self_review` is false or `can_admins_bypass` is true for the environment.
- `PASS`: required reviewers exist with `prevent_self_review: true` and admins cannot bypass, for every referenced environment.
- `NOT_VERIFIED`: environments API unreadable, or feature unavailable on the repository plan.
- `AGENT_REVIEW`: no environment references were detected by the heuristic. Resolve in workflow review: if deployment jobs omit `environment:`, mark EN-01 `FAIL`; if there are no deployment jobs at all, mark it `PASS` with a "not applicable" note.

### EN-02 - Environment deployment policy restricts refs to release tags (High)

- `FAIL`: `deployment_branch_policy` is `null` (all branches and tags deploy), or custom tag policies include a wildcard-only pattern such as `*`, `**`, or `*/*` (evaluated with path-aware wildcard semantics).
- `WARN`: policy allows only protected branches (tags are not branches, so either tag deploys are blocked or the policy does not cover them), custom policies have no tag policy, or tag policies match none of the inspected release tags.
- `PASS`: custom tag policies exist, none is broad, and they match at least one inspected release tag (or no release tags were available for matching).
- `NOT_VERIFIED`: deployment policies could not be read.
- Evidence: policy names and types (`branch` / `tag`). Note that branch policies do not restrict tags.

## Deployment workflows (source review)

### WF-01 - Deployment workflow verifies the tag commit is on the default branch (High)

Every deployment path that can deploy a tag ref must verify that the built/deployed commit is reachable from the default branch, before secrets or deployment steps, and fail closed.

- `PASS`: explicit ancestry verification (for example full-history checkout + `git merge-base --is-ancestor <commit> origin/<default>`, or a compare API check that accepts only "behind"/"identical" or `ahead_by == 0`), with no fail-open markers, and independent of untrusted inputs.
- `FAIL`: a tag-triggered (or tag-deploying) path reaches deploy/secret steps without ancestry verification; verification is disabled (`|| true`, `continue-on-error: true`, overridden by `if: always()`/`failure()`); verification runs after checkout/deploy of different commits; or partial/shallow history makes the check unreliable (for example no full-history fetch and no API fallback).
- `WARN`: verification exists but covers only some jobs/paths, or depends on a non-default branch name / non-obvious reusable workflow.
- `NOT_VERIFIED`: workflow source or required API facts could not be read.
- Caveat: the workflow file executes from the tagged commit. This control is only meaningful together with RT-01/RT-02/RT-04; if arbitrary tag creation is possible (or bypass is broad), an attacker can modify the workflow and delete the check.

### WF-02 - Deployment workflow verifies reviewed or approved provenance (High)

- `PASS` (explicit): the deploy path checks that the commit came from a merged pull request with at least the required approvals (excluding the PR author; latest review state per reviewer), or an equivalent trusted attestation/provenance source; fail closed.
- `PASS` (transitive): WF-01 `PASS` plus BR-01 `PASS` plus RT-01/RT-02/RT-04 `PASS` (tag creation restricted to approved automation, no broad bypass) and no broad branch-review bypass, so every commit reachable from the default branch is reviewed. State clearly that the guarantee is transitive.
- `WARN`: ancestry is verified and branch review is required, but one transitive assumption is weak (BR-01 `WARN`, hidden branch bypass actors, missing last-push approval, or rule recently introduced after older tags).
- `FAIL`: neither ancestry nor review provenance is verified before deploying from a tag; or a deployment path can ship an unreviewed commit reachable from an unprotected ref.
- `NOT_VERIFIED`: workflow source or PR/review data could not be read.
- Required approvals: use the default-branch rule count, minimum 1. Note the difference between "has an approval" and "approved after the last push": when last-push approval is enforced by branch rules, the transitive path is stronger.

### WF-03 - Workflow files at release tags come from reviewed commits (Medium)

- `PASS`: for every inspected tag, the commit resolves to a reviewed commit on the default branch (TAG-01 `PASS`). Drift between an older tag's workflow files and the current default branch is expected and acceptable in this case.
- `FAIL`: any inspected tag points to a commit that fails TAG-01 provenance (not on the default branch or without a sufficiently approved merged PR), so the workflow files at that tag are not from reviewed default-branch history.
- `NOT_VERIFIED`: TAG-01 is `NOT_VERIFIED`, tag workflow directories could not be listed, or no tag inspection was possible.
- Evidence: drift lists (`added`/`changed`/`removed`) and saved snapshots under `tag-workflows/` for the agent to inspect.

### SEC-03 - Deployment workflows are hardened against poisoning and injection (Medium)

Agent-judged review of deployment workflow sources and trusted reusable workflows they call.

- `FAIL`: a realistic path lets an attacker-controlled change reach secrets or write-scoped tokens, for example a privileged trigger (`pull_request_target`, `workflow_run`, `issue_comment`) that checks out untrusted code with secrets available; direct expression injection from `github.event.*`, PR titles/branches, or issue bodies into `run:`/`script:` in a privileged workflow; `permissions: write-all`; or secrets inherited into an untrusted/third-party reusable workflow (`secrets: inherit` to a non-trusted target).
- `WARN`: hardening gaps without a demonstrated direct exploit: third-party or first-party actions pinned to floating tags instead of full commit SHAs in secret-bearing jobs, broad write permissions, no least-privilege `permissions:` block (when repo default is unknown), unsigned/unverified builds, checkout of PR head in privileged workflows with mitigations, or unpinned container images.
- `PASS`: least-privilege permissions, actions pinned to full commit SHAs in privileged paths, no untrusted interpolation in scripts, no privileged untrusted checkouts with secrets, and no `secrets: inherit` to untrusted workflows.
- `NOT_VERIFIED`: deployment workflows could not be inspected.

## Secrets

Secret classification is a name-based heuristic and must be confirmed against workflow references. "Deploy-related" covers deploy, production/release/staging, cloud, cluster, registry, database, SMTP, signing, artifact/package publishing, and similar credential names. "Long-lived cloud" covers names such as `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AZURE_CLIENT_SECRET`, `AZURE_CREDENTIALS`, `GOOGLE_APPLICATION_CREDENTIALS`, `GCP_SA_KEY`, `KUBECONFIG`, SSH private keys, and common platform tokens.

### SEC-01 - Deployment secrets are scoped to protected environments (High)

- `FAIL`: a deploy-related secret is available at repository scope; an organization secret is accessible to this repository (`all`, `private` on a private repo, or `selected` including this repo); or a deploy-related environment secret sits in an environment without required reviewers.
- `WARN`: not used by the deterministic evaluator; agent may downgrade to WARN only if the secret is provably unused by every workflow that can be triggered by a tag or untrusted ref (report the reasoning).
- `PASS`: inventory is readable, no deploy-related secret exists at repository or accessible organization scope, and all deploy-related environment secrets are in environments with required reviewers. The agent must still confirm deployment jobs reference those environments and do not fall back to repository-scoped secrets.
- `NOT_VERIFIED`: repository, organization, or environment secret inventories or environment protection data could not be read, or an organization secret's selected repositories could not be listed. An org secret the repo is not selected for does not count.

### SEC-02 - CI/CD avoids long-lived cloud credentials (Medium)

- `WARN`: any accessible long-lived cloud credential name exists at repo, org, or environment scope.
- `PASS`: no such names were detected and all inventories were readable; confirm OIDC/role assumption usage in the workflow review.
- `NOT_VERIFIED`: secret inventory incomplete.
- Recommended pattern: `permissions: id-token: write` plus cloud OIDC role assumption, with the cloud trust policy scoped to the repository and `environment:production`.

## Recent release tags

### TAG-01 - Recent release tags point to reviewed commits on the default branch (High)

Inspected tags: release tag names first, then repository tags matching effective patterns, up to `--recent` (default 10). Annotated tags are peeled to their commit.

For each tag:

- The commit must be on the default branch: compare `default...sha` reports `behind` or `identical` (or `ahead_by == 0`). `ahead` or `diverged` fails.
- There must be at least one merged pull request associated with the commit targeting the default branch (`GET /commits/{sha}/pulls`).
- At least one merged PR must have at least `max(1, required_approving_review_count)` approvals. Approvals are distinct non-author reviewers whose latest non-pending review state is `APPROVED`.
- `PASS`: all inspected tags satisfy all three conditions.
- `FAIL`: any tag is off the default branch, has no merged PR targeting it, or lacks sufficient approvals.
- `NOT_VERIFIED`: tag inspection disabled (`--recent 0`), both tags/releases APIs unreadable, or compare/PR/review data unreadable for a tag while no definitive failure exists.
- No inspected tags and readable APIs -> `PASS` ("no release tags matched").
- Limitations: current branch rules are applied to all inspected tags. If the review requirement was introduced recently, note that older tags may predate it; a failure still reflects that the tag does not prove current review provenance.
