# Final report template

Write the final report in the user's language. Keep statuses (`PASS`, `WARN`, `FAIL`, `NOT_VERIFIED`), control IDs, repository names, ruleset names, tag names, and file paths verbatim. Base every statement on `evidence.json` or a cited workflow line.

## Status legend

| Status | Meaning |
|---|---|
| `PASS` | Positive evidence that the control is satisfied |
| `WARN` | Core protection exists; supporting safeguard missing, bypass broad, or follow-up needed |
| `FAIL` | Control missing or defeated |
| `NOT_VERIFIED` | Could not be evaluated (permissions, plan limits, unavailable data); not a pass |
| `AGENT_REVIEW` | Allowed only in the draft; replace before delivering the final report |

Final verdict precedence: any `FAIL` -> **FAIL**; else any `NOT_VERIFIED` -> **INCOMPLETE**; else any `WARN` -> **WARN**; else **PASS**.

## Required structure

```markdown
# Release tag and deployment security review - <owner>/<repo>

**Final verdict: <PASS | WARN | FAIL | INCOMPLETE>**
<1-3 sentence rationale naming the most important gaps or the reason the setup holds.>

## Scope and evidence

- Repository / organization / default branch / visibility
- Release tag patterns and how they were chosen (`--tag-pattern`, derived, or default)
- Number of recent release tags inspected
- Bypass allowlist used (or "not provided" and what that means for RT-04)
- When the audit ran, tool/API version, and the evidence directory (`evidence.json`, `workflows/`, `tag-workflows/`)
- What was out of scope (full org hardening, secret values, endpoint/SSH investigation, cloud IAM policies)

## Control matrix

| ID | Control | Severity | Status | Summary (one line) |
|---|---|---|---|---|
| RT-01 | ... | High | ... | ... |
| ... all 14 controls, in ID order ... |

## Findings

### <ID> - <STATUS> - <Control title>   (one subsection per non-PASS finding; add any PASS worth explaining)

- **Why it matters:** one or two sentences linking the gap to release-tag or deploy poisoning.
- **Evidence:**
  - API facts with identifiers (ruleset id/name/level, environment name, policy name, secret name and scope, tag and commit).
  - Workflow claims with `path:line` and a short quote.
- **Remediation:** concrete proposed change; link to the remediation section/file. Do not say it was applied.
- **Verification after fix:** what the re-run should show.

(For PASS controls, a compact evidence bullet in the matrix or a shared "What holds" subsection is enough.)

## 1Password-style incident lens

Briefly answer: if a stolen token could push branches/tags and edit workflows today, which controls stop a release-style tag from shipping an unreviewed commit? Mention:
- tag ruleset creation restriction and bypass scope (RT-01/02/04),
- whether the deploy workflow's checks can be bypassed by changing the workflow on the tagged commit,
- environment reviewers and tag policy (EN-01/02),
- secret scope (SEC-01/02),
- existing tags that would already be exposed (TAG-01/WF-03).

## Inspected release tags

| Tag | Commit | Peeled annotated | On default branch | Merged PR / approvals | Workflow drift | TAG-01 | WF-03 |
|---|---|---|---|---|---|---|---|

Include failing reasons for any tag that did not pass. Note that drift on older reviewed tags is expected.

## Ruleset inventory

| Name | ID | Level | Target | Enforcement | Applicable | Rules | Bypass actors |
|---|---|---|---|---|---|---|---|

State explicitly when `bypass_actors` was hidden by permissions.

## Default-branch review requirements

Summarize BR-01: sources (rulesets / legacy), required approvals, stale-review dismissal, last-push approval, bypass observations.

## Deployment environments and secrets

- Environment table: name, required reviewers (count), prevent self-review, admins can bypass, deployment policy, custom tag/branch policies. Note which environments each deployment job actually uses (from workflow review).
- Secrets inventory: names and scope only (repository, organization visibility/accessibility, environment). Never values.
- Explicitly confirm which secret names are referenced by deployment jobs and whether their scope matches the protected environment.

## Workflow review

For each workflow that can deploy or consume deploy secrets:
- Path and trigger(s); job(s) and environment(s).
- `WF-01`: ancestry check implementation and line reference, or the gap.
- `WF-02`: explicit approval check / transitive guarantee, or the gap.
- `SEC-03`: hardening observations (permissions, action pinning, untrusted inputs, privileged triggers, OIDC).
- `WF-03` / tag snapshots: only if drift or failing tags exist.

Also list the non-deploy workflows that matter to the attack path (for example privileged `pull_request_target` workflows).

## Remediation plan

Prioritized proposals, highest risk first. For each: control IDs, exact GitHub setting or workflow change, suggested owner (org admin / repo admin / release engineering), and validation step. Include the ready-to-edit payloads/commands from `remediation.md` when the user asked for a fix plan. Do not claim changes were made.

## Limitations

- Permission gaps (`NOT_VERIFIED` items) and the missing access that would resolve each.
- Plan restrictions (for example protected environments on private repositories).
- Heuristics: secret classification by name, workflow environment detection, and the review count applied to older tags.
- Rulesets affect future ref operations; existing tags are covered by TAG-01 only.
- Anything not inspected (other repositories, other organizations, cloud-side IAM trust policies, secret values).
```

## Writing rules

- Lead with the verdict and the highest-impact gap. Do not bury a High `FAIL` under tables.
- Never report a control as `PASS` without evidence. `AGENT_REVIEW` must not appear in the delivered report.
- Keep secret values and token-shaped strings out of the report; secret names are fine if necessary for remediation.
- Cite workflow evidence as `path:line`; avoid pasting large YAML blocks (quote at most a few decisive lines).
- If the user asked only for a verdict, deliver a short summary first, then include the matrix and details below or offer them as a file.
- If the user asked to save the report, write it to the requested path, otherwise `./release-tag-audit-<owner>-<repo>.md`. Include the evidence directory path so the user can inspect raw facts.
