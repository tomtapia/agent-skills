# Agent Skills

[![License: MITNC-1.0](https://img.shields.io/badge/license-MITNC--1.0-lightgrey)](LICENSE)
[![Format: Agent Skills](https://img.shields.io/badge/format-Agent%20Skills-2f81f7)](https://agentskills.io/specification)
[![Validated with skills-ref](https://img.shields.io/badge/validated%20with-skills--ref-16a34a)](https://github.com/agentskills/agentskills/tree/main/skills-ref)
[![Node.js 22+](https://img.shields.io/badge/Node.js-22%2B-339933)](https://nodejs.org/)

Portable, self-contained Agent Skills for AI agents that need tested tooling rather than one-off prompts. Every skill follows the [Agent Skills specification](https://agentskills.io/specification) and bundles the instructions, references, scripts, and tests needed to do its job reliably.

This repository is the source of truth for every skill published here. The catalog below grows as new skills are added.

## Skills

| Skill | Domain | What it does | Runtime |
|---|---|---|---|
| [`gh-release-tag-audit`](skills/gh-release-tag-audit/SKILL.md) | GitHub security | Read-only review of release-tag and deployment security: organization and repository tag rulesets, bypass actors, protected environments and deployment policies, scoped deploy secrets, workflow ancestry and review verification, and recent release-tag provenance. | `gh` + Node.js 22+ |

## Install a skill globally

Copy a skill folder into the shared global skills directory `~/.agents/skills/` so Agent Skills-compatible clients on the machine can discover it. Keep the folder name unchanged - it must match the `name` field in `SKILL.md`.

```sh
mkdir -p ~/.agents/skills/<skill-name>
cp -R "skills/<skill-name>/." "$HOME/.agents/skills/<skill-name>/"
```

PowerShell:

```powershell
New-Item -ItemType Directory -Force "$HOME\.agents\skills\<skill-name>" | Out-Null
Copy-Item -Path "skills\<skill-name>\*" -Destination "$HOME\.agents\skills\<skill-name>" -Recurse -Force
```

For example:

```sh
mkdir -p ~/.agents/skills/gh-release-tag-audit
cp -R skills/gh-release-tag-audit/. ~/.agents/skills/gh-release-tag-audit/
```

Each skill folder is self-contained (`SKILL.md`, references, scripts, and `LICENSE`). Clients that read from a different global skills directory can use the same folder. After pulling repository updates, repeat the copy to refresh the installed skill. Clients that support skill discovery activate a skill when a request matches its description.

## Example: `gh-release-tag-audit`

The current skill audits one repository with its organization context and turns GitHub API state into a structured security review:

```sh
gh auth status
cd skills/gh-release-tag-audit
node scripts/collect.mjs --repo OWNER/REPO --recent 10
```

The collector writes to a fresh directory and prints `OUT_DIR`:

- `evidence.json` - ruleset, environment, secret-scope (names only), workflow, and tag facts.
- `draft-report.md` - deterministic control matrix with evidence.
- `workflows/` and `tag-workflows/` - YAML sources for the agent's workflow review.

It is read-only by construction: every GitHub call is `gh api --method GET`, secret values are never requested or printed, and nothing is written to the target repository. The agent then reviews the workflow sources, resolves pending controls, and delivers an evidence-backed report in the user's language. Missing permissions become `NOT_VERIFIED`, never `PASS`.

## Why these skills

- **Standard and portable** - plain `SKILL.md` plus relative references, compatible with clients that implement the Agent Skills format.
- **Self-contained** - scripts, references, tests, and license travel with each skill folder.
- **Evidence over assumptions** - checks are explicit about gaps, permission limits, and inconclusive results.
- **Tested** - deterministic logic ships with unit tests, and skills are validated with the official reference validator.

## Repository layout

```text
skills/
└── <skill-name>/
    ├── SKILL.md          # Required: YAML frontmatter plus instructions
    ├── LICENSE           # Bundled copy of the repository license
    ├── references/       # Optional: detailed docs loaded on demand
    ├── scripts/          # Optional: executable helpers and tests
    └── assets/           # Optional: templates and static resources
```

Each `SKILL.md` declares its own environment needs in `compatibility`. The current skill requires:

- GitHub CLI (`gh`), tested with 2.106.1, authenticated via `gh auth login`. Basic reads use `repo` and `read:org`; organization rulesets, bypass actors, protected environments, and secrets often require admin or organization permissions.
- Node.js 22 or newer (tested with 25.9), with no npm dependencies.
- Network access to the GitHub API.

## Validate

Official reference validator from the Agent Skills project (requires `uv`):

```sh
uvx --from "git+https://github.com/agentskills/agentskills.git@main#subdirectory=skills-ref" skills-ref validate ./skills/gh-release-tag-audit
```

Skill tests and smoke checks:

```sh
cd skills/gh-release-tag-audit
node --test "scripts/test/*.test.mjs"
node scripts/collect.mjs --repo cli/cli --recent 2
```

## Add a skill

1. Create `skills/<skill-name>/SKILL.md` with a spec-compliant `name` matching the folder and a `description` covering what the skill does and when to use it.
2. Keep `SKILL.md` concise; move detailed material to `references/`, scripts to `scripts/`, and static files to `assets/`, using relative paths from the skill root.
3. Include a copy of [LICENSE](LICENSE) in the skill folder so installed copies remain self-contained.
4. Add tests for bundled scripts and validate the skill with `skills-ref`.
5. Add a row to the Skills table above.

## License

MIT + No Claude License (`MITNC-1.0`). See [LICENSE](LICENSE); every skill folder bundles the same license. License text source: [the-shop/mitnc](https://github.com/the-shop/mitnc). The license excludes Anthropic and Claude as defined in the license text; use this repository only for permitted clients and purposes.
