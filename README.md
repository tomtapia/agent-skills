# Agent Skills by tomtapia

A public collection of [Agent Skills](https://agentskills.io/) by [tomtapia](https://github.com/tomtapia): reusable capabilities for AI agents that follow the open [Agent Skills specification](https://agentskills.io/specification).

This repository is the source of truth for every skill published under this account. The catalog below grows as new skills are added; each skill lives in its own folder under [`skills/`](skills/).

## Skills

| Skill | What it does |
|---|---|
| [`gh-release-tag-audit`](skills/gh-release-tag-audit/SKILL.md) | Read-only security review of GitHub release tags and deployments using the GitHub CLI (`gh`): organization and repository tag rulesets, bypass actors, protected environments, scoped deploy secrets, deployment ref policies, workflow ancestry and review checks, and recent release-tag provenance. |

More skills are listed here as they are published.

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

Each skill follows the [Agent Skills specification](https://agentskills.io/specification):

- `name` is lowercase, uses only letters, numbers, and hyphens, matches its folder name, and is at most 64 characters.
- `description` states what the skill does and when to use it (up to 1024 characters).
- Optional `license`, `compatibility`, `metadata`, and `allowed-tools` fields are used where relevant.
- `SKILL.md` stays concise; detailed material lives in `references/`.

## Install globally

Any Agent Skills-compatible client that scans the shared global directory `~/.agents/skills/` can use every skill in this repository. Copy the skill folder there without renaming it:

```sh
mkdir -p ~/.agents/skills/<skill-name>
cp -R "skills/<skill-name>/." "$HOME/.agents/skills/<skill-name>/"
```

PowerShell equivalent:

```powershell
New-Item -ItemType Directory -Force "$HOME\.agents\skills\<skill-name>" | Out-Null
Copy-Item -Path "skills\<skill-name>\*" -Destination "$HOME\.agents\skills\<skill-name>" -Recurse -Force
```

Example for the current skill:

```sh
mkdir -p ~/.agents/skills/gh-release-tag-audit
cp -R skills/gh-release-tag-audit/. ~/.agents/skills/gh-release-tag-audit/
```

Each skill folder is self-contained (`SKILL.md`, references, scripts, and `LICENSE`). If a client reads skills from a different global directory, copy the same folder into that directory. Clients that support skill discovery load a skill when the request matches its description; explicit invocation syntax varies by client. After pulling updates to this repository, repeat the copy to refresh the global install.

## Validate

Official reference validator from the Agent Skills project (requires `uv`):

```sh
uvx --from "git+https://github.com/agentskills/agentskills.git@main#subdirectory=skills-ref" skills-ref validate ./skills/gh-release-tag-audit
```

Skill-specific tests and usage live in each skill folder. For `gh-release-tag-audit`:

```sh
cd skills/gh-release-tag-audit
node --test "scripts/test/*.test.mjs"
node scripts/collect.mjs --repo cli/cli --recent 2   # read-only smoke test
```

The smoke test prints `OUT_DIR`, which contains `evidence.json`, `draft-report.md`, and downloaded workflow files. The collector only issues GitHub API `GET` requests and never modifies GitHub or reads secret values.

## Requirements

Requirements differ per skill; each `SKILL.md` declares them in its `compatibility` field. The current skill, `gh-release-tag-audit`, requires:

- GitHub CLI (`gh`), tested with 2.106.1 (`gh api --paginate --slurp`), with an authenticated session. `repo` and `read:org` cover basic reading; organization rulesets, bypass actors, protected environments, and secrets often require admin or organization permissions.
- Node.js 22 or newer (tested with 25.9), with no npm dependencies.
- Network access to the GitHub API.

Missing permissions are reported as `NOT_VERIFIED`, never as `PASS`. Secret values are never requested, read, or printed.

## Adding a skill

1. Create `skills/<skill-name>/SKILL.md` with a spec-compliant `name` matching the folder and a `description` covering what the skill does and when to use it.
2. Keep `SKILL.md` focused; move detailed material to `references/`, scripts to `scripts/`, and static files to `assets/`, using relative paths from the skill root.
3. Include a copy of [LICENSE](LICENSE) in the skill folder so installed copies remain self-contained.
4. Add tests for bundled scripts and validate the new skill with the reference validator.
5. Add the skill to the catalog table at the top of this README.

## License

MIT + No Claude License (`MITNC-1.0`). See [LICENSE](LICENSE); every skill folder bundles the same license. License text source: [the-shop/mitnc](https://github.com/the-shop/mitnc). The license excludes Anthropic and Claude as defined in the license text; use this repository only for permitted clients and purposes.
