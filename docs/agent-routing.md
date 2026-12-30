# Progressive agent routing

[AGENTS](../AGENTS.md) → issue/scope/baseline → [source contract](source-contract.md)
→ one relevant app dependency/test group. For changes, use the existing
swarm-infra `.github/skills/pre-change-context-audit/SKILL.md`, then delegated
implementation/tests and `.github/skills/gitea-pr-lifecycle/SKILL.md`.
For concepts covered by [knowledge index](../knowledge/index.md), also use
`.github/skills/okf-semantic-maintenance/SKILL.md`; no automatic concept crawl.
These Skills have one owner in swarm-infra, not app copies. Read them at the
approved infra revision recorded in AGENTS, from the existing local infra clone
or pinned Gitea source. Relative paths in those Skills resolve inside swarm-infra;
use this app source map for implementation, not their legacy stack paths.

[CI](ci.md) covers app checks only. Infra deploy changes require the corresponding
infra workspace/stack context and controlled workflow in a separate authorized WP.
No editor configuration grants permissions or activates shared hooks.

## Shared worker delivery (#886 proposal)

The shared versioned worker transport lives in `massimo/swarm-infra`; do not
copy its policy or credentials into this repository. The #886 proposal separates
local commit from explicit `mfh-deliver` in the installed shared snapshot, with
binding `massimo/ai-agent`, worker REST/SSH checks, exact HEAD and pre-push
fast-forward guard. It is **not active** until both PRs are reviewed/merged and
Human authorizes coordinated activation. Before then inspect the effective
`core.hooksPath`: the installed legacy hook can still auto-publish on commit.
After activation, run `bash "$(git rev-parse --git-path hooks)/mfh-deliver"` in
the assigned feature worktree. A lock coordinates only cooperating local
worktrees; uncertain pushes/PR creation require read-back before retry. No
supervisor fallback, force push, self-approval or merge. Activation and rollback
are governed by the versioned infrastructure plan `docs/runbooks/delivery-explicit-886.md`.

The shared #886 snapshot includes a targeted obsolete-run helper. It never makes a denied or uncertain cancellation a reason to recreate a PR or repeat delivery. Its activation, rollback and the live acceptance of writer races and cancellation permissions are governed by the infrastructure runbook.
