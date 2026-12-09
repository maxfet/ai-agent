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
