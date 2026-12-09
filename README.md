# MFH ai-agent application

Offline extraction candidate for #848, source `massimo/swarm-infra@83ce7d2565b10b67933dde08f7d01753e98c1b44`.
Application code, Dockerfile, requirements and tests are byte-identical to that baseline (1.2.27 behavior).
Publication, ownership cutover and release remain pending Human approval.

Read [AGENTS.md](AGENTS.md) first, then [source map](docs/source-contract.md),
[application contracts](docs/application-contracts.md) or [CI selection](docs/ci.md) as needed.
Optional [OKF knowledge](knowledge/index.md) remains draft; no automatic bulk loading.

Offline verification: `python3 -m unittest discover -s . -p 'test_*.py'`.
Run selector tests: `python3 -m unittest discover -s scripts/ci -p 'test_*.py'`.
Run common static checks: `python3 scripts/ci/check_package.py`.
No live/API/scheduler invocation is required for these checks.

Production Compose, image admission, deploy/rollback, credentials, iTop grants,
network/storage/backups and CMDB remain owned by swarm-infra. See
[infrastructure integration plan](http://192.168.3.4:3000/massimo/swarm-infra/src/commit/83ce7d2565b10b67933dde08f7d01753e98c1b44/stacks/ai-agent/docs/architecture-and-extraction.md).
