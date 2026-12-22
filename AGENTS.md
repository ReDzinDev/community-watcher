# community-watcher

Self-hosted Discord security watcher in Python 3.12 or newer (discord.py, SQLite). It alerts when a server's security bots are removed or go offline, when bots are added, and when unusual senders post in read-only channels.

## Read before changing code

- [REVIEW.md](REVIEW.md): what a diff must not do, the known traps, and the four checks to run before a commit.
- [SECURITY-POLICY.md](SECURITY-POLICY.md): the security rules the code keeps. Changing one of them is the maintainer's decision.
- [The design spec](docs/specs/2026-12-07-community-watcher-design.md): read the section for the part you change.
- [The verify skill](.claude/skills/verify/SKILL.md): how to prove a change works. Section 1 runs locally. Section 2 needs a live test server and is run with the maintainer.

## Working here

- Install the way CI does (`.github/workflows/ci.yml`): the three lock files with `--require-hashes`, then the package itself. The headers of `requirements.lock` and `requirements-dev.lock` have the command that regenerates them. `requirements-build.lock` is updated by hand.
- Pyright looks for `.venv` in the repo root. Where there is none, such as a git worktree, pass `--pythonpath` with the Python to use, as CI does.
- Use no real token, webhook or Discord server.
- End each commit message with a `Verified:` line: the commands you ran and their results.
- If a change touches anything under `escalate_on` in `.claude/playbook.json`, say so in the PR and leave the merge to the maintainer.
- Version numbers, tags and releases are the maintainer's.
