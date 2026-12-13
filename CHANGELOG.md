# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security
- `/setup` and Zero-YAML auto-enrol now only work in servers the host vouched for: those listed in `WATCH_SERVERS`, or, when it is unset, servers owned by the Discord application's owner or a member of its team. In YAML mode `/setup status` and `/setup test-alerts` only work in servers listed under `servers:`. Saved `/setup` rows for servers outside `WATCH_SERVERS` are ignored. If you host the watcher for a server you do not own, set `WATCH_SERVERS` to that server's ID.
- `/setup test-alerts` (command and status button) sends at most one batch of samples every 60 seconds.

### Added
- Initial project scaffold, Apache-2.0 license, and hashed dependency lockfile.
