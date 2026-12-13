# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security
- `/setup` and Zero-YAML auto-enrol now only work in servers the host vouched for: those listed in `WATCH_SERVERS`, or, when it is unset, servers owned by the Discord application's owner or a member of its team. In YAML mode `/setup status` and `/setup test-alerts` only work in servers listed under `servers:`. Saved `/setup` rows for servers outside `WATCH_SERVERS` are ignored. If you host the watcher for a server you do not own, set `WATCH_SERVERS` to that server's ID.
- `/setup test-alerts` (command and status button) sends at most one batch of samples every 60 seconds.

### Fixed
- Audit-log catch-up with more than 500 entries after the stored cursor now reads the oldest 500, so the next catch-up continues from there. It read the newest 500 and moved the cursor past the rest, so a bot added or removed in that gap was never reported.
- An entry found by catch-up while an older live audit-log entry was still being handled no longer leaves the stored cursor behind, so it isn't alerted again as "found on catch-up" after a restart.
- A Zero-YAML duration such as `WATCH_OFFLINE_AFTER` made of non-ASCII digits (for example `²²²`) is now a configuration error (exit code 78) instead of a crash with a traceback.

### Added
- Initial project scaffold, Apache-2.0 license, and hashed dependency lockfile.
