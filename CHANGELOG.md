# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Security
- `/setup` and Zero-YAML auto-enrol now only work in servers the host vouched for: those listed in `WATCH_SERVERS`, or, when it is unset, servers owned by the Discord application's owner or a member of its team (one who accepted the team invite). In YAML mode `/setup status` and `/setup test-alerts` only work in servers listed under `servers:`. Saved `/setup` rows for servers outside `WATCH_SERVERS` are ignored. If you host the watcher for a server you do not own, set `WATCH_SERVERS` to that server's ID.
- `/setup test-alerts` (command and status button) sends at most one batch of samples every 60 seconds.

### Fixed
- Audit-log catch-up with more than 500 entries after the stored cursor now reads all of them, oldest first, 500 at a time. It read the newest 500 and moved the cursor past the rest, so a bot added or removed in that gap was never reported.
- Audit-log catch-up no longer stops early when Discord sends entries with no action type. discord.py skips those but counts them toward the 500, so a page came back short, catch-up took it for the end of the log, and the next live entry moved the cursor past the unread rest. Catch-up also reads at most 10 pages (5,000 entries) per run and carries on at the next poll, with live entries kept from moving the cursor until it is done.
- An error while catching up one server's audit log no longer aborts the whole poll. It skipped catch-up for the servers after it and the heartbeat ping, so an external monitor would report the watcher down. That server now keeps its cursor and retries at the next poll while the other servers and the heartbeat carry on. The failure is logged once per outage as a warning with the server ID, the retries at debug, and the recovery as info.
- A live audit-log entry whose handling failed is now retried by catch-up at the next poll. Before, the next live entry saved the cursor past it, so it was never alerted.
- The first audit-log cursor for a server is now the ID of its newest audit-log entry (or the server's own ID when the log is empty) instead of a value built from the host clock. With the clock running ahead, that cursor sat past entries not yet written, and a catch-up before real time reached it skipped them.
- A live audit-log entry whose handling fails while catch-up is running for that server is no longer skipped. Catch-up passed it as in flight, saved the cursor after later entries and finished, so nothing read it again. The cursor now stays before a failed entry until a catch-up run has retried it.
- An audit-log entry that fails every time catch-up handles it no longer holds back every newer entry of that server. After 3 failed attempts the watcher sends one HIGH alert with the entry's ID and action type, moves past it, and carries on with the rest.
- On a server with no stored audit-log cursor (first start, or a newly added server), the 10-minute lookback is now measured from the first catch-up attempt and stays there until a cursor is saved. It was measured back from each retry, so when the first catch-up kept failing (Discord errors, a missing permission, an entry that failed) the window slid forward and a bot added shortly before the start was never reported. A side effect: a server that only gets View Audit Log some time after the watcher started is read back to 10 minutes before that start, not 10 minutes before the permission was granted.
- A live audit-log entry whose handling fails while a first catch-up is reading the ID for its first cursor is now retried at the next poll. That run ended as healthy and cleared the retry it had just been asked for, so the entry waited for the next reconnect, or was lost if the watcher restarted first.
- An audit-log entry that failed in catch-up and then failed again in its live handling during the next catch-up run is no longer dropped. That run passed it as in flight, took it for gone from Discord's log, and saved the cursor past it.
- An entry found by catch-up while an older live audit-log entry was still being handled no longer leaves the stored cursor behind, so it isn't alerted again as "found on catch-up" after a restart.
- A Zero-YAML duration such as `WATCH_OFFLINE_AFTER` made of non-ASCII digits (for example `²²²`) is now a configuration error (exit code 78) instead of a crash with a traceback.
- When the lookup of the Discord application's owner fails at startup and `WATCH_SERVERS` is unset, the watcher now retries it after each poll (first after 1 minute, then backing off to every 15 minutes) and auto-enrols the owner's servers once it succeeds. Before, one transient Discord or network error left those servers unwatched and `/setup` refused them until a restart. Until the lookup succeeds, `/setup` says the owner couldn't be verified yet and to try again, and no server is trusted because of the failure. The failure is logged once as a warning, the recovery as info.

### Added
- A server whose audit-log catch-up keeps failing is now visible. `/setup status` shows `Audit-log catch-up: ok`, or the number of servers where it is failing with each server's ID and the time of the first failure. Once a server's catch-up has failed for 10 minutes the watcher sends one MEDIUM alert with the server ID (it ignores `min_severity`), and one resolved alert when catch-up works again; nothing in between.
- Initial project scaffold, Apache-2.0 license, and hashed dependency lockfile.
