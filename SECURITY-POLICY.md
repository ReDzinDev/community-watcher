# Security Policy

This document records the security policy enforced by `community-watcher`, derived from Section 10 of [the design spec](docs/specs/2026-12-07-community-watcher-design.md) and maintainer-approved build changes.

## Security invariants

1. **Secrets stay strictly in environment variables.**
   - `DISCORD_TOKEN` (or configured `discord_token_env`), Slack webhook URLs, Telegram bot tokens, Discord alert webhook URLs, and `HEARTBEAT_URL` are read exclusively from environment variables via `SecretStr`.
   - Secrets never appear in YAML config, SQLite state, stdout logs, rendered alerts, Discord `/setup` replies, error text, or exception output.
   - Logging attaches a root-handler `SecretRedactingFilter` as defense-in-depth (redacting raw, stripped, line-split, and URL-encoded forms), and HTTP/gateway/delivery error paths log only destination/server identifiers, HTTP status codes, and exception class names.

2. **Minimum Discord intents and permissions.**
   - The bot requests only the intents and permissions required by enabled modules (at most 4 intents: `Guilds`, `Guild Moderation`, `Guild Presences (privileged)`, `Guild Messages`; and 3 server permissions: `View Audit Log`, `View Channel`, `Read Message History` — integer `66688`).
   - It **never** requests `Message Content`, `Server Members`, `Administrator`, any `Manage *` permission, or `Send Messages` in watched servers.
   - Without `Server Members`, the watcher fetches its own member over REST each poll instead of trusting stale cached roles.

3. **Zero message content access.**
   - `community-watcher` never reads `message.content`, `message.embeds`, or `message.attachments`. Channel watch inspects only message metadata (message ID, timestamp, type, author/bot flags, `webhook_id`, `interaction_metadata.user`, and crosspost flag).

4. **Bounded storage and retention.**
   - SQLite (`/data/watcher.db`, WAL mode, single writer) stores only IDs, timestamps, alert text in the outbox, non-secret `/setup` preferences in `meta`, and operational cursors/incidents. `meta` also holds a short SHA-256 hash of each alert destination, to notice when one is renamed. It is made from the destination's type, the names of its environment variables, and its Telegram chat ID or Discord user IDs, never from the webhook URL or token.
   - Retention windows are enforced on every poll:
     - `usual_senders`: deleted 183 days after last post.
     - `channels`: deleted 30 days after a channel stops being watched.
     - `outbox`: expired and deleted 24 hours after queueing.
     - `incidents`: deleted once closed.
     - `audit_cursor`: deleted when a server leaves configuration.
     - `/setup` settings in `meta`, including names given to bots: kept, also after a server leaves configuration.
   - Deleted rows are overwritten (`PRAGMA secure_delete`). The `-wal` file can hold them until SQLite writes it back, and backups keep what was in them.
   - Logs write IDs and alert titles only — never member usernames or display names.
   - `people_watch` stores only the watched people's Discord user IDs inside the existing per-server `/setup` meta state (no new table or migration). It never stores what people write, their online status, or their names in `/setup` state or incident payloads, and watched people are never included in the presence query (reserved for watched bots). Names and role names may be looked up over REST or read from audit entries at alert/reply time and rendered with escaping; rendered alert text in the outbox follows the existing 24-hour retention, while `/setup` state, SQLite incident payloads (action, audit entry ID, actor ID, entry UTC time, and catch-up marker only), and logs do not store them. Deleting a role removes it from everyone without a per-person `member_role_update` entry, so that is not reported.
   - `access_watch` stores nothing of its own. From an audit-log entry about a webhook it takes only the ID, name, channel, type and who made the change. The entry can also hold the webhook's token, which is never read, logged, stored or put in an alert; an alert names a webhook by its name and ID only. When somebody is given a role with dangerous permissions, their name is looked up for the alert; it is kept only in the queued alert text, for at most 24 hours.

5. **Output escaping and mention/link confinement.**
   - All user-controlled text (usernames, display names, server names, channel names, webhook names, role names, and `/setup` guild/bot names) is escaped for each destination format at render time (Slack mrkdwn, Telegram HTML, Discord markdown), with Unicode NFC normalization and combining-mark-safe domain dot defanging.
   - Mentions are permitted only on real `HIGH` alerts (never on `MEDIUM`, `LOW`, `[RESOLVED]`, or `[TEST]`); Discord webhooks restrict `allowed_mentions` strictly to the configured `mention_role` or `mention_users`, and Discord DMs / `/setup` replies always set `allowed_mentions` to none.
   - `mention` fields in YAML config and `slack_mention`/`telegram_mention` (via `/setup alerts`, SQLite state, or Zero-YAML env vars) accept only strict mention tokens (`<!here>`, `<!channel>`, `<!everyone>`, `<@U...>`, `<!subteam^S...>`, or `@username`), rejecting arbitrary markup or links.
   - Outbound links in alerts are restricted strictly to `https://discord.com/channels/...` message links and configured/allowlisted `https://` status pages.

6. **Entry surfaces and trusted-server `/setup` boundary** *(updated per maintainer-approved Zero-YAML deviation)*:
   - No HTTP listener is exposed.
   - Inputs are Discord gateway/REST events, local YAML config (`--config`, `CONFIG_PATH`, `CONFIG_YAML`, or `./config.yaml`), environment variables, and the guild-only `/setup` Discord slash command group.
   - `/setup`, command syncing, and Zero-YAML auto-enrollment execute **only** in host-trusted servers: servers listed in `WATCH_SERVERS`, or (when `WATCH_SERVERS` is unset) servers owned by the Discord application owner or an accepted non-read-only team member (`TeamMemberRole.read_only` excluded). Team memberships refresh periodically and guild ownership transfers revoke trust automatically. In YAML mode, `/setup status` and `/setup test-alerts` are read-only and restricted to configured `servers:`.
   - Every `/setup` command, button (`interaction_check` re-verifying live `guild.owner_id` and trust), and autocomplete enforces strict `guild.owner_id == interaction.user.id` and trusted-server authorization.
   - `community-watcher` is a single-tenant instance: in Zero-YAML mode, `/setup modules` and `/setup alerts` are instance-global, so `WATCH_SERVERS` should only list servers whose owners are trusted to manage the instance's alert destinations and module settings.
   - `/setup` accepts and displays only non-secret settings; all responses are ephemeral with mentions disabled; every mutation is logged and emits an un-suppressible (`bypass_min_severity=True`) quiet `LOW` audit alert enqueued **before** hot-reloading destinations; write commands defer their ephemeral acknowledgement before awaiting hot-reload/worker shutdown; `/setup test-alerts` reports only destinations actually enqueued and is rate-limited to at most 1 batch per 60 seconds when at least one destination is enqueued.

7. **Restricted outbound HTTP.**
   - Outbound HTTP requests go only to Discord, configured alert destinations, the optional `HEARTBEAT_URL`, and configured/Discord status pages.
   - All external URLs require `https://` without embedded credentials, control characters, or whitespace; requests use a 10 s timeout, a 1 MB response cap, `allow_redirects=False`, and `aiohttp.DummyCookieJar()`.

8. **Alert-delivery failure visibility.**
   - Refused or stalled (≥15 min) alert deliveries trigger a `MEDIUM` alert to all other configured destinations (bypassing `min_severity`) and a recovery alert when delivery resumes. Disabled destinations (e.g. an invalid Telegram token added at startup or by `/setup` hot reload) enqueue the same disabled notice. A queued DM row whose recipients were all revoked returns `Refused(error_type="NoActiveRecipients")` instead of a false recovery.
   - When every destination is failing, external heartbeat pings stop so the dead-man's switch alerts independently.

9. **Container, dependency, and CI supply-chain hardening.**
   - The container uses a digest-pinned multi-stage `python:3.12-slim` base image, installs runtime dependencies with `pip --require-hashes` from `requirements.lock` and PEP 517 build tools with `--require-hashes` from `requirements-build.lock` (`--no-build-isolation --no-deps`), drops privileges to non-root `USER 10001:10001`, and supports a read-only root filesystem writing only to `/data`. *(Hosts that mount `/data` owned by `root`—such as Railway Volumes—may opt into `RAILWAY_RUN_UID=0` at runtime without changing the image.)*
   - GitHub Actions workflows pin every action to a 40-character commit SHA with minimal per-job `permissions:` and `persist-credentials: false`, install runtime dependencies from `requirements.lock`, dev/lint/type-check tools from `requirements-dev.lock` with `--require-hashes`, and audit with `gitleaks`, `zizmor`, and `actionlint`.
   - Release tags must be GitHub-verified annotated signed tags whose target commit is an ancestor of `origin/main`; a lint, strict typecheck, and test job gates `publish` before multi-arch GHCR images with SBOM and build provenance attestation are pushed.

10. **Preset provenance.**
    - Every preset bot ID in `src/community_watcher/presets.yaml` carries source URLs and a verification date; unit tests fail if any entry omits them, and scheduled CI checks for upstream drift.

## Reporting a vulnerability

If you discover a security vulnerability in `community-watcher`, please report it privately via [GitHub Security Advisories](https://github.com/ReDzinDev/community-watcher/security/advisories/new) rather than opening a public issue. Include the affected component, reproduction steps with dummy data, and impact.
