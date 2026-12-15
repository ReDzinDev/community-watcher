# Code Review Guide

`community-watcher` runs at playbook tier **Full** (`.claude/playbook.json`, commit gate: `observe`). Every change is reviewed against the design spec (`docs/specs/2026-12-07-community-watcher-design.md`) and `SECURITY-POLICY.md`.

## Escalate immediately if a diff touches

1. **Intents or server permissions requested** (`gateway.py`, `cli.py`):
   - Never add `Message Content`, `Server Members`, `Administrator`, any `Manage *` permission, or `Send Messages` in watched servers.
   - With every module on, `permissions` must output exactly 4 intents (`Guilds`, `Guild Moderation`, `Guild Presences (privileged)`, `Guild Messages`) and integer `66688`.
2. **Secret loading, logging, or error handling** (`config.py`, `setup_state.py`, `delivery/`, `cli.py`, `gateway.py`):
   - All tokens, webhook URLs, and heartbeat URLs come strictly from environment variables (`SecretStr`).
   - Never log URLs, tokens, raw exception text, or `repr()` of exceptions/config objects.
   - Tests must keep synthetic BOM + CRLF secrets out of logs, alerts, Discord replies, and SQLite.
3. **Discord inputs or `/setup` authorization** (`gateway.py`, `setup_state.py`):
   - `/setup` commands and buttons must enforce trusted-server checks (`WATCH_SERVERS` or verified Discord application owner / accepted team member) **and** strict `guild.owner_id == interaction.user.id`.
   - `/setup` must never accept, store, or echo secret values; all replies must be `ephemeral=True` with `AllowedMentions.none()`.
   - `/setup test-alerts` must remain rate-limited (at most 1 batch per 60 s).
4. **Stored data, retention, and migrations** (`store.py`, `core/channels.py`):
   - Migrations only move forward and back up to `<name>.bak-<version>` first.
   - Watermark + usual-sender updates stay atomic in one SQLite transaction.
   - Retention limits remain enforced (`usual_senders` 183 days, unwatched `channels` 30 days, `outbox` 24 hours).
5. **User-controlled text in alerts** (`alerts/render.py`, `gateway.py`):
   - Escape all untrusted names (users, roles, channels, webhooks, guild names) per destination format.
   - Never read `message.content`, `message.embeds`, or `message.attachments`.
   - Allow mentions only on real `HIGH` alerts (never on `MEDIUM`, `LOW`, `[RESOLVED]`, or `[TEST]`).
   - Allow links only to `https://discord.com/channels/...` jump links and configured/allowlisted `https://` status pages.

## Architecture & known traps to verify

- **Pure core / thin shell:** Only `src/community_watcher/gateway.py` may import `discord` (enforced by `test_only_gateway_imports_discord`).
- **Dyno & Dyno Premium:** Watch the **bot user ID** (`155149108183695360`, `168274283414421504`), not the application ID; match integration removals against both user ID and application ID.
- **Name collisions:** Wick Premium is named `"Wick"` and Dyno Premium is named `"Dyno"`; always match watched bots by ID.
- **No `Server Members` intent:** Never trust cached `guild.me` roles; fetch the watcher's own member over REST each poll.
- **Empty first read:** Missing `Read Message History` returns `[]`, not 403; preserve the empty-first-read check when `last_message_id` is set.
- **Audit-log catch-up invariants:** Always advance `audit_cursor` monotonically only after lower/in-flight/failed entries are resolved or skipped past retry limit; never let one server's catch-up error abort other servers or heartbeat pings.
- **Container & CI:** Digest-pinned base image, non-root `USER`, no Dockerfile `VOLUME` directive (Railway compatibility), `--require-hashes` install, 40-char SHA-pinned GitHub Actions with minimal `permissions`.

## Required local checks before commit

```bash
ruff check .
ruff format --check .
pyright
pytest -q
```
