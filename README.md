# community-watcher

Self-hosted Discord security watcher with minimum permissions.

`community-watcher` monitors your Discord servers for high-signal security events that indicate a compromised moderator account, bot removal, rogue bot installation, staff removal or role changes, or unauthorized post in a read-only/announcement channel—and delivers alerts out-of-band to Slack, Telegram, a separate Discord webhook, or Discord DMs.

## What it watches

| Module | What it detects | Default severity |
|---|---|---|
| `bot_watch` | Watched security bots removed (kicked, banned, or integration deleted), with audit-log attribution; optional sustained-offline alerting (`offline_after`, default `10m`) | **HIGH** (removed) / **MEDIUM** (offline) |
| `bot_added` | Any new non-watched bot added to a server, graded by its effective permissions (Administrator or three or more manage-level permissions vs. one or two) | **HIGH** (Administrator, 3+ manage-level perms, or unknown) / **MEDIUM** (1–2 manage-level perms) / **LOW** (none) |
| `people_watch` | Watched moderators/admins kicked or banned (with audit-log attribution), leaving or pruned, or having roles added/removed (graded by the changed roles' permissions in either direction) | **HIGH** (kicked/banned; role gain/loss of Administrator or 3+ manage-level perms) / **MEDIUM** (left or pruned; 1–2 manage-level perms; unknown changed-role permissions) / **LOW** (colour-only or no graded permissions) |
| `access_watch` | A role gaining Administrator or a manage-level permission, or a new role that has one (who did it, which permissions, and whether it is @everyone or the member role); anybody given a role that has one (who got it, from whom, which role and permissions); a webhook created, or moved to another channel (who did it and where; never its link or token) | **HIGH** (role made, changed or given with Administrator or 3+ manage-level perms; @everyone or the member role; webhook in a read-only or announcement channel) / **MEDIUM** (role with 1–2 manage-level perms; given role if nothing is known about its permissions; other webhook made or moved by a person) / **LOW** (other webhook made or moved by a bot) |
| `channel_watch` | Messages in read-only or announcement channels from anyone who has not posted in that channel during the last 6 months (including webhooks, crossposts, and slash-command/interaction users) | **HIGH** |
| Health & tamper visibility | Watcher removed from a server, `View Audit Log` revoked, watched channels it can't read any more (also when they become hidden from it), sustained audit-log catch-up failure (10m+), delivery refusal/stall (15m+), and optional dead-man's-switch heartbeat (`HEARTBEAT_URL`) | **HIGH** (watcher removed) / **MEDIUM** (audit-log revoked, unreadable channels, degraded health) |

Every alert is persisted in a local SQLite outbox (`/data/watcher.db`) with independent per-destination retry workers, exponential backoff (5s to 5m, 24h retention), and strict output escaping so untrusted Discord names never trigger mentions, links, or markup injection.

---

## Quick start: Zero-YAML + `/setup` (Railway / PaaS)

The fastest way to deploy is **Zero-YAML mode**: provide only environment variables, mount a persistent `/data` volume, and manage servers, bots, channels, and non-secret alert options interactively in Discord with `/setup`.

### 1. Create the Discord bot

1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application + bot user.
2. Under **Bot → Privileged Gateway Intents**, enable **Presence Intent** for bot-offline detection (`WATCH_OFFLINE=true`, enabled by default). If you leave it off, set `WATCH_OFFLINE=false` in the environment variables under Deploy (step 2). Leave **Server Members Intent** and **Message Content Intent** **OFF**.
3. Invite the bot to your server using the minimum permission integer `66688` (`View Audit Log` + `View Channel` + `Read Message History`) with both `bot` and `applications.commands` scopes:
   ```text
   https://discord.com/oauth2/authorize?client_id=<YOUR_APP_ID>&permissions=66688&scope=bot%20applications.commands
   ```
   You can also generate this exact URL from the CLI with `community-watcher permissions`.

### 2. Deploy on Railway (or any container host)

1. Deploy this repository (uses the included `Dockerfile`).
2. Attach a persistent Volume mounted at `/data`.
3. Set environment variables:

| Variable | Required | Description |
|---|---|---|
| `DISCORD_TOKEN` | **Yes** | Your Discord bot token |
| `DATA_DIR` | Recommended | Set to `/data` (matches the mounted volume) |
| `RAILWAY_RUN_UID` | On Railway | Set to `0` if Railway mounts `/data` owned by `root` (otherwise SQLite cannot write as UID `10001`) |
| `WATCH_SERVERS` | Optional | Comma-separated allowlist of trusted server IDs. Required if you host the bot for servers you do not personally own. When unset, only servers owned by the Discord application owner or an accepted non-read-only team member are trusted. |
| `SLACK_WEBHOOK_URL` | Optional | Slack incoming webhook `https://...` URL |
| `TELEGRAM_BOT_TOKEN` | Optional | Telegram Bot API token (pair with `TELEGRAM_CHAT_ID` or `/setup alerts telegram_chat_id:...`) |
| `TELEGRAM_CHAT_ID` | Optional | Numeric Telegram chat/group ID (discoverable via `community-watcher telegram-chats`) |
| `DISCORD_ALERT_WEBHOOK` | Optional | Incoming webhook URL in a separate alert server (`https://discord.com/api/webhooks/<id>/<token>`) |
| `DISCORD_DM_USERS` | Optional | Comma-separated Discord user IDs for DM alerts (if no alert destinations exist on first connect, the server owner is seeded automatically) |
| `WATCH_BOTS` | Optional | Comma-separated preset keys or bot user IDs pre-populated for newly enrolled servers. Unset or `auto` (default) auto-detects installed preset bots. |
| `WATCH_BOT_WATCH` | Optional | Enable `bot_watch` (default `true`); can be overridden per instance with `/setup modules` |
| `WATCH_OFFLINE` | Optional | Enable watched-bot offline alerts (default `true`, requires Guild Presences intent) |
| `WATCH_OFFLINE_AFTER` | Optional | Offline confirmation window such as `10m` or `600s` (minimum `4m`; default `10m`) |
| `WATCH_BOT_ADDED` | Optional | Enable `bot_added` (default `true`) |
| `WATCH_PEOPLE_WATCH` | Optional | Enable `people_watch` (default `true`) |
| `WATCH_ACCESS_WATCH` | Optional | Enable `access_watch` (default `true`) |
| `WATCH_CHANNEL_WATCH` | Optional | Enable `channel_watch` (default `true`) |
| `SLACK_MENTION` | Optional | Strict Slack mention tokens for real HIGH alerts (e.g. `<!here>`, `<!channel>`, `<@U12345ABC>`); arbitrary markup is rejected |
| `TELEGRAM_MENTION` | Optional | Strict `@username` mention handles for real HIGH alerts (e.g. `@oncall_ops`); arbitrary markup is rejected |
| `DISCORD_WEBHOOK_MENTION_ROLE` | Optional | 15–21 digit Discord role ID to ping on real HIGH alerts via the alert webhook |
| `SLACK_MIN_SEVERITY`, `TELEGRAM_MIN_SEVERITY`, `DISCORD_WEBHOOK_MIN_SEVERITY`, `DISCORD_DM_MIN_SEVERITY` | Optional | Per-destination minimum alert severity (`low`, `medium`, or `high`; default `low`), collectively `*_MIN_SEVERITY` |
| `HEARTBEAT_URL` | Optional | External dead-man's-switch `https://...` ping URL (Healthchecks.io, Better Stack, etc.); pings stop if every alert destination is failing, if no server is watched, or if a server can't be checked and no destination accepts that MEDIUM alert. A failing destination counts as fixed once something is delivered to it, also after a restart: run `/setup test-alerts` to send one |

> **`/setup` vs env precedence:** Values saved via `/setup` are stored in SQLite and take precedence over the corresponding `WATCH_*` and alert-option env vars on later starts. Change them via `/setup` (or use a fresh `DATA_DIR`) rather than relying on editing those env vars once `/setup` has written them.

> **Single-tenant note:** `community-watcher` runs as a single-tenant instance. In Zero-YAML mode, `/setup modules` and `/setup alerts` control instance-wide settings—only add servers to `WATCH_SERVERS` whose owners are trusted with instance-wide alert destinations and module switches.

### 3. Finish setup in Discord with `/setup`

In any host-trusted server, the **server owner** can run:

- `/setup status` — View active modules, watched bots, watched people (user IDs only), watched channels, alert destinations, and audit-log catch-up health. It also says how many channels should be watched but can't be read, and how many are hidden from the watcher, and has quick buttons to auto-detect bots or send `[TEST]` alerts.
- `/setup bot-detect` — Scan the server for installed preset security bots and add them automatically.
- `/setup bot-add` / `/setup bot-remove` — Add or remove preset or custom bots.
- `/setup people` — `add` picks a member to watch (bots are refused and pointed to `/setup bot-add`; people not in this server are refused; at most 25 people per server). `remove` accepts a typed user ID and suggests this server's watched people (IDs only, plus cached names when available), so someone who already left can be removed. Only user IDs are stored (see [Storage & retention](#storage--retention)).
- `/setup channels` — Toggle automatic read-only/announcement detection, set `member_role`, or force-include/exclude channels. `remove_override` suggests this server's saved include/exclude channels (including deleted ones, marked with their IDs) and accepts a typed channel ID.
- `/setup modules` — Toggle `bot_watch`, `offline`, `offline_after_minutes` (4–60), `bot_added`, `people_watch`, `channel_watch`, `access_watch`, or disable monitoring for a backup DM-only server (`this_server: false`).
- `/setup alerts` — Configure non-secret alert options (`dm_add`, `dm_remove`, `telegram_chat_id`, `webhook_mention_role`, `slack_mention`, `telegram_mention`, `min_severity`). `webhook_mention_role` suggests this server's roles and accepts a typed role ID from the alert webhook's server; an ID from outside this server can't be checked here, and `/setup test-alerts` samples omit mentions so they don't show the ping. Secrets stay strictly in host environment variables.
- `/setup test-alerts` — Queue marked `[TEST]` sample alerts (no mentions/pings; rate-limited to once per 60 seconds).

---

## Classic setup: YAML + Docker Compose (VPS / self-hosted)

If you prefer declarative, read-only configuration checked into a private ops repo (in YAML mode, `/setup status` and `/setup test-alerts` remain available read-only for configured servers). Run these steps from the repository root:

1. **Install the CLI** (Python 3.12+):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install --require-hashes -r requirements.lock -r requirements-build.lock
   pip install --no-build-isolation --no-deps -e .
   ```
2. **Check required intents and invite URL:**
   ```bash
   community-watcher permissions
   ```
3. **Create `.env` (never commit it), then load it into your shell:**
   ```env
   DISCORD_TOKEN=...
   SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
   TELEGRAM_BOT_TOKEN=...
   TELEGRAM_CHAT_ID=-100...
   DISCORD_ALERT_WEBHOOK=https://discord.com/api/webhooks/.../...
   HEARTBEAT_URL=https://hc-ping.com/...
   ```
   Fill in the destinations you use and omit the rest, then load the file into your shell:
   ```bash
   set -a
   . ./.env
   set +a
   ```
   The CLI reads secrets from the process environment only and does not open `.env` itself (Docker Compose loads `.env` through `env_file`). Run the CLI commands below in this shell, or repeat the three lines above in a new shell. For Telegram, you can find your group chat ID with `community-watcher telegram-chats`.
4. **Generate a draft `config.yaml` from your live servers:**
   ```bash
   community-watcher discover > config.yaml
   ```
   Or copy [`config.example.yaml`](config.example.yaml) and edit it.
5. **Validate config and permissions (with `.env` loaded):**
   ```bash
   community-watcher check --offline --config config.yaml
   community-watcher check --config config.yaml
   ```
6. **Send test alerts to verify every destination (with `.env` loaded):**
   ```bash
   community-watcher test-alerts --config config.yaml
   ```
7. **Start with hardened Docker Compose (read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, non-root UID `10001`):**
   ```bash
   docker compose up -d
   ```

You can also pass inline non-secret YAML via `CONFIG_YAML` or a custom path via `CONFIG_PATH`.

In YAML, enable `people_watch: true` under `modules:` and list watched people as user IDs under each server (`people: ["123...", ...]`, at most 25 per server); `people_watch` is off in YAML unless set and on by default in Zero-YAML mode (`WATCH_PEOPLE_WATCH=true`). Only user IDs are stored — see [Storage & retention](#storage--retention) for what is and isn't kept.

`access_watch` works the same way: off in YAML unless you set `access_watch: true` under `modules:`, on by default in Zero-YAML mode (`WATCH_ACCESS_WATCH=true`).

The included `docker-compose.yml` is for YAML config mode: it mounts `config.yaml` read-only with `create_host_path: false`, so a missing file fails cleanly instead of Docker creating a directory at that path. For Zero-YAML mode under Compose, remove `CONFIG_PATH` and the `config.yaml` volume mount.

### Prebuilt GHCR image (signed releases)

The release workflow publishes multi-arch images on signed `v*` tags, for example
`ghcr.io/redzindev/community-watcher:0.1.0`. To pull and run the published image instead
of building locally, replace `build: .` in `docker-compose.yml` with the image reference,
or save the following as `docker-compose.ghcr.yml`:

```yaml
services:
  community-watcher:
    image: ghcr.io/redzindev/community-watcher:0.1.0
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    env_file: .env
    environment:
      DATA_DIR: /data
      CONFIG_PATH: /app/config.yaml
    volumes:
      - type: bind
        source: ./config.yaml
        target: /app/config.yaml
        read_only: true
        bind:
          create_host_path: false
      - cw-data:/data

volumes:
  cw-data: {}
```

```bash
docker pull ghcr.io/redzindev/community-watcher:0.1.0
docker compose -f docker-compose.ghcr.yml up -d
```

---

## Permissions & intents per module

`community-watcher` requests only the permissions and intents required by the modules you enable:

| Enabled modules | Server permissions | Permissions integer | Gateway intents |
|---|---|---:|---|
| `bot_watch` (removals only) | `View Audit Log` | `128` | `Guilds`, `Guild Moderation` |
| `bot_watch` (with `offline: true`) | `View Audit Log` | `128` | `Guilds`, `Guild Moderation`, `Guild Presences` *(privileged)* |
| `bot_added` | `View Audit Log` | `128` | `Guilds`, `Guild Moderation` |
| `people_watch` | `View Audit Log` | `128` | `Guilds`, `Guild Moderation` |
| `access_watch` | `View Audit Log` | `128` | `Guilds`, `Guild Moderation` |
| `channel_watch` | `View Channel`, `Read Message History` | `66560` | `Guilds`, `Guild Messages` |
| **All modules enabled (default)** | `View Audit Log`, `View Channel`, `Read Message History` | **`66688`** | `Guilds`, `Guild Moderation`, `Guild Presences` *(privileged)*, `Guild Messages` |

**Never requested:** `Message Content Intent`, `Server Members Intent`, `Administrator`, any `Manage *` permission, or `Send Messages` in watched servers. The bot never reads message content, embeds, or attachments.

---

## Bundled security bot presets

A solid starting security stack for most Discord communities (from [the design spec](docs/specs/2026-12-07-community-watcher-design.md)):

- **Anti-nuke / anti-raid:** `wick` (or `security`)
- **Verification / alt-account defense:** `captcha-bot` (or `double-counter`)
- **Impersonation / anti-scam:** `hashbot`
- **Server backups:** `xenon`
- **Plus** whichever moderation bot you already use (`carl-bot`, `dyno`, `sapphire`, etc.)

All 18 bundled presets in [`src/community_watcher/presets.yaml`](src/community_watcher/presets.yaml) carry official source URLs and verification dates, and are checked monthly against Discord's application RPC endpoint by `.github/workflows/presets.yml`:

| Preset key | Name | Category |
|---|---|---|
| `wick` / `wick-premium` | Wick / Wick Premium | Anti-nuke, anti-raid |
| `good-knight` | Good Knight | Anti-nuke, anti-raid, verification |
| `hashbot` / `hashbot-vision` / `dm-disabler` | Hashbot / Hashbot Vision / DM Disabler | Impersonation, anti-scam, DM protection |
| `beemo` | Beemo | Anti-raid |
| `captcha-bot` | Captcha.bot | Verification |
| `double-counter` | Double Counter | Alt-account detection, VPN blocking |
| `security` / `security-premium` | Security / Security Premium | Anti-nuke, anti-raid, verification |
| `daxeon` | Daxeon | Anti-phishing, anti-scam |
| `xenon` | Xenon | Server backups |
| `sapphire` | Sapphire | Moderation, automod, logging |
| `carl-bot` | Carl-bot | Moderation, automod, logging |
| `dyno` / `dyno-premium` | Dyno / Dyno Premium | Moderation, automod, logging |
| `bleed` | Bleed | Anti-nuke (multipurpose) |

---

## Storage & retention

State is stored in a single-writer WAL-mode SQLite database (`$DATA_DIR/watcher.db`; the container sets `DATA_DIR=/data`, while the CLI defaults to `./data/watcher.db`). No message content or secrets are ever persisted. Rendered alert text (which can quote member display names, usernames, and server/channel names) is stored in the outbox for up to 24 hours; open incident records keep their `detail` text (which can include an actor's display name) and `on_and_off` until they clear:

| Table | Contents | Retention |
|---|---|---|
| `usual_senders` | `(channel_id, sender_key, last_seen)` IDs only | Pruned **183 days** after last post |
| `channels` | Watched channel watermarks | Pruned **30 days** after a channel is no longer watched |
| `outbox` | Rendered outbound alert payloads awaiting delivery | Expired & deleted after **24 hours** |
| `incidents` | Active / clearing incident records | Deleted once closed |
| `audit_cursor` | Last processed audit-log entry ID per server | Deleted when a server leaves configuration |
| `meta` | Schema version, fatal-alert dedup timestamps, and non-secret `/setup` preferences (including each server's watched-people **user IDs only**), and where each alert destination name sends to (a hash, no URL or ID) | Updated in place |

`people_watch` stores only user IDs of watched people in the existing per-server `/setup` state, plus incident records for departure alerts (action, audit entry ID, actor ID, entry UTC time, and catch-up marker — no names); it adds no table or migration. It never stores what people write, their online status, or their names in setup state or incident records, and watched people are never included in the presence query (which stays limited to watched bots). Names are looked up over REST only to render alerts/replies (rendered alert text in the outbox may quote them under the 24-hour retention above) and fall back to the ID. Deleting a role takes it from everyone without a per-person `member_role_update` entry, so that is not reported. A newer kick/ban entry replaces an open removal/left incident with a HIGH alert; the same or an older entry stays silent. Alerts cover kicks/bans (HIGH with mention and actor attribution), leaving or pruning (MEDIUM, since Discord does not distinguish them), `gone. The audit log couldn't be read, so this may be a kick or a ban` when permission is missing or audit reads fail, role changes (graded by changed-role permissions in either direction; unknown -> MEDIUM), and a usual `[RESOLVED]` message when the person is back; catch-up alerts include the entry's `YYYY-MM-DD HH:MM UTC` time.

`access_watch` stores nothing of its own. It says nothing when a role is renamed, recoloured or reordered, when a permission is taken away, when a role that already had Administrator gets another permission, when somebody loses a role or gets one that allows nothing dangerous beyond what @everyone or the member role allows, or when a webhook is renamed, gets a new picture or is deleted. After 4 alerts of the same severity about one account within 10 minutes, more of the same aren't sent; the fourth alert says so and until when. So a bot that gives such a role to hundreds of people brings 4 alerts per 10 minutes. One that gives it to one person at a time, such as moderators at the start of a shift, brings an alert each time. A permission that wasn't in one of them is still reported. @everyone, the member role, roles given to people, and given roles with unknown permissions are counted apart. Role changes of a watched person come from `people_watch` when that module is on, so there is one alert, not two. That count is kept in memory, so a restart can bring a few alerts more, never fewer. Limits: it doesn't see permissions changed on a single channel (for example a read-only channel opened to everyone), it doesn't alert on Mention Everyone or Pin Messages, and the role that comes with a newly added bot is left to `bot_added` when that module is on, unless the bot is watched.

**Channels hidden from the watcher:** Discord blanks the name and permissions of channels a bot can't view. A channel that was watched stays on the list when it becomes hidden, and is reported as "can't be watched" after 5 minutes, with the last name the watcher saw (after a restart only its ID). If you made it private on purpose, exclude it with `/setup channels`. A text or announcement channel that was hidden from the start can't be told apart from an ordinary private one, so there is no alert: the startup notice and `/setup status` say how many there are. `discover` and `check` can't list or count them.

**What stays on disk:** deleted rows are overwritten, but SQLite's `-wal` file can hold them until it is written back to the database, and backups you make keep what was in them. What you set up with `/setup`, including the names you gave to bots, stays in `meta` after the watcher leaves a server, so it is there if the watcher comes back; delete the data directory to remove it. When a quiet channel is read for the first time, senders whose posts are older than 183 days count as seen that day, so they are kept for 183 days from then.

**Known audit-cursor limitation:** live audit-log events advance the stored cursor for a
server. A known limitation (tracked by the `xfailed` tests in `tests/test_audit_sim.py`) is
that an older entry whose live event is still in flight when the watcher restarts, is never
delivered live, or was written while View Audit Log was missing between two polls can end up
behind the cursor without being handled. Catch-up covers reconnects, restarts, backlogs after
the stored cursor, permission loss observed by a poll, and server remove/rejoin gaps; it cannot
see entries that were never delivered and are already behind the cursor.

**Known clock-skew limitation:** the 10-minute first-start audit lookback is computed from the
host wall clock. If the host clock runs ahead of Discord when the watcher first starts watching
a server (or when a server is newly enrolled), the lookback window shifts forward and entries
inside it can be skipped. Keep the host clock synchronized (NTP).

---

## Security

See [`SECURITY-POLICY.md`](SECURITY-POLICY.md) for the full security invariants (secret isolation, trusted-server `/setup` boundary, output escaping & link confinement, outbound HTTP limits, and container hardening), [`SECURITY.md`](SECURITY.md) for how to report a problem privately, and [`security-audit/2026-12-15-audit-summary.md`](security-audit/2026-12-15-audit-summary.md) for the latest audit summary.

---

## Development

Runtime dependencies are pinned with SHA-256 hashes in [`requirements.lock`](requirements.lock) (`pip-compile --generate-hashes --output-file=requirements.lock pyproject.toml`, preserving the Python 3.13+ conditional `audioop-lts` entry required by `discord.py`), the PEP 517 build backend is hash-pinned in [`requirements-build.lock`](requirements-build.lock) for offline-isolated Docker builds (`--no-build-isolation --no-deps`), and exact development/lint/type-check tools are pinned with SHA-256 hashes in [`requirements-dev.lock`](requirements-dev.lock) (`requirements-dev.in`). CI, the release gate, and the presets workflow install all three lockfiles with `--require-hashes`.

```bash
python -m venv .venv
pip install --require-hashes -r requirements.lock -r requirements-build.lock -r requirements-dev.lock
pip install --no-build-isolation --no-deps -e .
ruff check .
ruff format --check .
pyright
pytest -q
```

To verify all bundled preset bot IDs against Discord's RPC endpoint locally:

```bash
python scripts/check_presets.py
```

## License

Apache-2.0 — see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
