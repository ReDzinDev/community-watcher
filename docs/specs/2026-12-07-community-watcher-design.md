# community-watcher: design

Status: the maintainer approved sections 1–4 of this design on 7 Dec 2026. Nothing is built yet. The implementation plan comes after this spec is approved.

community-watcher is a self-hosted Discord bot that watches a community's security setup and alerts the server's staff on Slack, Telegram or Discord when something goes wrong:
- a security bot is removed or goes offline
- someone adds a bot
- an unusual sender posts in an announcement or read-only channel
- the watcher itself stops seeing the server

It asks only for the intents and permissions of the modules an owner turns on, and it never reads message content.

## 1. Decisions

| Decision | By | Date |
|---|---|---|
| Written from scratch as a new open-source project. No code is copied from any earlier private watcher. | maintainer | 7 Dec 2026 |
| Name and repo: `community-watcher`, under the maintainer's GitHub account (ReDzinDev). Repo creation and first push are separate go-aheads. | maintainer | 7 Dec 2026 |
| Self-hosted: each server owner creates their own Discord application and runs their own instance. No shared token. A hosted version may come later and is not designed here. | maintainer | 7 Dec 2026 |
| Read-only channels: detected automatically, with per-channel include and exclude overrides. | maintainer | 7 Dec 2026 |
| Discord alerts go to a webhook or to DMs, with a warning when they'd land inside a watched server. | maintainer | 7 Dec 2026 |
| Configuration: a YAML file plus CLI helpers. No commands inside Discord. | maintainer | 7 Dec 2026 |
| One process, with state in a SQLite file. | maintainer | 7 Dec 2026 |
| Prebuilt container image on GitHub Container Registry, plus docker-compose. | maintainer | 7 Dec 2026 |
| Licence: Apache-2.0. | maintainer | 7 Dec 2026 |
| Permission-change alerts are left for later. (Added for roles on 27 Dec 2026, see "Changes during build".) | maintainer | 7 Dec 2026 |
| Risk tier: **Full** (playbook conditions 2 and 5, see section 14). | Claude, from the playbook's tier rules | 7 Dec 2026 |

## 2. Modules and alerts

Each module is turned on in the config. A module that is off asks Discord for nothing.

### Bot watch
Watches the bots listed for each server, by bot user ID: presets (section 6) and the owner's own bots.

| Problem | Posts | Severity |
|---|---|---|
| A watched bot was removed, with who removed it and how (kicked, banned, or its integration removed) | at once | HIGH, with mention |
| A watched bot is offline (needs `offline: true`) | after `offline_after` (default 10 min, minimum 4 min). A bot that keeps crashing (offline 8 min, online 2) is reported "on and off". | MEDIUM |

- **Lookup:** each poll looks up the watched bots by user ID. With `offline` on, that is a gateway member request with presences, and a bot missing from the answer is confirmed over REST before it counts as removed. With `offline` off, the lookup is REST only. The server's member list is never downloaded.
- **Removal reports:**
  - **Live removals:** kicks, bans and integration removals of watched bots arrive as audit-log events, so a bot removed and re-added between two polls is still reported.
  - **Removals found by a poll:** these search the latest 50 audit-log entries of each removal kind for who did it. If none matches, the alert says it wasn't found in the audit log.
- **Status pages:**
  - Offline alerts link the bot's status page, if it has one.
  - Offline and can't-check alerts quote Discord's status from discordstatus.com.
  - Any status page that answers in Atlassian Statuspage format (`/api/v2/status.json`) is quoted. No preset's page does today.

### Bot added
Anyone adding a bot to a watched server posts at once. The alert says which bot, who added it, and what it can do, graded by its permissions in that server at that moment:

| Added bot's permissions | Severity |
|---|---|
| Administrator, or 3 or more manage-level permissions | HIGH, with mention |
| 1 or 2 manage-level permissions | MEDIUM |
| none of those | LOW |
| unknown (it left before it could be read, a role couldn't be read, or the lookup failed) | HIGH, with mention |

- **Manage-level** means Kick Members, Ban Members, Timeout Members, and every "Manage …" permission: Channels, Server, Messages, Nicknames, Roles, Webhooks, Expressions, Events and Threads.
- Permissions are worked out from the server's roles about 5 seconds after the audit-log entry, because the bot's role lands just after it.
- Watched bots and the watcher itself are skipped. Adding one of them back already shows as "resolved".

### Channel watch
Alerts when someone who isn't a usual sender posts in an announcement or read-only channel. Section 3 has the full rules. HIGH, with mention, at once.

### Watcher health (always on)

| Problem | Posts | Severity |
|---|---|---|
| The watcher was removed from a watched server | at once; "the watcher is back in …" when re-added | HIGH, with mention |
| The watcher can't check a server: not connected to Discord, the server is unavailable, or a lookup failed. The alert gives the error. | after 15 min | MEDIUM |
| The watcher lost View Audit Log in a server, so bots added there and who removed a bot can't be seen (only when a module that needs it is on) | at once | MEDIUM |
| A channel can't be watched (section 3) | after 5 min | MEDIUM |
| An alert destination can't deliver (section 8) | once, to the other destinations | MEDIUM |
| Fatal: token rejected, or Discord refuses a privileged intent that an enabled module needs | at once, then exit with code 78 | HIGH |

- **Startup notice** (LOW): "Watching N bots and M channels in K servers", plus any incidents carried over from before the restart.
- **Heartbeat** (optional): `heartbeat_url_env` names an environment variable holding a dead-man's-switch URL (healthchecks.io or similar). It's pinged with a GET after each poll, unless every destination is failing, no server is watched, or a server can't be checked and no destination's `min_severity` lets that alert through. A watcher that dies, hangs or can't alert anyone stops pinging, and the third party alerts.

### Shared alert rules
- Each problem posts once and clears with one "resolved" line.
- Everything found in one poll is grouped into one post per kind.
- HIGH posts go out at once. MEDIUM and "resolved" posts wait for one quiet poll (at most 4 min), so an outage that spreads over a few polls posts once.
- A posted offline or can't-check problem clears only after 10 min without it, so a flapping connection doesn't post again and again.
- A problem that hasn't been posted yet must be gone for 5 min before its wait starts over. That's what makes "on and off" work.
- A server the watcher can't check is never reported as having bots offline or removed. A server the watcher was removed from isn't also reported as one it can't check.

## 3. Channel watch rules

### Which channels
- **Automatic set**, recomputed each poll so new channels are covered:
  - every announcement channel the member role can view
  - every text channel where the member role can view but can't send messages

  The member role is @everyone by default. A server with a verification gate sets `member_role` to its "Verified" role, because its real channels are hidden from @everyone. Permissions are computed from the roles' base permissions plus the channel's overwrites for @everyone and the member role.
- **Overrides:** `include` adds channels by ID (text or announcement only). `exclude` removes channels from the automatic set.
- Threads, forum, voice and stage channels are never watched.
- A channel that stops being watched keeps its stored state for 30 days. If it is watched again within that time, it resumes from its watermark.

### Who is a sender
- **Command and button responses** (a counted message carrying `interaction_metadata`): the sender is the user who used the command or button. Otherwise an unusual person could post as a usual bot through `/say` or `/embed`. If the metadata is missing, the bot is the sender.
- **Webhook messages** (any other message with a `webhook_id`): the sender is the webhook ID. That covers channel-follow crossposts.
- **Everything else:** the author's account ID, for a member or a bot.
- **What counts:** only messages of types `default`, `reply`, `chat_input_command` and `context_menu_command`. Every other type is ignored, including pins, thread notices and poll results. The watcher's own messages are ignored.

### The watermark
Each watched channel keeps a watermark: the ID of the newest message the watcher has handled, by learning or checking it, while the channel was readable. Message IDs are in time order, so:
- anything after the watermark is checked, never learned
- a message at or below the watermark is never handled twice
- system messages aren't checked, but the watermark moves past them

The watermark is stored in SQLite and moves in the same transaction as the sender update, so a crash can't skip or repeat a message.

### Learning the usual senders
- **The first time a channel is watched** (it has no stored watermark), it is read newest first. The read goes back 183 days or 50 messages, whichever reaches further, and learns at most 5,000 messages.
  - Messages older than 24 hours before that moment are **learned**: their senders become usual.
  - Messages from the last 24 hours are **checked**, oldest first. Alerts found this way say: "Found when the watcher started watching this channel."
- **After that, including after every restart,** reads resume from the stored watermark, and everything after it is checked. Posts made while the watcher was down are checked, not learned.
- **Sweep each poll:** every readable channel is read after its watermark, and anything found is checked. This catches gateway events lost during disconnects, so live events only make alerts faster.
- **One at a time:** each channel has a lock, and every path takes it: the first read, the sweep and live messages. A live message that arrives during a read waits, then is skipped if it's at or below the watermark.
- **No live check over a gap:** live messages move the watermark only if every earlier message was read. After a message the watcher left unread (its channel wasn't ready for the live check yet), a permission change or a new Discord client, the channel's live messages wait for the next sweep.
- **Retention:** a usual sender stays usual until 183 days after their last post in that channel. After that, their next post alerts again. This matches "usual = posted here in the last 6 months" and limits how long user IDs are kept.

### Live check
- Uses the Guild Messages intent, which isn't privileged. Never Message Content: text, embeds and attachments are never read.
- A checked message from a sender who isn't usual posts **HIGH at once, with mention**, bypassing the hold-and-group rules. The sender then becomes usual, so the alert goes out once per sender per channel.

### The alert
Title: `Unusual sender in #<channel> (<server>)`. The lines are:
- **A member or bot:**
  - display name, `@username`, account ID, and a "bot" label if it is one
  - account created (from the ID) and joined the server
  - roles, highest first, at most 5

  Messages read from history carry no member data, so the member is fetched over REST. A 404 shows "not in the server any more", and any other error shows "member details unavailable". A failed lookup never holds up or drops the alert.
- **A webhook:** its name and ID, plus "crosspost from a followed channel" when it is one.
- **A command or button response:** "posted through <bot> with a command or button", with the user's details as above.
- **The message:** a link to it in Discord.
- **The note:** "Usual senders are this channel's posters over the last 6 months. If this post isn't expected, delete it, then check the sender's account and roles, and the audit log for new webhooks or role changes."

### When a channel can't be watched
- **The check, each poll:** the channel must exist and be a text or announcement channel, and the watcher must have View Channel and Read Message History in it.
  - These are computed from the watcher's own member, fetched over REST each poll. The cached member keeps stale roles without the Server Members intent.
  - Without Read Message History, Discord returns an empty list, not an error. So a first read that comes back empty while the channel's `last_message_id` is set counts as a failed read. Later reads don't use this rule, because `last_message_id` can point at a deleted message.
- **The problem:** a failed check or read raises `channel_unwatchable`. It's MEDIUM, posts after 5 min and clears after 5 min. It's suppressed while the server can't be checked or the watcher was removed from it.
- **Hidden channels:** see "Changes during build", 31 Dec 2026.
- **While a channel can't be read,** its senders aren't checked and its watermark doesn't move. Once it's readable again, everything after the watermark is checked.

## 4. Minimum permissions

| Module | Gateway intents | Server permissions |
|---|---|---|
| always | Guilds | none (roles and channel overwrites arrive with the server) |
| Bot watch: removed | none (REST lookup by user ID) | none |
| Bot watch: who removed it, and live removals | Guild Moderation | View Audit Log |
| Bot watch: offline | **Guild Presences (privileged)**: a toggle in the Developer Portal, with no review needed under 100 servers | none |
| Bot added | Guild Moderation | View Audit Log |
| Channel watch | Guild Messages | View Channel and Read Message History in watched channels. In public read-only channels these usually come from @everyone already. |
| Discord DM alerts | none | none |

- **Never requested:** Message Content, Server Members, Administrator, any Manage permission, or Send Messages in a watched server.
- **With every module on:** 4 intents (1 privileged) and 3 permissions.
- `community-watcher permissions` prints the intents to turn on and an invite URL whose permission integer covers only the enabled modules.

## 5. Config and CLI

### `config.yaml`
It holds no secrets. Secrets are named by environment variable, so the file is safe to commit.

```yaml
modules:
  bot_watch: {offline: true, offline_after: 10m}
  bot_added: true
  channel_watch: true
custom_bots:
  "123456789012345678": {name: "Our Mod Bot", status_page: "https://status.example.com"}
servers:
  - id: "111111111111111111"
    bots: [wick-premium, beemo, "123456789012345678"]   # preset keys or bot user IDs
    channels: {auto: true, member_role: null, include: [], exclude: []}
alerts:
  - {type: slack, name: staff-slack, webhook_env: SLACK_WEBHOOK_URL, mention: "<!here>", min_severity: low}
  - {type: telegram, token_env: TELEGRAM_BOT_TOKEN, chat_id: "-1001234567890", mention: "@oncall"}
  - {type: discord_webhook, url_env: DISCORD_ALERT_WEBHOOK, mention_role: "222222222222222222"}
  - {type: discord_dm, users: ["333333333333333333"], min_severity: medium}
heartbeat_url_env: HEARTBEAT_URL
```

**Startup refuses** an invalid config, with a message naming the field:
- an unknown preset key
- a non-numeric ID (IDs must be 15–21 digits)
- a missing environment variable
- an unknown destination type
- an enabled module whose privileged intent Discord reports as off

**Startup warns** (logged, and in `check`) when:
- a Discord webhook points into a watched server (the webhook's `guild_id`)
- a DM recipient shares no unwatched server with the watcher, so DMs stop if it's removed from that server
- every destination runs through Discord, so a Discord outage silences them all

### CLI
One entry point, `community-watcher`. The container runs `run` by default.

| Command | Does |
|---|---|
| `run` | watch |
| `discover` | lists the servers the bot is in, the preset and other bots found in each (with user IDs), and the automatic channel set, then prints a starter `config.yaml` |
| `check` | validates config, environment variables, intents and per-server permissions, and prints the warnings above. Sends nothing. |
| `permissions` | intents to turn on, and the invite URL for the enabled modules |
| `test-alerts` | one marked sample of every alert, without mentions, to every destination regardless of `min_severity` |
| `telegram-chats` | lists the chats the Telegram bot was added to, with their IDs (via `getUpdates`, which keeps updates for 24 hours) |

`telegram-chats` was added while writing this spec. Finding a group's chat ID is the hardest setup step for Telegram.

## 6. Preset bots

Presets are shipped as data in the package. Owners refer to them by key. Each entry has key, name, category, **bot user ID** (the ID the watcher looks up), application ID where it differs, status page, source URLs and the date checked.

Checked on 7 Dec 2026 in three ways:
1. the bot's own website or docs (invite link `client_id`, or a link to its App Directory page)
2. Discord's App Directory page where one exists
3. Discord's public application endpoint (`/api/v10/applications/<id>/rpc`), which returns the app name and its bot user ID

All three agreed for every row.

| Key | Name | Category | Bot user ID | Source for the ID | Status page |
|---|---|---|---|---|---|
| `wick` | Wick | anti-nuke, anti-raid | 536991182035746816 | wickbot.com invite; App Directory | https://wickbot.com/status |
| `wick-premium` | Wick Premium | anti-nuke, anti-raid (paid instance) | 548410451818708993 | Discord application endpoint (no App Directory page) | https://wickbot.com/status |
| `good-knight` | Good Knight | anti-nuke, anti-raid, verification | 957481307405975552 | docs.goodknightbot.com invite; App Directory | none |
| `hashbot` | Hashbot | impersonation, anti-scam | 864148078733951006 | hashbot.com and hashbot.com/llms.txt; App Directory | https://status.hashbot.com |
| `hashbot-vision` | Hashbot Vision | anti-scam (images) | 1387269126514282609 | hashbot.com/llms.txt invite; App Directory | https://status.hashbot.com |
| `dm-disabler` | DM Disabler (Hashbot) | anti-scam (blocks unsolicited DMs) | 1223348495814230066 | hashbot.com/llms.txt; App Directory | https://status.hashbot.com |
| `beemo` | Beemo | anti-raid | 515067662028636170 | beemo.gg/invite; App Directory | none |
| `captcha-bot` | Captcha.bot | verification | 512333785338216465 | captcha.bot site config; App Directory | none |
| `double-counter` | Double Counter | alt-account detection, VPN blocking | 703886990948565003 | doublecounter.gg/invite; App Directory | none (status.doublecounter.gg doesn't resolve) |
| `security` | Security | anti-nuke, anti-raid, verification | 651095740390834176 | securitybot.gg/invite; App Directory | none |
| `security-premium` | Security Premium | as Security (paid instance) | 778607630515306497 | securitybot.gg/premium; Discord application endpoint | none |
| `daxeon` | Daxeon | anti-phishing, anti-scam | 934249180971552808 | daxeon.bot invite; App Directory | https://status.daxeon.bot |
| `xenon` | Xenon | server backups | 416358583220043796 | xenon.bot and docs.xenon.bot invite; App Directory | https://status.xenon.bot |
| `sapphire` | Sapphire | moderation, automod, logging | 678344927997853742 | sapph.xyz/invite; App Directory | https://sapph.xyz/status |
| `carl-bot` | Carl-bot | moderation, automod, logging | 235148962103951360 | carl.gg/invite; App Directory | none |
| `dyno` | Dyno | moderation, automod, logging | **155149108183695360** (application 161660517914509312) | dyno.gg/invite; App Directory | https://dyno.gg/status |
| `dyno-premium` | Dyno Premium | moderation, automod, logging (paid instance) | **168274283414421504** (application 168274214858653696) | dyno.gg premium page; Discord application endpoint | https://dyno.gg/status |
| `bleed` | Bleed | anti-nuke (multipurpose, paid) | 593921296224747521 | bleed.bot invite; Discord application endpoint | https://bleed.bot/status |

- **Name traps:**
  - Wick Premium's bot user is named "Wick" and Dyno Premium's is named "Dyno", so presets match on ID, never on name.
  - Security (securitybot.gg) and Daxeon (formerly "SecurityBot") are different bots.
- **Dyno** is the only preset whose bot user ID differs from its application ID. Custom bots must be given by bot user ID, which `discover` shows.
- **Suggested starting set** for the README: one anti-nuke bot (Wick or Security), one verification bot (Captcha.bot or Double Counter), Hashbot for impersonation, Xenon for backups, plus whatever moderation bot the server already relies on.
- **Not included:**
  - AltDentifier: merged into Double Counter, and its old domain now serves unrelated content
  - Zeppelin: no public invite to take an ID from
  - Bitdefender Scamio: a user-installed app that never joins a server
  - ProBot: site blocked automated checks
  - YAGPDB and MEE6: not security-first, IDs not checked
- **Keeping presets right:**
  - `check` fetches each watched bot's user over Discord's documented REST API and warns if it isn't a bot account.
  - A monthly CI job re-runs the three checks above against every preset and opens an issue when one drifts.
  - A unit test fails if any preset lacks a source URL or check date.

## 7. Architecture

A pure core and a thin I/O shell. Every decision is tested without Discord.

| Part | Job |
|---|---|
| `gateway` | The only module that imports discord.py. Turns gateway events and poll results into plain observations. |
| `core/incidents` | Observations in, alerts out. Each incident has one enum state, changed only by one transition function: **pending → open → clearing → closed**, and **pending → dropped** when a problem vanishes before it's posted. Unknown (state, event) pairs raise. Holds the timing rules of section 2. |
| `core/channels` | Watermark, sender keys, learn-or-check (section 3). |
| `core/grading` | Permissions to severity, for "bot added". |
| `alerts` | One structured `Alert` (severity, title, lines, links, whether to mention) and one renderer per destination: Slack mrkdwn, Telegram HTML, Discord markdown. User-controlled text is escaped per format at render time, so no markup is converted between formats. |
| `delivery` | One persisted outbox per destination, each with its own worker, order and backoff, so a slow destination never delays another. |
| `store` | SQLite on `/data`, WAL mode, one writer, and a schema version. Before a migration the file is copied to `<name>.bak-<version>`. Migrations only go forward. |
| `config` | Loads YAML (safe loader), resolves environment variables, validates. |
| `cli` | The commands in section 5. |

- **Runtime dependencies:** discord.py and PyYAML. SQLite is in the standard library.
- **Python:** 3.12+.
- **Timing:** a poll runs every 2 minutes on its own timer, connected or not. Live events (audit-log entries, new messages) alert within seconds. The poll confirms removals over REST, sweeps channels and catches up anything missed. Durations within a run use the monotonic clock. Stored times are UTC.
- **Catch-up:** after every connect, and when an unavailable server returns, each server's audit log is read after the stored cursor (at most 500 entries). It looks for bots added and for removals of watched bots, and anything found posts, marked "found on catch-up". On the first start with no cursor, it looks back 10 minutes.
- **Sharding:** none. Self-hosted instances watch far fewer than 2,500 servers.

## 8. State and alert delivery

### What SQLite keeps

| Table | Contents | Kept until |
|---|---|---|
| `incidents` | open and clearing incidents only. Pending ones are re-observed within a poll after a restart. | closed |
| `channels` | watermark and first-watched time per channel | 30 days after the channel stops being watched |
| `usual_senders` | channel, sender key (user or webhook ID), last post time | 183 days after the last post |
| `audit_cursor` | last audit-log entry handled per server | the server leaves the config |
| `outbox` | rendered alerts not yet delivered, per destination | delivered, or given up after 24 h |
| `meta` | schema version, last fatal reason and time | |

### Destinations
- **Every destination** has its own outbox. An alert goes to each destination whose `min_severity` it meets; a "resolved" line follows its incident's severity. Delivery alerts and fatal alerts go to every other destination whatever its `min_severity`.
- **Slack:** incoming webhook. The `mention` is added to real HIGH alerts.
- **Telegram:**
  - The token is stripped of spaces, line breaks and a BOM, then must match `^\d+:[A-Za-z0-9_-]{30,}$`. Otherwise this destination stays off, and the other destinations get "Telegram destination not started: the token isn't a valid bot token", without the token. The token is part of the URL, so a malformed one would otherwise leak into error text.
  - Sent with `sendMessage`, HTML parse mode, link previews off. HIGH and MEDIUM notify; LOW and resolved are sent with `disable_notification`.
  - Above 4,096 visible characters the alert is cut with "…".
- **Discord webhook:**
  - The URL must be a `discord.com/api/webhooks/<id>/<token>` URL.
  - Content is cut at 2,000 characters.
  - `allowed_mentions` allows only `mention_role` (or the configured users), and only on real HIGH alerts.
- **Discord DM:**
  - The bot opens a DM with each listed user and sends the alert, with mentions disabled.
  - DMs need a shared server, and the recipient must allow DMs from server members. Discord's 50007 error counts as a refusal for that recipient.
  - Recommended: put the watcher and the recipients in a separate staff server, so DMs keep working when the watcher is removed from a watched server.

### Delivery failures
- **429:** wait `retry_after`, then retry. Other 5xx and network errors retry with backoff from 5 s up to 5 min.
- **Telegram "can't parse entities" (400):** resend that alert once as plain text.
- **Telegram `migrate_to_chat_id` (400):** resend to the new ID, use it for the rest of the run, and post MEDIUM asking for `chat_id` to be updated in the config.
- **Any other 4xx** is a refusal and isn't retried.
- **"Can't deliver to <name>"** (MEDIUM, to the other destinations, once) posts when a message is refused, or when the oldest undelivered message has waited 15 min. "<name> is delivering again" follows.
- **Logs** carry the destination name, the error type, the HTTP status and Telegram's `description`. Never a URL, token, exception text or repr.

## 9. Failures and restarts

- **Discord unreachable:** every server counts as can't-check, which posts MEDIUM after 15 min. Only a non-Discord destination can deliver that, which is why `check` warns when every destination runs through Discord.
- **Every destination failing:** heartbeat pings stop, so the external monitor alerts. They also stop while no server is watched, and while a posted can't-check incident is below every destination's `min_severity`. Other incidents never stop them.
- **Fatal:** HIGH once per reason per 24 hours (recorded in `meta`, so a crash loop under `restart: unless-stopped` doesn't spam), then exit with code 78. An invalid config can't alert anyone: it prints the error and exits with code 78.
- **Restart:**
  - Open incidents load from SQLite, and the first poll reconciles them. A problem that's gone posts "resolved" after its clear grace; one that's still there isn't posted again.
  - Channel reads resume from their watermarks.
  - The audit cursor catches up on what happened while the watcher was down.
  - The startup notice lists what was carried over.
- **Logs:** stdout, one line per event: alert titles and IDs only, never member names. Names go only to the destinations.

## 10. Security policy (draft)

The playbook's Full tier wants `SECURITY-POLICY.md` written only after the maintainer confirms its rules. The maintainer approved this list in the design review. The file itself is written at build time.

1. Secrets (Discord token, webhook URLs, Telegram token, heartbeat URL) come only from environment variables. They never appear in config, logs, alerts, error text or exception output.
2. The bot requests only the intents and permissions its enabled modules need. Never Message Content, Server Members, Administrator, any Manage permission, or Send Messages in watched servers.
3. It never reads message content, embeds or attachments.
4. It stores only IDs, timestamps and alert text, each with the retention in section 8. Logs carry IDs and titles, never names.
5. All user-controlled text (names, nicknames, channel and webhook names) is escaped for each destination. Discord sends allow only the configured mention. Links point only to discord.com messages and configured status pages.
6. No HTTP listener and no Discord commands. The only inputs are gateway events, REST answers and the local config file.
7. Outbound calls go only to Discord, the configured destinations, the heartbeat URL and status pages: https only, 10 s timeout, 1 MB response cap.
8. A failure to deliver an alert is itself alerted, on the other destinations and by stopping heartbeat pings.
9. The container runs as non-root with a read-only root filesystem and writes only to `/data`. The base image is pinned by digest, dependencies are pinned with hashes, and GitHub Actions are pinned to commit SHAs.
10. Every preset bot ID carries its source URL and check date, and a test fails if one is missing.

## 11. Verification

- **Unit tests** cover the pure core: incidents, channels, grading, renderers, config validation, preset data.
- **Property tests (Hypothesis):**
  - no sequence of events reaches an invalid incident state (`RuleBasedStateMachine`)
  - no channel message is handled twice
  - anything after a watermark is checked, never learned
  - no rendered name produces a working mention, link or markup in any destination format
- **Secrets:** tests use tokens and URLs containing a BOM and a line break, and assert that none appears in any log line or rendered alert.
- **Gateway tests** use a fake gateway that replays events, including a reconnect that answers a pending member lookup with an empty list.
- **The repo's `verify` skill** (written at build time with `/eng:verify-setup`) runs against a test server with a real bot:
  - kick a preset bot
  - take a bot offline
  - post from a new account in a read-only channel
  - add a bot with manage-level permissions
  - restart mid-incident
  - run `test-alerts`
- **Feature map:** one row per module and per destination.
- **CI, on every PR:**
  - ruff and pyright
  - tests on Python 3.12 and 3.13
  - a secret scan
  - zizmor and actionlint
  - an image build plus a smoke run of `community-watcher check` with the example config inside the container

  Actions are pinned to SHAs with minimal `permissions:`, and Dependabot is on for pip, Docker and Actions.

## 12. Release and packaging

- **Image:** `ghcr.io/redzindev/community-watcher`, built by CI from signed `v*` tags. It's multi-arch (amd64 and arm64), with an SBOM and build provenance attestation.
- **Repo contents:**
  - `Dockerfile` and `docker-compose.yml`, with a named volume for `/data` and `restart: unless-stopped`
  - `config.example.yaml`
  - `CHANGELOG.md`
  - Apache-2.0 `LICENSE` and `NOTICE`
  - a README covering setup, permissions per module, what is stored and for how long, and a one-page hosting guide for a VPS or Railway

  The README's setup steps are: create the Discord app, turn on the intents, invite the bot with the `permissions` URL, run `discover`, write the config, run `check`, then run `test-alerts`.
- **A bad release can't be pulled back from users' machines,** so:
  - migrations copy the database first
  - the CHANGELOG lists every migration
  - the previous image tag stays available, so owners can roll back to it

## 13. Done means

- **Permissions:** with every module on, `permissions` prints exactly Guilds, Guild Moderation, Guild Presences and Guild Messages, and an invite integer equal to View Audit Log + View Channel + Read Message History. A test asserts both. Turning a module off drops what only it needed.
- **In the test server:**
  - a kicked preset bot posts HIGH, with who kicked it, to each destination within 10 s
  - a bot offline for 10 min posts one MEDIUM
  - a restart mid-incident posts nothing new
  - a new account posting in a read-only channel posts HIGH within 10 s live, or within 2.5 min via the sweep
  - adding a bot with Ban, Kick and Manage Roles posts HIGH
- **Heartbeat:** `docker stop` makes the external heartbeat monitor alert within its grace period.
- **Secrets:** no token or webhook URL appears in any log line or alert in the test suite.
- **Setup:** `discover` against the test server prints a config that `check` accepts unchanged.

## 14. Risk tier

The playbook's tier is **Full**, recorded in `.claude/playbook.json`:
- **Condition 2:** it keeps other people's personal data in its own storage. That's Discord user IDs of usual senders and alert text with names in the outbox (section 8).
- **Condition 5:** a bad release can't be undone within an hour. That covers published container images and database migrations on users' machines (section 12).

It has no HTTP entry point (condition 1). It isn't multi-tenant while each owner runs their own instance (condition 4), but a hosted version would change that and needs a new triage.

## 15. Accepted limits

- A usual sender's compromised account, or anyone using a usual webhook's URL, can post without an alert. Catching that needs content checks and Message Content.
- A post made through a usual bot's dashboard, with no slash command, counts as the bot.
- Threads aren't checked.
- Learning sees only messages still in the channel.
- When the watcher is removed from a server, it can't say who did it: it has lost that server's audit log.
- DMs need a shared server, and Discord-based destinations go quiet during a Discord outage. The startup warnings say so.

## 16. Later, not designed

- A hosted, multi-tenant version.
- Permission-change alerts for a single channel: a read-only channel is opened to everyone. (Alerts for role permissions were added during the build, see below.)
- Content-based phishing checks (would need Message Content).
- Watching threads.
- Slash commands or a web dashboard.

## Changes during build

- **Runtime dependencies (Task 1, 2026-12-07):** Explicitly declare `aiohttp>=3.9.0,<4.0` (already a transitive dependency of `discord.py`) in `pyproject.toml` for direct outbound HTTP calls (Slack, Telegram, Discord webhooks, status pages, heartbeat), and pin `discord.py>=2.4.0,<3.0` for `Message.interaction_metadata`.
- **Discord bot token env var & destination names (Task 3, 2026-12-07):** Added optional top-level `discord_token_env` (default `DISCORD_TOKEN`) so the bot token env var is explicit and configurable. Destinations that omit `name` receive a deterministic unique default name (`<type>`, or `<type>-<index>` when multiple destinations share a type), and duplicate destination names are rejected. `discord_webhook` accepts optional `mention_users` alongside `mention_role`.
- **50-message floor retention on first read (Task 7, 2026-12-07):** When first-read loads messages older than 183 days to satisfy the 50-message floor in a low-traffic channel, those senders are recorded with `last_post_at = now` so they remain usual for 183 days from first-read rather than being deleted by the next retention purge; messages within 183 days retain their actual `message.created_at`.
- **Offline mode for `check` (Task 11, 2026-12-07):** `community-watcher check` runs live Discord API checks (token, privileged intents, per-server permissions, watched bot accounts, and webhook/DM warnings) by default and accepts `--offline` to skip network calls for CI, unit tests, and container smoke runs against `config.example.yaml`.
- **Inline `CONFIG_YAML` env fallback for PaaS hosts (2026-12-08):** When neither `--config` nor `CONFIG_PATH` is set, the CLI accepts non-secret YAML configuration text from `CONFIG_YAML` (e.g. Railway Service Variables), passing it through the same strict schema validator that still requires all secrets to come from their dedicated environment variables.
- **Zero-YAML startup & server-owner-only `/setup` slash commands (2026-12-08, maintainer-approved deviation from §10 Rule 6 & §16):** When no `--config`, `CONFIG_PATH`, `CONFIG_YAML`, or `./config.yaml` is present, `community-watcher run`, `check`, and `test-alerts` boot in Zero-YAML mode from `DISCORD_TOKEN` plus optional flat environment variables (`SLACK_WEBHOOK_URL`, `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `DISCORD_ALERT_WEBHOOK`, `DISCORD_DM_USERS`, `HEARTBEAT_URL`, `WATCH_*`), auto-enrolling joined servers and detected security preset bots into SQLite (`meta` table) and defaulting to server-owner DM alerts if no external alert destination is configured. A guild-only `/setup` slash command group (`status`, `modules`, `bot-add`, `bot-remove`, `bot-detect`, `channels`, `alerts`, `test-alerts`) strictly gated on `guild.owner_id == interaction.user.id` hot-reloads the live runtime and delivery workers without restarts, logs every mutation, and emits a quiet `LOW` audit alert; all bot tokens and webhook URLs remain exclusively in host environment variables and never enter Discord or SQLite. `build_invite_url` adds the `applications.commands` OAuth2 scope (`scope=bot%20applications.commands`) while keeping the exact minimum server permissions integer (`66688`) and exact 4 gateway intents unchanged.
- **Trusted-server `/setup` boundary & Task 15 audit hardening (2026-12-13 – 2026-12-15):** Restricted `/setup`, command syncing, and Zero-YAML auto-enrollment to host-trusted servers (`WATCH_SERVERS` allowlist, or Discord app owner / accepted non-read-only team members when `WATCH_SERVERS` is unset), added 60 s cooldown on `/setup test-alerts`, enforced mention token allowlists, pre-change `bypass_min_severity=True` audit alerts, and added hash-pinned `requirements-build.lock` + `--no-build-isolation` in `Dockerfile` (omitting `VOLUME` for Railway compatibility).
- **Signed tag verification in `release.yml` (Task 18, 2026-12-15):** `.github/workflows/release.yml` runs a `verify-tag` job (`contents: read`) verifying via the GitHub API that pushed `v*` tags are GitHub-verified annotated signed tags (`object.type == "tag"` and `verification.verified == true`) before the `publish` job builds and pushes multi-arch GHCR images with SPDX SBOM and `actions/attest-build-provenance`.
- **People watch module (2026-12-23, maintainer-approved):** Added `people_watch` (on by default in Zero-YAML via `WATCH_PEOPLE_WATCH`; off in YAML unless `modules.people_watch: true`) with per-server `people:` user IDs and `/setup people add:<user> remove:<text>` (typed user IDs plus suggestions; non-members, bots, and a 26th person refused; at most 25 per server). Kicked/banned watched people alert HIGH with mention and actor attribution; an unreadable audit log says `gone; the audit log couldn't be read, so it may be a kick or a ban` (MEDIUM); leaving or pruning alerts MEDIUM without mention; role changes list added/removed roles and actor and take severity from `grade_bot_permissions` over changed-role permissions in either direction (no known changed-role permissions -> MEDIUM); returning to the server posts the usual `[RESOLVED]` message. A newer kick/ban audit entry replaces an open incident (including a posted left) and posts HIGH; the same or older entry stays silent. Catch-up alerts include the entry's `YYYY-MM-DD HH:MM UTC` time. It stores only watched user IDs in existing per-server `/setup` state (no new table/migration) and never puts watched people in the presence query; see `SECURITY-POLICY.md` section 4 for stored/not-watched details. Removing a person or disabling the module closes their open incident without a "back" message; deleting a role is not reported per person. It adds no new intents or permissions (still exactly 4 intents and integer `66688` with every module on).
- **Access watch module (2026-12-27):** Added `access_watch` (on by default in Zero-YAML via `WATCH_ACCESS_WATCH`; off in YAML unless `modules.access_watch: true`; `/setup modules access_watch`), which takes two alerts out of "Later", so the owner hears of an attacker who is still setting up. It reads four more kinds of audit-log entry through the existing cursor, catch-up and retries: `role_create`, `role_update`, `webhook_create` and `webhook_update`. No new intent or permission (still exactly 4 intents and integer `66688`) and nothing new stored.
  - Roles: alerts only when a role gains Administrator or a manage-level permission it couldn't use before. `grade_bot_permissions` grades everything the role can do afterwards, so permissions given one at a time weigh as much as the same ones at once. @everyone and the configured member role are always HIGH. The role that comes with a bot is left to `bot_added` when that module is on, but only if the bot joined within 3 seconds of it, isn't watched, and the role can still do as much: a bot that was already there can get such a role when its invite link is opened again with more permissions.
  - Webhooks: alerts when one is created or moved to another channel. HIGH in an announcement, read-only or included channel, otherwise MEDIUM by a person and LOW by a bot. Other changes to a webhook say nothing: whoever has its link can already post under any name and picture.
  - Bursts: at most 4 alerts per 10 minutes for the same server, account, kind (webhook or role), and severity, with @everyone and the member role counted apart; the fourth says that more of the same aren't reported and until when. A permission that none of them named is still reported, so decoys can't hide a new kind of permission. A fifth equal change, such as one more Administrator role, is only in the audit log. The count is in memory only, so a restart can bring more alerts, never fewer.
  - The changes are taken from the audit entry as Discord sent it, and only the name, permissions, channel and type: a webhook's entry can hold its token. Role, webhook and channel names are quoted in the alert so they can't pass for the text around them.
- **Hidden channels (2026-12-31):** Since 16 November 2026 the gateway sends channels a bot can't view with a stand-in name and overwrites and the flag `CHANNEL_OBFUSCATED` (`1 << 17`); the REST list leaves them out. discord.py 2.7.1 drops the flag and has no event with the raw data, so `DiscordPyClient` wraps the `GUILD_CREATE`, `CHANNEL_CREATE` and `CHANNEL_UPDATE` handlers in discord.py's private event table and reads it there. If a later discord.py has no such table, the client fails when it is made, not silently.
  - A hidden channel stays watched if its row in `channels` says it was watched, if it is reported already, or if it is included by hand. It counts as a failed check, so it raises `channel_unwatchable`. Excluded channels never do. The same goes for a watched channel the watcher may not view according to the roles and overwrites it knows, because Discord doesn't document what it sends, or when, if a role change takes the view away.
  - Other hidden text and announcement channels are only counted, in the startup notice and `/setup status`. The watcher can't know what they were, and most servers have private channels.
  - When it can be viewed again, the usual rules decide whether it is watched, and the next sweep starts at the stored watermark. If it isn't watched any more, the closing message says "no longer watched" instead of "readable again".
  - The startup notice and `/setup status` count only channels the watcher can read as watched.
- **Dangerous roles given to anybody (2026-12-31, maintainer-approved):** `access_watch` also reads `member_role_update` for people who aren't watched. The entries were read already, so there is no new intent, permission, setting or stored data.
  - It alerts on the added roles with a graded permission that neither @everyone nor the configured member role has, and on added roles whose permissions are unknown (at least MEDIUM). Removed roles say nothing. `grade_bot_permissions` grades the roles together, by what they allow now. On catch-up, if a later entry on the same page changed a role's permissions, it goes by what the role allowed when it was given. Whether the person could do it already isn't checked, like for watched people.
  - One alert per event: a watched person's change is left to `people_watch` when that module is on, and the role Discord makes for a bot is left to `bot_added` and `role_create`.
  - The burst limit counts these alerts apart from other role changes, per server, account and severity, and roles with unknown permissions apart from the rest. A bot that gives one such role to 200 people sends 4 alerts per 10 minutes. These alerts are made one at a time, and the limit is checked before the names are looked up.
  - An added role the watcher doesn't know yet is looked at again after the settle delay, because a new role can arrive a moment after the entry.
  - Limit: it goes by the audit log, so a role given without an entry there isn't seen.
