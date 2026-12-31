---
name: verify
description: Verify community-watcher locally (lint, types, tests, container) and against a real Discord test server per Spec section 11 and section 13.
---

# Verify community-watcher

Run automated checks first on the latest commit, then run the live test-server checks for Task 17 ("Done means"). Record measured timings and dates in `docs/feature-map.md`.

## 1. Automated verification (local)

Run every command from the repository root and confirm zero errors:

```bash
ruff check .
ruff format --check .
pyright
pytest -q
pytest -q --hypothesis-profile=ci tests/test_incidents.py tests/test_channels.py tests/test_alerts.py
```

### Key invariants asserted by the suite
- `tests/test_cli.py::test_only_gateway_imports_discord`: only `gateway.py` imports `discord`.
- `tests/test_cli.py::test_permissions_all_modules_prints_four_intents_and_66688`: exact 4 intents (`Guilds`, `Guild Moderation`, `Guild Presences (privileged)`, `Guild Messages`) and exact invite permissions integer `66688` (`128 + 1024 + 65536`), with each disabled module dropping only what it needed.
- `tests/test_presets.py`: all 18 presets have 15–21 digit IDs, source URLs, and check dates; Dyno and Dyno Premium watch bot user IDs.
- `tests/test_alerts.py`, `tests/test_delivery.py`, `tests/test_cli.py`, `tests/test_setup_state.py`: synthetic secrets with BOM and CRLF never appear in logs, alerts, or SQLite `/setup` state.
- `tests/test_audit_sim.py`: randomized audit-log catch-up state machine verifies no missed entries across reconnects, page caps, skipped entries, and failures.
- `tests/test_packaging.py`: digest-pinned multi-stage `Dockerfile`, non-root user, read-only `docker-compose.yml`, SHA-pinned CI actions, Dependabot cooldown, narrowed `AND` gitleaks allowlist.

### Container smoke check (where Docker is installed)

```bash
docker build -t community-watcher:verify .
docker run --rm --entrypoint id community-watcher:verify -u   # must not be 0
docker run --rm --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  -v cw-verify-data:/data \
  -e DISCORD_TOKEN=dummy \
  -e SLACK_WEBHOOK_URL=https://example.invalid/slack \
  -e TELEGRAM_BOT_TOKEN=dummy \
  -e DISCORD_ALERT_WEBHOOK=https://discord.com/api/webhooks/111111111111111111/dummy \
  -e HEARTBEAT_URL=https://example.invalid/heartbeat \
  community-watcher:verify check --offline --config /app/config.example.yaml
docker volume rm cw-verify-data
```

## 2. Live test-server checks (Spec sections 11 & 13)

Requires:
- A test Discord server with at least one preset bot (e.g. Wick or Beemo), a read-only announcement/rules channel, and a second test account to act as kicker / bot-adder / unusual sender.
- Real test alert destinations (Slack webhook, Telegram bot + group, Discord webhook in a *separate* server, Discord DM recipient in a shared unwatched server) and a dead-man's-switch URL (e.g. healthchecks.io).

The [live test kit](../../../docs/live-test.md) runs these checks, does what a second person would have to do, and measures the times. It needs about 40 minutes and says which checks it can't do. Use it instead of doing the list by hand.

Record the observed timings and the date in `docs/feature-map.md`:

1. **Permissions & Invite:**
   - Run `community-watcher permissions --application-id <APP_ID>`.
   - Confirm output lists only the 4 intents and `permissions=66688`, and invite the bot using that exact URL.
2. **Setup (`discover` → `check`):**
   - Run `community-watcher discover > test-config.yaml` (gitignored / outside repo).
   - Run `community-watcher check --config test-config.yaml` unchanged and confirm exit `0`.
3. **Test alerts (`test-alerts`):**
   - Run `community-watcher test-alerts --config test-config.yaml`.
   - Confirm every destination receives all 5 `[TEST]` samples with **no pings/mentions**.
4. **Kick a preset bot (target: HIGH within 10 s):**
   - With `community-watcher run` active, kick a watched preset bot using the second account.
   - Confirm HIGH alert with mention arrives at every destination within 10 s naming the kicker, then re-add the bot and confirm one `[RESOLVED]` notice.
5. **Take a bot offline (target: 1 MEDIUM after 10 min):**
   - Take a watched custom/test bot offline and keep it offline past `offline_after` (10 min).
   - Confirm exactly one MEDIUM alert (with Discord status / bot status page link if configured), and one `[RESOLVED]` notice after 10 min back online.
6. **Restart mid-incident (target: nothing duplicate):**
   - While an incident is open, restart the container/process.
   - Confirm the LOW startup notice lists the carried-over incident and **no duplicate open alert** is posted.
7. **Unusual sender in a read-only channel (target: HIGH within 10 s live / 2.5 min sweep):**
   - Temporarily allow the second account to post once in a watched read-only or announcement channel (or post as a new webhook).
   - Confirm HIGH alert with mention, sender details, jump link, and guidance note within 10 s (or within 2.5 min if live event was suppressed to test sweep).
8. **Bot added with manage-level permissions (target: HIGH):**
   - Add a test bot granting Ban Members, Kick Members, and Manage Roles.
   - Confirm HIGH alert with mention naming who added it and listing the manage-level permissions.
9. **Heartbeat (`docker stop`):**
   - Stop the running container (`docker stop`).
   - Confirm the external heartbeat monitor alerts after its configured grace period.
10. **Secrets audit:**
    - Search container stdout logs and delivered alert messages for any substring of `DISCORD_TOKEN`, webhook URLs, `TELEGRAM_BOT_TOKEN`, or `HEARTBEAT_URL`. Confirm zero matches.
11. **Zero-YAML & `/setup` sanity check (if using Zero-YAML mode):**
    - Boot with only `DISCORD_TOKEN` (+ optional alert env vars).
    - Confirm a non-owner admin is rejected by `/setup`, the trusted server owner can run `/setup status`, `/setup bot-detect`, and `/setup test-alerts` (rate-limited to 1/60s), changes survive restart, and no secret appears in Discord replies or SQLite.
12. **Watched people:**
    - Watch the second account with `/setup people add`.
    - Change its roles, kick it, let it join again and leave. Confirm a HIGH alert for the kick and for a powerful role, naming who did it, one `[RESOLVED]` notice when it is back, and a MEDIUM alert when it leaves.
13. **Webhooks:**
    - Create a webhook in an ordinary channel and one in a read-only channel, then move the first one there. Confirm one alert each, naming who did it and the channel (HIGH for the read-only channel), and never the webhook's link or token.
    - Rename a webhook. Confirm no alert.
    - Create one while the watcher is stopped, start it again, and confirm one alert marked "Found on catch-up".
14. **Role permissions:**
    - Create a role with Administrator, and give an existing role Kick Members, then more. Confirm one alert each, naming who did it, the role and the permissions gained.
    - Give the role with Administrator to somebody who isn't a watched person. Confirm one HIGH alert naming who got it, who gave it and the role.
    - Change a role's name and colour, and take a permission away. Confirm no alert.
    - Give a role a permission while the watcher is stopped, start it again, and confirm one alert marked "Found on catch-up".
15. **Channel hidden from the watcher:**
    - Take View Channel away from the watcher in a read-only channel it watches. Confirm one MEDIUM alert after 5 to 14 minutes that says the channel is hidden, and none after a restart.
    - Give it back. Confirm one `[RESOLVED]` notice after 5 to 14 minutes.
