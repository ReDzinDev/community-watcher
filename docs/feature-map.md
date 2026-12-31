# Feature Map

Tracks every module, alert destination, and cross-cutting capability against its implementation, automated tests, and live test-server verification (Spec section 13).

## Modules

| Area | Implementation | Automated Tests | Spec §13 Live Check | Live Status |
|---|---|---|---|---|
| **Bot watch — removal (live + poll + audit catch-up)** | `src/community_watcher/gateway.py`, `src/community_watcher/core/incidents.py`, `src/community_watcher/presets.yaml` | `tests/test_incidents.py`, `tests/test_gateway.py`, `tests/test_audit_sim.py`, `tests/test_presets.py` | Kick watched preset bot → HIGH with kicker within 10 s; re-add → 1 resolved | Pending Task 17 |
| **Bot watch — offline & flapping** | `src/community_watcher/gateway.py`, `src/community_watcher/core/incidents.py` | `tests/test_incidents.py` (Hypothesis 1,000 examples), `tests/test_gateway.py` | Watched bot offline 10 min → 1 MEDIUM; restart mid-incident → no duplicate | Pending Task 17 |
| **Bot added (permission grading)** | `src/community_watcher/core/grading.py`, `src/community_watcher/gateway.py` | `tests/test_grading.py`, `tests/test_gateway.py`, `tests/test_audit_sim.py` | Add bot with Ban + Kick + Manage Roles → HIGH with adder & permissions | Pending Task 17 |
| **Channel watch (unusual sender)** | `src/community_watcher/core/channels.py`, `src/community_watcher/gateway.py` | `tests/test_channels.py` (Hypothesis 1,000 examples), `tests/test_gateway.py`, `tests/test_hidden_channels.py` | New sender in read-only/announcement channel → HIGH within 10 s live (2.5 min sweep); watched channel hidden from the watcher → 1 MEDIUM after 5–14 min, 1 RESOLVED when it is back | Pending Task 17 |
| **People watch (moderators/admins)** | `src/community_watcher/core/incidents.py`, `src/community_watcher/gateway.py`, `src/community_watcher/setup_state.py`, `src/community_watcher/config.py` | `tests/test_people_watch.py`, `tests/test_gateway.py`, `tests/test_config.py`, `tests/test_setup_state.py`, `tests/test_cli.py` | Kick watched person → HIGH with actor; leave → MEDIUM ("left, or was removed by a prune"); role change → graded alert; return → `[RESOLVED]`; real discord.py audit objects covered | Pending Task 17 |
| **Access watch (webhooks, role permissions and roles given)** | `src/community_watcher/gateway.py`, `src/community_watcher/core/grading.py`, `src/community_watcher/core/bursts.py`, `src/community_watcher/setup_state.py`, `src/community_watcher/config.py` | `tests/test_access_watch.py`, `tests/test_gateway.py`, `tests/test_setup_state.py`, `tests/test_live_test.py` | Webhook created or moved → 1 alert with who and where, never its link; role gains or is created with dangerous permissions, or is given to anybody → 1 graded alert with who and which; the same role given to 200 people → 4 alerts; harmless edits → nothing; the same after an outage | Pending Task 17 |
| **Watcher health & audit catch-up health** | `src/community_watcher/health.py`, `src/community_watcher/gateway.py`, `src/community_watcher/cli.py` | `tests/test_health.py`, `tests/test_gateway.py`, `tests/test_hidden_channels.py`, `tests/test_cli.py` | Startup notice lists carried-over incidents; `docker stop` triggers heartbeat alert | Pending Task 17 |
| **CLI (`run`, `discover`, `check`, `permissions`, `test-alerts`, `telegram-chats`)** | `src/community_watcher/cli.py`, `src/community_watcher/config.py` | `tests/test_cli.py`, `tests/test_config.py` | `permissions` prints 4 intents + `66688`; `discover` output passes `check` unchanged | Pending Task 17 |
| **Zero-YAML startup & trusted-server `/setup`** | `src/community_watcher/setup_state.py`, `src/community_watcher/gateway.py`, `src/community_watcher/store.py` | `tests/test_setup_state.py`, `tests/test_gateway.py`, `tests/test_cli.py` | Non-owner rejected; owner changes persist across restart; zero secrets in Discord/DB | Pending Task 17 |
| **SQLite persistence & retention** | `src/community_watcher/store.py`, `src/community_watcher/setup_state.py` | `tests/test_store.py`, `tests/test_setup_state.py`, `tests/test_people_watch.py` | Restart preserves open incidents, channel watermarks, audit cursor, and `/setup` state (including watched-people user IDs only, no `people` migration) | Pending Task 17 |

**Storage and non-watch limits:** `people_watch` stores only watched user IDs in existing per-server `/setup` state and action/actor-ID/entry-ID/time/catch-up details in existing incident records (no new table or migration); watched people are never included in the presence query. `access_watch` stores nothing of its own. See `SECURITY-POLICY.md` section 4 for the full storage/retention rules, what is not stored or watched, and the deleted-role limit.

## Alert Destinations & Heartbeat

| Destination | Implementation | Automated Tests | Spec §13 Live Check | Live Status |
|---|---|---|---|---|
| **Slack (incoming webhook)** | `src/community_watcher/alerts/render.py`, `src/community_watcher/delivery/slack.py`, `src/community_watcher/delivery/outbox.py` | `tests/test_alerts.py` (Hypothesis 1,000 examples), `tests/test_delivery.py`, `tests/test_cli.py` | `test-alerts` delivers 5 `[TEST]` samples without pings; HIGH alerts include configured mention | Pending Task 17 |
| **Telegram (`sendMessage` HTML + plain fallback + chat migration)** | `src/community_watcher/alerts/render.py`, `src/community_watcher/delivery/telegram.py`, `src/community_watcher/delivery/outbox.py` | `tests/test_alerts.py`, `tests/test_delivery.py`, `tests/test_cli.py` | `telegram-chats` finds chat ID; `test-alerts` delivers 5 `[TEST]` samples without pings | Pending Task 17 |
| **Discord webhook** | `src/community_watcher/alerts/render.py`, `src/community_watcher/delivery/discord_webhook.py`, `src/community_watcher/delivery/outbox.py` | `tests/test_alerts.py`, `tests/test_delivery.py`, `tests/test_health.py` | `test-alerts` delivers 5 `[TEST]` samples; warns if webhook points into watched server | Pending Task 17 |
| **Discord DM** | `src/community_watcher/alerts/render.py`, `src/community_watcher/delivery/discord_dm.py`, `src/community_watcher/gateway.py` | `tests/test_alerts.py`, `tests/test_delivery.py`, `tests/test_health.py` | `test-alerts` delivers DMs without mentions; warns if recipient shares no unwatched server | Pending Task 17 |
| **External heartbeat (dead-man's switch)** | `src/community_watcher/health.py`, `src/community_watcher/cli.py` | `tests/test_health.py`, `tests/test_cli.py` | Pings after polls; stops when all destinations fail or after `docker stop` | Pending Task 17 |

## Automated Baseline Verification Log

| Date | Commit | Checks | Result |
|---|---|---|---|
| 2026-12-14 | `54821c2` | `ruff check .`, `ruff format --check .`, `pyright`, `pytest -q`, Hypothesis 1,000-example CI profile | PASS: ruff 0, pyright 0, 225 passed (1 skipped, 3 xfailed), 37/37 Hypothesis CI passed |
| 2026-12-16 | `fix/audit-p1-p2-release-prep` (off `a12b707`) | `ruff check .`, `ruff format --check .`, `pyright`, `pytest -q`, zizmor, actionlint | PASS: ruff 0, format 52 files clean, pyright 0, 260 passed (1 skipped, 3 xfailed), zizmor 0 findings, actionlint 0 |
