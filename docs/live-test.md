# Live test

The live test shows that Watcher works on the real Discord. Run it before a release. It takes about 45 minutes, plus about 15 minutes to prepare the first time. Your own part is about 10 minutes of clicking and typing in 16 short steps. The rest is waiting.

A small program does the work: it starts Watcher, and a second bot (the helper) changes roles, gives Watcher a powerful one for a moment, creates webhooks, kicks, posts and goes offline. The program looks for Watcher's alert after each action and measures how long it took.

## Before you start

You need a second Discord account (without one, five checks are skipped) and a computer with Python 3.12 or newer and this repository. Install it once, from the root of the repository. In PowerShell on Windows:

```powershell
py -3 -m venv .venv
.venv\Scripts\python -m pip install --require-hashes -r requirements.lock -r requirements-build.lock
.venv\Scripts\python -m pip install --no-build-isolation --no-deps -e .
```

On Linux or macOS, use `python3 -m venv .venv` and `.venv/bin/python` instead.

1. **Test server** (2 min). Create a new, empty server with your own account and let your second account join. Turn on Developer Mode in Discord's settings (Advanced), right-click the server and copy its ID. The helper kicks people here, so never use a server that matters.
2. **Alert server** (2 min). Create another server with one text channel, for example `#alerts`. In the channel's settings, under Integrations, create a webhook and copy its link.
3. **Watcher's bot** (2 min). In the [Developer Portal](https://discord.com/developers/applications), create an application. On its Bot page, turn on **Presence Intent**, leave the other two off, and copy its token (**Reset Token** shows a new one, once).
4. **Helper bot** (2 min). Create a second application with the same account. On its Bot page, turn on **Message Content Intent** and copy its token the same way. The helper needs it to read the alerts.
5. **Heartbeat** (2 min, optional). At a service such as healthchecks.io, create a check that expects a ping every 3 minutes, with 1 minute of grace. Copy its ping link.
6. **Slack and Telegram** (optional). A Slack webhook link, or a Telegram bot token and a chat ID.

Put each token and link in a text file of its own, outside the repository, with nothing else in it. Never paste one into a chat, a command or an issue.

## Run it

From the root of the repository, on one line (on Linux or macOS with `.venv/bin/python`). Keep the quotes, in case a path has a space in it:

```text
.venv\Scripts\python -m scripts.live_test --server ID --watcher-token-file "FILE" --helper-token-file "FILE" --alert-webhook-file "FILE"
```

For the heartbeat, add `--heartbeat-file "FILE"`. For Slack, add `--slack-webhook-file`. For Telegram, add `--telegram-token-file` and `--telegram-chat`.

It first prints a link that adds the helper to the alert server. After that, each step is written in the alert channel, with a ping for you. Open that channel and follow it. A step that asks a question has ✅ and ❌ below it (4, 7, 11, 12 and 16) and waits for your click with the owner's account.

If it can't start or has to stop, the window you started it in says why. Errors of Watcher itself are in `watcher.log`, in the folder of the run (see "The result").

## Your steps

| Step | What you do | What you should see | Time |
|---|---|---|---|
| 1 | Add Watcher to the test server | Five `[TEST]` alerts, then "Watching ..." | 30 s |
| 2 | `/setup people add`, pick your second account | "Watcher setup updated" | 20 s |
| 3 | Add the helper bot to the test server | A HIGH alert about the new bot | 30 s |
| 4 | Confirm the test server and who will be kicked with ✅ | | 10 s |
| 5 | `/setup bot-add`, pick the helper bot | "Watcher setup updated" | 20 s |
| 6 | Give your second account a role with Administrator | A HIGH alert about the person, and one about the role if you just made it | 1 min |
| 7 | As your second account, `/setup status` | It answers that only the server owner can | 1 min |
| 8 | Add the security bot (Beemo) | A LOW alert about the new bot | 30 s |
| 9 | `/setup bot-detect` | "Watcher setup updated" | 10 s |
| 10 | `/setup test-alerts` | Five `[TEST]` alerts | 10 s |
| 11 | `/setup status` | The person and both bots, no token or link | 30 s |
| 12 | Look for the same alert in your direct messages, Slack and Telegram | One copy in each | 30 s |
| 13 | Add the security bot again | "... is back" within 6 minutes | 30 s |
| 14 | Join again with your second account | "... is back" within 6 minutes | 30 s |
| | Wait about 10 minutes for the offline check | Two MEDIUM alerts (the helper is offline, a channel can't be watched), then a restart | |
| 15 | Leave the server with your second account | A MEDIUM alert within 6 minutes | 20 s |
| | Wait about 20 minutes | Two RESOLVED alerts | |
| 16 | Watcher is stopped: wait for your heartbeat service's warning | A warning within about 5 minutes | 5 min |

If the helper's role is too low to kick, one more step asks you to drag it to the top.

A step that isn't done within 15 minutes is skipped. Its checks say "not run" and the rest goes on.

## The result

The table is printed at the end and saved as `results.md` and `results.json` in `data/live-test/<date>/`, which Git ignores. Both leave out names, IDs and secrets. The exit code is 0 only if every check passed that the kit can do. It is 1 if one didn't, also when you left out an optional part such as Slack, and 2 if the test didn't start.

| Result | Meaning |
|---|---|
| passed | The right alert came once, in time |
| late | It came after the allowed time |
| missing | It never came |
| duplicate | It came more than once |
| wrong | It came, but with the wrong content, or you answered no |
| couldn't look | The kit couldn't read the alerts long enough to tell |
| not run | A step was skipped, or something needed for it wasn't set up |
| not testable by a bot | See below |

Copy the times and the date into [the feature map](feature-map.md). The other files in the folder, `watcher.log`, `watcher-data` and `discovered.yaml`, hold IDs and names. Delete them when you no longer need them.

Afterwards, reset both bot tokens, and delete the two servers or keep them for the next run. The helper leaves the test server by itself but stays in the alert server. To run it again, first remove Watcher and the security bot from the test server.

## Safety

- The helper changes things only in the server you name with `--server`. It refuses one with more than 8 members, one you don't own, and any run while it is in a third server. It asks you to confirm the server's name before its first change and counts the members again before each kick.
- It never kicks you, the owner.
- If you answer no at step 4, it changes nothing and leaves the server.
- Its roles and channels are called `cw-live-...`. It deletes them at the end, also after an error, and leaves the test server. If the program is killed, the next run deletes them.
- Watcher gets only the settings it needs, not the rest of your environment.

## What it can't test

- **An announcement channel.** Only servers with Community turned on have one. Watcher treats it like the read-only channel that is tested.
- **The container.** Watcher runs from the checkout. CI builds the image and runs `check` in it. The heartbeat check stops the program instead of using `docker stop`.
- **Secrets in `/setup` replies.** Only the person who typed the command sees them. The unit tests cover this, and step 11 asks you to look.
- **Times in direct messages, Slack and Telegram, and of the heartbeat warning.** You confirm that they arrive. The kit doesn't measure how fast.
- **A ping on your phone.** Watcher pings the helper's own role in the alert server.
