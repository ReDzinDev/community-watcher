"""A simulated Discord and watcher process for tests of the audit-log path.

`AuditWorld` holds Discord's side (audit logs that grow, live events queued for delivery,
permissions, failures) and drives a real `WatcherRuntime` and the real `DiscordPyClient`
event handlers against the fake backend. Every REST read is a point where another task can
run, and it records which entries the watcher handled so the rule can be checked:

Every audit-log entry of a watched action type that Discord holds, from 10 minutes before
first start onward, is handled at least once or reported by the "could not be processed"
alert. Duplicates are fine across a restart; a silent skip never is.

The 10-minute first-start lookback is anchored to the host wall clock. A host clock running
ahead at first start is a known limitation: entries inside the shifted window can be skipped.
State machines pass `allow_skew_window=True` to exclude that narrowed window while still
checking the rest of the promise; a deterministic xfailed test in test_audit_sim.py pins the
true-bound limitation.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import random
import re
from bisect import bisect_right
from collections.abc import Coroutine
from dataclasses import dataclass
from itertools import islice
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import discord

from community_watcher.alerts.model import Alert
from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
    SlackAlertConfig,
    WatchedBotConfig,
)
from community_watcher.core.channels import VIEW_AUDIT_LOG_BIT, VIEW_CHANNEL_BIT
from community_watcher.gateway import (
    AUDIT_CATCHUP_LIMIT,
    AUDIT_CATCHUP_MAX_PAGES,
    AUDIT_ENTRY_MAX_ATTEMPTS,
    AUDIT_FIRST_START_LOOKBACK,
    SEEN_AUDIT_IDS_MAX,
    AuditEntry,
    DiscordPyClient,
    MemberDetails,
    MemberLookupOutcome,
    PresenceState,
    SelfMemberSnapshot,
    WatcherRuntime,
    utc_to_snowflake,
)
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

UTC = dt.UTC
SERVER_IDS = ("111111111111111111", "222222222222222222")
WATCHER_ID = "999000000000000001"
WATCHER_ROLE = "300000000000000001"
BOT_ID = "536991182035746816"
POLL_SECONDS = 120.0
DRAIN_TICKS = 40
WATCHED_KINDS = ("bot_add", "kick", "ban", "integration_delete")
ENTRY_KINDS = (*WATCHED_KINDS, "other", "untyped")
_LIVE_ACTIONS: dict[str, discord.AuditLogAction] = {
    "bot_add": discord.AuditLogAction.bot_add,
    "kick": discord.AuditLogAction.kick,
    "ban": discord.AuditLogAction.ban,
    "integration_delete": discord.AuditLogAction.integration_delete,
    "other": discord.AuditLogAction.channel_create,
}


class SimFailure(RuntimeError):
    """A failure the simulation injected (Discord error, alert queue down, bad entry)."""


@dataclass
class _SimEntry:
    entry_id: str
    server_id: str
    kind: str
    created_at: dt.datetime
    entry: AuditEntry | None  # None: Discord holds it with no action type


class _SimBackend(FakeDiscordBackend):
    """The fake backend with holds and failures on the reads the audit path makes."""

    def __init__(self, world: AuditWorld) -> None:
        super().__init__(watcher_user_id=WATCHER_ID)
        self._world = world
        self.audit_fail: dict[str, int] = {}

    async def fetch_audit_logs(
        self,
        server_id: str,
        *,
        after_id: str | None = None,
        after_time: dt.datetime | None = None,
        actions: Any = None,
        limit: int = 50,
    ) -> list[AuditEntry]:
        await self._world.gate("audit")
        if self.audit_fail.get(server_id, 0) > 0:
            self.audit_fail[server_id] -= 1
            raise SimFailure("audit log read failed")
        if not self._world.has_permission(server_id):
            raise SimFailure("403 missing View Audit Log")
        guild = self.guilds[server_id]
        full = guild.audit_log
        guild.audit_log = self._readable_part(full, after_id, after_time, actions, limit)
        try:
            return await super().fetch_audit_logs(
                server_id, after_id=after_id, after_time=after_time, actions=actions, limit=limit
            )
        finally:
            guild.audit_log = full

    @staticmethod
    def _readable_part(
        full: list[AuditEntry],
        after_id: str | None,
        after_time: dt.datetime | None,
        actions: Any,
        limit: int,
    ) -> list[AuditEntry]:
        """The entries this read can return. A simulated log only grows, so it is in ID order;
        the fake sorts and filters all of it on every read, up to thousands of entries.
        """
        if after_id is not None and actions is None:
            start = bisect_right(full, int(after_id), key=lambda e: int(e.entry_id))
            return full[start : start + limit]
        if after_id is None and after_time is None and actions is not None and len(actions) == 1:
            newest = (e for e in reversed(full) if e.action == actions[0])
            return list(islice(newest, limit))
        return full

    async def fetch_member(self, server_id: str, user_id: str) -> MemberLookupOutcome:
        if user_id != BOT_ID:
            await self._world.gate("member")
        return await super().fetch_member(server_id, user_id)


class AuditWorld:
    """Discord's audit logs, a watcher process over them, and the record of what it handled."""

    def __init__(
        self,
        db_path: Path,
        *,
        servers: int = 1,
        skew_seconds: float = 0.0,
        allow_skew_window: bool = False,
    ) -> None:
        self.loop = asyncio.new_event_loop()
        self.store = Store(db_path)
        self.server_ids = SERVER_IDS[:servers]
        self.now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        self.mono = 1000.0
        self.skew = dt.timedelta(seconds=skew_seconds)
        self._allow_skew_window = allow_skew_window
        self.backend = _SimBackend(self)
        for sid in self.server_ids:
            self.backend.guilds[sid] = FakeGuildState(
                guild_id=sid,
                name=f"Server {sid[:3]}",
                everyone_role_id=sid,
                role_permissions={sid: VIEW_CHANNEL_BIT, WATCHER_ROLE: VIEW_AUDIT_LOG_BIT},
                self_member=SelfMemberSnapshot(user_id=WATCHER_ID, role_ids=(WATCHER_ROLE,)),
                members={
                    BOT_ID: MemberDetails(
                        user_id=BOT_ID,
                        username="wick",
                        display_name="Wick",
                        is_bot=True,
                        role_ids=(sid,),
                        role_names=(),
                        joined_at=dt.datetime(2025, 1, 1, tzinfo=UTC),
                    )
                },
                presences={BOT_ID: PresenceState.ONLINE},
            )
        self.config = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake-token"),
            modules=ModulesConfig(
                bot_watch=BotWatchModuleConfig(
                    enabled=True, offline=False, offline_after_seconds=240
                ),
                bot_added=True,
                channel_watch=False,
            ),
            servers=tuple(
                ServerConfig(
                    id=sid,
                    bots=(WatchedBotConfig(user_id=BOT_ID, name="Wick", preset_key="wick"),),
                    channels=ChannelWatchConfig(auto=True),
                )
                for sid in self.server_ids
            ),
            alerts=(
                SlackAlertConfig(
                    name="slack",
                    webhook_env="SLACK",
                    webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
                ),
            ),
        )
        # Discord's side
        self.entries: dict[str, _SimEntry] = {}
        self.watched: dict[str, list[_SimEntry]] = {sid: [] for sid in self.server_ids}
        self.newest_typed: dict[str, int] = {}
        self.live_queue: dict[str, list[str]] = {sid: [] for sid in self.server_ids}
        self._serial = 0
        self._by_marker: dict[str, str] = {}
        # Injected trouble
        self.hold_next: dict[str, int] = {"audit": 0, "member": 0}
        self.held: list[asyncio.Future[None]] = []
        self.fail_plan: dict[str, int | None] = {}
        self.sink_down = 0
        # The process
        self.gen = 0
        self.rt: WatcherRuntime | None = None
        self.client: Any = None
        self.tasks: set[asyncio.Task[Any]] = set()
        self.poll_task: asyncio.Task[Any] | None = None
        self.required_from: dict[str, dt.datetime] = {}
        # What was observed
        self.handled: dict[str, int] = {}
        self.life_handled: dict[str, int] = {}
        self.life_sink_failed = False
        self.reported: set[str] = set()

    def close(self) -> None:
        self._kill_tasks()
        self.loop.close()
        self.store.close()

    # --- Discord's side ---

    def has_permission(self, server_id: str) -> bool:
        perms = self.backend.guilds[server_id].role_permissions[WATCHER_ROLE]
        return bool(perms & VIEW_AUDIT_LOG_BIT)

    def set_permission(self, server_id: str, granted: bool) -> None:
        self.backend.guilds[server_id].role_permissions[WATCHER_ROLE] = (
            VIEW_AUDIT_LOG_BIT if granted else 0
        )

    def lose_permission(self, server_id: str) -> None:
        """View Audit Log is taken away and a poll gets to see it gone."""
        idle = self.poll_task is None or self.poll_task.done()
        if idle and not any(self.hold_next.values()) and all(f.done() for f in self.held):
            self.set_permission(server_id, False)
            self.poll()

    def advance(self, seconds: float) -> None:
        self.now += dt.timedelta(seconds=seconds)
        self.mono += seconds

    def add_entry(self, server_id: str, kind: str, *, live: bool = True) -> str:
        """Discord writes an entry and, if the watcher can get it, queues its live event."""
        self.advance(0.001)
        self._serial += 1
        entry_id = str(int(utc_to_snowflake(self.now)) + self._serial % 4096)
        marker = str(700_000_000_000_000_000 + self._serial)
        guild = self.backend.guilds[server_id]
        entry: AuditEntry | None = None
        if kind == "untyped":
            guild.audit_untyped_ids.add(entry_id)
        else:
            if kind == "bot_add":
                entry = AuditEntry(
                    entry_id=entry_id,
                    action=kind,
                    target_id=marker,
                    actor_id="777",
                    actor_name="Mod",
                    created_at=self.now,
                )
            elif kind == "integration_delete":
                entry = AuditEntry(
                    entry_id=entry_id,
                    action=kind,
                    target_id=str(600_000_000_000_000_000 + self._serial),
                    actor_id=marker,
                    account_id=BOT_ID,
                    application_id=BOT_ID,
                    created_at=self.now,
                )
            elif kind in ("kick", "ban"):
                entry = AuditEntry(
                    entry_id=entry_id,
                    action=kind,
                    target_id=BOT_ID,
                    actor_id=marker,
                    created_at=self.now,
                )
            else:
                entry = AuditEntry(
                    entry_id=entry_id, action="other", target_id="", created_at=self.now
                )
            guild.audit_log.append(entry)
            self.newest_typed[server_id] = int(entry_id)
        sim = _SimEntry(entry_id, server_id, kind, self.now, entry)
        self.entries[entry_id] = sim
        if kind in WATCHED_KINDS:
            self.watched[server_id].append(sim)
            self._by_marker[marker] = entry_id
        # Discord sends the event only to a connected bot that may read the audit log.
        if live and entry is not None and self.has_permission(server_id):
            self.live_queue[server_id].append(entry_id)
        return entry_id

    def burst(self, server_id: str, count: int, seed: int) -> None:
        rng = random.Random(seed)
        kinds = rng.choices(ENTRY_KINDS, weights=(2, 1, 1, 1, 180, 15), k=count)
        for kind in kinds:
            self.add_entry(server_id, kind)

    # --- Injected trouble ---

    async def gate(self, kind: str) -> None:
        if self.hold_next[kind] > 0:
            self.hold_next[kind] -= 1
            fut: asyncio.Future[None] = self.loop.create_future()
            self.held.append(fut)
            await fut

    def hold(self, kind: str, count: int) -> None:
        self.hold_next[kind] = count

    def release(self, index: int = 0) -> None:
        self.held = [f for f in self.held if not f.done()]
        if self.held:
            self.held.pop(index % len(self.held)).set_result(None)
        self._drain()

    def fail_audit_reads(self, server_id: str, count: int) -> None:
        self.backend.audit_fail[server_id] = count

    def fail_entry(self, entry_id: str, times: int | None) -> None:
        """Make handling this entry fail `times` times (None: every time)."""
        self.fail_plan[entry_id] = times

    def _maybe_fail(self, entry_id: str) -> None:
        if entry_id not in self.fail_plan:
            return
        left = self.fail_plan[entry_id]
        if left is not None:
            if left <= 1:
                del self.fail_plan[entry_id]
            else:
                self.fail_plan[entry_id] = left - 1
        raise SimFailure(f"handling {entry_id} failed")

    # --- The process ---

    def _local_now(self) -> dt.datetime:
        return self.now + self.skew

    def start(self) -> None:
        """Start a watcher process: new in-memory state over the persisted store."""
        self.gen += 1
        gen = self.gen
        self.life_handled = {}
        self.life_sink_failed = False
        for sid in self.server_ids:
            if sid not in self.required_from:
                # The promise: 10 minutes before first start in true Discord time. A host
                # clock ahead at first start narrows the lookback; state machines may exclude
                # that known window while the deterministic xfail pins the true bound.
                bound = self.now - AUDIT_FIRST_START_LOOKBACK
                if self._allow_skew_window and self.skew > dt.timedelta(0):
                    bound += self.skew
                self.required_from[sid] = bound
            self.live_queue[sid].clear()
        self.backend.connected = False

        def _enqueue(alert: Alert) -> None:
            if gen != self.gen:
                return
            if self.sink_down > 0:
                self.sink_down -= 1
                self.life_sink_failed = True
                raise SimFailure("alert queue down")
            if alert.title.startswith("Bot added"):
                found = re.search(r"\(ID: (\d+)\)", alert.lines[0])
                assert found is not None
                entry_id = self._by_marker[found.group(1)]
                self._maybe_fail(entry_id)
                self._note_handled(entry_id)
            elif alert.title.startswith("Audit-log entry could not be processed"):
                self.reported.add(alert.lines[0].removeprefix("Entry ID: "))

        rt = WatcherRuntime(
            config=self.config,
            store=self.store,
            backend=self.backend,
            enqueue_alert=_enqueue,
            mono_clock=lambda: self.mono,
            utc_clock=self._local_now,
            settle_delay_seconds=0.0,
        )
        tracker = cast(Any, rt)._tracker
        record = tracker.record_live_bot_removed

        def _record(**kwargs: Any) -> Any:
            if gen == self.gen:
                found = re.search(r"user (\d+)", kwargs["detail"])
                assert found is not None
                entry_id = self._by_marker[found.group(1)]
                self._maybe_fail(entry_id)
                self._note_handled(entry_id)
            return record(**kwargs)

        tracker.record_live_bot_removed = _record
        rt.load_persisted_state()
        rt.mark_catchup_pending()
        self.rt = rt

        async def _all_trusted() -> None:
            """What the real one does without a setup controller: nothing."""

        # Enough of a DiscordPyClient for its event handlers to run unchanged.
        self.client = SimpleNamespace(
            runtime=rt,
            fetch_audit_logs=self.backend.fetch_audit_logs,
            watcher_user_id=WATCHER_ID,
            guilds=[],
            operator_ids=frozenset[str](),
            _gateway_connected=False,
            _setup_controller=None,
            _ready_once=True,
            _on_ready_callback=None,
            _config=self.config,
            stop_watching_untrusted_servers=_all_trusted,
        )

    def _note_handled(self, entry_id: str) -> None:
        self.handled[entry_id] = self.handled.get(entry_id, 0) + 1
        self.life_handled[entry_id] = self.life_handled.get(entry_id, 0) + 1

    def _kill_tasks(self) -> None:
        for task in self.tasks:
            task.cancel()
        for fut in self.held:
            fut.cancel()
        self.held.clear()

        async def _reap() -> None:
            await asyncio.gather(*self.tasks, return_exceptions=True)

        self.loop.run_until_complete(_reap())
        self.tasks.clear()
        self.poll_task = None

    def restart(self) -> None:
        """Kill the process where it stands and start a new one over the same store."""
        self.gen += 1  # the dying process no longer counts as handling anything
        cursors = self._cursors()
        self._kill_tasks()
        assert self._cursors() == cursors
        self.start()

    def _spawn(self, coro: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        task = self.loop.create_task(coro)
        self.tasks.add(task)
        return task

    def _drain(self, ticks: int = DRAIN_TICKS) -> None:
        async def _spin() -> None:
            for _ in range(ticks):
                await asyncio.sleep(0)

        self.loop.run_until_complete(_spin())
        for task in [t for t in self.tasks if t.done()]:
            self.tasks.discard(task)
            if task.cancelled():
                continue
            exc = task.exception()
            # LookupError: a live integration_delete whose details could not be read back.
            if exc is not None and not isinstance(exc, SimFailure | LookupError):
                raise AssertionError(f"unexpected {type(exc).__name__} in the watcher") from exc

    def _runtime(self) -> WatcherRuntime:
        assert self.rt is not None
        return self.rt

    def deliver(self, server_id: str, index: int = 0, *, again: bool = False) -> None:
        """The gateway delivers one queued live event (any of them: order is not kept)."""
        queue = self.live_queue[server_id]
        if not queue or not self.backend.connected:
            return
        entry_id = queue[index % len(queue)]
        if not again:
            queue.remove(entry_id)
        self._deliver(entry_id)
        self._drain()

    def _deliver(self, entry_id: str) -> None:
        entry = self.entries[entry_id].entry
        assert entry is not None
        # What the gateway sends: no integration details, no actor name.
        raw = SimpleNamespace(
            id=int(entry.entry_id),
            action=_LIVE_ACTIONS[entry.action],
            target=SimpleNamespace(id=int(entry.target_id)) if entry.target_id else None,
            user=None,
            user_id=int(entry.actor_id) if entry.actor_id else None,
            before=SimpleNamespace(),
            created_at=entry.created_at,
            guild=SimpleNamespace(id=int(self.entries[entry_id].server_id)),
        )
        self._spawn(DiscordPyClient.on_audit_log_entry_create(self.client, cast(Any, raw)))

    def drop(self, server_id: str, index: int = 0) -> None:
        """The gateway never delivers one queued live event."""
        queue = self.live_queue[server_id]
        if queue:
            queue.pop(index % len(queue))

    def poll(self) -> None:
        if self.poll_task is None or self.poll_task.done():
            self.poll_task = self._spawn(self._runtime().run_poll())
        self._drain()

    def disconnect(self) -> None:
        self.backend.connected = False
        self._spawn(DiscordPyClient.on_disconnect(self.client))
        self._drain()

    def reconnect(self, *, resume: bool) -> None:
        """The gateway comes back: a resume replays missed events, a new session does not."""
        self.backend.connected = True
        if resume:
            self._spawn(DiscordPyClient.on_resumed(self.client))
        else:
            for queue in self.live_queue.values():
                queue.clear()
            self._spawn(DiscordPyClient.on_ready(self.client))
        self._drain()

    # --- Invariants ---

    def _cursors(self) -> dict[str, str | None]:
        return {sid: self.store.get_audit_cursor(sid) for sid in self.server_ids}

    def _is_required(self, sim: _SimEntry) -> bool:
        return sim.created_at >= self.required_from[sim.server_id]

    def _is_done(self, sim: _SimEntry) -> bool:
        return self.handled.get(sim.entry_id, 0) > 0 or sim.entry_id in self.reported

    def check_step(self) -> None:
        """What must hold at every moment, since the process can die at any moment."""
        rt = cast(Any, self._runtime())
        assert len(rt._seen_audit_ids) <= SEEN_AUDIT_IDS_MAX
        for sid in self.server_ids:
            cursor = self.store.get_audit_cursor(sid)
            if cursor is not None:
                for sim in self.watched[sid]:
                    if int(sim.entry_id) > int(cursor):
                        break
                    assert not self._is_required(sim) or self._is_done(sim), (
                        f"cursor {cursor} is past unhandled {sim.kind} entry {sim.entry_id}"
                    )
        if len(self.entries) < SEEN_AUDIT_IDS_MAX:
            for entry_id, count in self.life_handled.items():
                if self.life_sink_failed and self.entries[entry_id].kind != "bot_add":
                    continue
                assert count <= 1, f"entry {entry_id} handled {count} times by one process"

    def quiesce(self, *, deliver_queued: bool = True) -> None:
        """Switch all trouble off, let the watcher poll until it is still, then check it."""
        self.hold_next = {"audit": 0, "member": 0}
        while any(not f.done() for f in self.held):
            self.release()
        self.backend.audit_fail.clear()
        self.sink_down = 0
        for sid in self.server_ids:
            self.set_permission(sid, True)
        if not self.backend.connected:
            self.reconnect(resume=False)
        for sid in self.server_ids:
            queue = self.live_queue[sid]
            if deliver_queued:
                for entry_id in queue:
                    self._deliver(entry_id)
            queue.clear()
        self._drain(ticks=200)

        rt = cast(Any, self._runtime())
        pages = sum(len(g.audit_log) for g in self.backend.guilds.values()) // (
            AUDIT_CATCHUP_LIMIT * AUDIT_CATCHUP_MAX_PAGES
        )
        budget = 6 + pages + (AUDIT_ENTRY_MAX_ATTEMPTS + 1) * len(self.fail_plan)
        before: object = None
        for _ in range(budget):
            self.advance(POLL_SECONDS)
            self.poll()
            self._drain(ticks=200)
            state = (self._cursors(), dict(self.handled), set(self.reported))
            if state == before and not rt._catchup_pending:
                break
            before = state
        self.check_step()

        for sid in self.server_ids:
            missed = [
                f"{s.kind} {s.entry_id}"
                for s in self.watched[sid]
                if self._is_required(s) and not self._is_done(s)
            ]
            assert not missed, f"never handled and never reported in {sid}: {missed}"
            cursor = self.store.get_audit_cursor(sid)
            assert cursor is not None, f"no cursor saved for {sid}"
            assert int(cursor) >= self.newest_typed.get(sid, 0), (
                f"cursor {cursor} of {sid} is behind the newest entry"
            )
        assert not self.tasks, "a handler or poll never finished"
        assert rt.catchup_failing() == (), "catch-up still reported as failing"
        leftover = {
            name: getattr(rt, name)
            for name in (
                "_catchup_pending",
                "_catchup_active",
                "_inflight_audit_ids",
                "_failed_audit_ids",
                "_deferred_audit_cursor",
                "_catchup_failures",
            )
            if getattr(rt, name)
        }
        assert not leftover, f"state left behind once quiet: {sorted(leftover)}"

    def check_clean_restart(self) -> None:
        """After a quiet stop nothing is left to alert again on the next start."""
        self.quiesce()
        handled = dict(self.handled)
        self.restart()
        self.reconnect(resume=False)
        self.advance(POLL_SECONDS)
        self.poll()
        self._drain(ticks=200)
        assert self.handled == handled, "a clean restart alerted old entries again"
