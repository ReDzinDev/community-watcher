"""A simulated Discord for the live test kit, in virtual time.

It answers the helper bot's REST requests, runs the real Watcher runtime on the same servers,
and plays the person who follows the steps. Faults are planted in Watcher's alerts.
"""

from __future__ import annotations

import datetime as dt
import heapq
import io
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from scripts.live_test.helper_bot import YES, DiscordError
from scripts.live_test.judge import DISCORD_EPOCH_MS
from scripts.live_test.run import Clock

from community_watcher import cli
from community_watcher.alerts.model import Alert
from community_watcher.alerts.render import render_discord_webhook
from community_watcher.config import AppConfig, DiscordWebhookAlertConfig, Severity
from community_watcher.core.channels import (
    ChannelKind,
    ChannelMessage,
    ChannelSnapshot,
    MessageKind,
    PermissionOverwrite,
)
from community_watcher.gateway import (
    AuditEntry,
    AuditRoleChange,
    DiscordAuthError,
    DiscoveredBot,
    DiscoveredGuild,
    DiscoveryReport,
    MemberDetails,
    PresenceState,
    SelfMemberSnapshot,
    WatcherRuntime,
)
from community_watcher.health import build_startup_notice
from community_watcher.setup_state import SetupController
from community_watcher.store import Store
from tests.fake_gateway import FakeDiscordBackend, FakeGuildState

OWNER, SECOND = "200000000000000001", "200000000000000002"
WATCHER, HELPER, BEEMO = "300000000000000001", "300000000000000002", "515067662028636170"
TEST_SERVER, ALERT_SERVER = "400000000000000001", "400000000000000002"
ALERT_CHANNEL, WEBHOOK = "500000000000000001", "111111111111111111"
WEBHOOK_URL = f"https://discord.com/api/webhooks/{WEBHOOK}/FAKE_WEBHOOK_SECRET_VALUE"
KIT_HOOK_TOKEN = "FAKE_KIT_HOOK_TOKEN"  # of the webhooks the kit makes
START = dt.datetime(2026, 12, 7, 12, 0, tzinfo=dt.UTC)
NAMES = {OWNER: "Owner", SECOND: "Second", WATCHER: "Watcher", HELPER: "Helper", BEEMO: "Beemo"}
ADMINISTRATOR, KICK, MANAGE_ROLES, SEND = 1 << 3, 1 << 1, 1 << 28, 1 << 11


class VirtualTime:
    def __init__(self) -> None:
        self.now = 0.0
        self._queue: list[tuple[float, int, Callable[[], Awaitable[None]]]] = []
        self._count = 0
        self._last_id = 0

    def later(self, seconds: float, action: Callable[[], Awaitable[None]]) -> None:
        self._count += 1
        heapq.heappush(self._queue, (self.now + seconds, self._count, action))

    async def sleep(self, seconds: float) -> None:
        end = self.now + max(0.0, seconds)
        while self._queue and self._queue[0][0] <= end:
            self.now, _, action = heapq.heappop(self._queue)
            await action()
        self.now = end

    def utc(self) -> dt.datetime:
        return START + dt.timedelta(seconds=self.now)

    def new_id(self) -> int:
        ms = int(START.timestamp() * 1000) + int(self.now * 1000) - DISCORD_EPOCH_MS
        self._last_id = max(self._last_id + 1, ms << 22)
        return self._last_id

    def clock(self) -> Clock:
        return Clock(now=lambda: self.now, sleep=self.sleep)


@dataclass
class Role:
    name: str
    permissions: int
    position: int = 1
    bot_id: str = ""


def _always(answer: Any) -> Callable[..., Any]:
    def _answer(*_args: Any, **_kwargs: Any) -> Any:
        return answer

    return _answer


@dataclass
class World:
    """Discord, the person at the keyboard, and what goes wrong."""

    tmp_path: Path
    time: VirtualTime = field(default_factory=VirtualTime)
    # Part of an alert's title: when its copies arrive, in seconds. [] means never.
    faults: dict[str, list[float]] = field(default_factory=dict[str, list[float]])
    ignored_steps: tuple[str, ...] = ()
    answers_no: tuple[str, ...] = ()
    people_choice: str = SECOND
    member_count: int | None = 5
    content_visible: bool = True
    unreadable: tuple[float, float] = (0.0, 0.0)  # reading the alert channel fails meanwhile
    unreadable_after: str = ""  # or: from the moment the kit says this
    secret_in_log: str = ""
    helper_low_rank: bool = False
    other_servers: tuple[str, ...] = ()
    watcher_dies_at: float | None = None
    watcher_token_rejected: bool = False
    helper_starts_in: tuple[str, ...] = (ALERT_SERVER,)
    audit_log_behind: float = 0.0
    helper_has_role_after: float = 0.0

    def __post_init__(self) -> None:
        self.helper_servers = [*self.helper_starts_in, *self.other_servers]
        self.roles = {TEST_SERVER: Role("@everyone", 1024 + 2048 + 65536, 0)}
        self.members: dict[str, set[str]] = {OWNER: set(), SECOND: set()}
        self.joined: dict[str, dt.datetime] = {}
        self.channels: dict[str, dict[str, Any]] = {}
        self.messages: list[dict[str, Any]] = []
        self.hooks: dict[str, str] = {}
        self.reactions: dict[tuple[str, str], list[str]] = {}
        self.audit: list[dict[str, Any]] = []
        self.helper_online = False
        self.requests: list[tuple[str, str]] = []
        self.steps: list[str] = []
        self.watcher = SimWatcher(self)
        self.backend = FakeDiscordBackend(watcher_user_id=WATCHER)
        self.backend.user_names = dict(NAMES)
        self.guild = FakeGuildState(
            guild_id=TEST_SERVER, name="My_Test.Server", everyone_role_id=TEST_SERVER,
            role_permissions={},
            self_member=SelfMemberSnapshot(user_id=WATCHER, role_ids=(TEST_SERVER, "1")),
        )  # fmt: skip
        self.backend.guilds[TEST_SERVER] = self.guild
        self.sync()

    # --- What Watcher sees ---

    def sync(self) -> None:
        self.guild.role_permissions = {rid: r.permissions for rid, r in self.roles.items()}
        self.guild.role_permissions["1"] = 66688
        self.guild.members = {
            uid: MemberDetails(
                user_id=uid, username=NAMES[uid].lower(), display_name=NAMES[uid],
                is_bot=uid.startswith("3") or uid == BEEMO, role_ids=tuple(roles),
                role_names=tuple(self.roles[r].name for r in roles),
                joined_at=self.joined.get(uid, START),
            )
            for uid, roles in self.members.items()
        }  # fmt: skip
        self.guild.presences = {
            uid: PresenceState.ONLINE for uid in self.members if uid != HELPER or self.helper_online
        }
        self.guild.channels = [
            ChannelSnapshot(
                channel_id=cid, server_id=TEST_SERVER, name=c["name"], kind=ChannelKind.TEXT,
                overwrites=tuple(
                    PermissionOverwrite(
                        target_id=o["id"], target_type="member" if o["type"] else "role",
                        allow=int(o["allow"]), deny=int(o["deny"]),
                    )
                    for o in c["permission_overwrites"]
                ),
                last_message_id=c.get("last"),
            )
            if WATCHER not in {o["id"] for o in c["permission_overwrites"]}
            else ChannelSnapshot(cid, TEST_SERVER, "", ChannelKind.TEXT, hidden=True)
            for cid, c in self.channels.items()
        ]  # fmt: skip

    def log_audit(
        self, action: str, target: str, actor: str, *, added: str = "", removed: str = ""
    ) -> None:
        self.sync()
        entry_id = str(self.time.new_id())

        def _role(role_id: str) -> tuple[AuditRoleChange, ...]:
            return (AuditRoleChange(role_id, self.roles[role_id].name),) if role_id else ()

        entry = AuditEntry(
            entry_id=entry_id, action=action, target_id=target, created_at=self.time.utc(),
            target_name=NAMES[target], actor_id=actor, actor_name=NAMES[actor],
            roles_added=_role(added), roles_removed=_role(removed),
        )  # fmt: skip
        self.guild.audit_log.append(entry)
        number = {"kick": 20, "member_role_update": 25, "bot_add": 28}[action]
        self.audit.append(
            {
                "id": entry_id,
                "action_type": number,
                "target_id": target,
                "user_id": actor,
                "at": self.time.now,
            }
        )
        # Watcher itself waits 5 seconds before it reads a new bot's permissions.
        self.watcher.live(5.3 if action == "bot_add" else 0.3, entry)

    def log_access(self, action: str, target: str, name: str, actor: str, **changes: Any) -> None:
        """A role or a webhook was made or changed."""
        self.sync()
        entry = AuditEntry(
            entry_id=str(self.time.new_id()), action=action, target_id=target, target_name=name,
            created_at=self.time.utc(), actor_id=actor, **changes,
        )  # fmt: skip
        self.guild.audit_log.append(entry)
        self.watcher.live(5.3 if action == "role_create" else 0.3, entry)

    # --- The person ---

    def person_reads(self, message_id: str, text: str) -> None:
        self.steps.append(text)
        if any(part in text for part in self.ignored_steps):
            return

        async def _act() -> None:
            await self._follow(message_id, text)

        self.time.later(20, _act)

    async def _follow(self, message_id: str, text: str) -> None:
        setup = self.watcher.setup
        if "Add Watcher to" in text:
            self.members[WATCHER] = {TEST_SERVER}
            self.sync()
        elif "/setup people add" in text:
            who = self.people_choice
            setup(lambda c: c.add_person(TEST_SERVER, user_id=who, display_name=NAMES[who]))
        elif "Add the helper bot" in text:
            self.helper_servers.append(TEST_SERVER)
            permissions = int(re.findall(r"permissions=([0-9]+)", text)[0])
            self.roles["2"] = Role("Helper", permissions, 0 if self.helper_low_rank else 9, HELPER)
            self.guild.bot_by_role["2"] = HELPER
            self.log_access("role_create", "2", "Helper", HELPER, permissions_after=permissions)
            self.join(HELPER, {"2"}, by=OWNER)
        elif "**Administrator**" in text:
            self.roles["3"] = Role("Admin", ADMINISTRATOR, 1)
            self.log_access("role_create", "3", "Admin", OWNER, permissions_after=ADMINISTRATOR)
            self.members[SECOND].add("3")
            self.log_audit("member_role_update", SECOND, OWNER, added="3")
        elif "Add Beemo, the security bot" in text:
            self.join(BEEMO, set(), by=OWNER)
        elif "/setup bot-detect" in text:
            setup(lambda c: c.apply_detected_bots(TEST_SERVER, preset_keys=("beemo",)))
        elif "/setup bot-add" in text:
            setup(lambda c: c.add_bot(TEST_SERVER, ref=HELPER, custom_name="Helper"))
        elif "Type `/setup test-alerts`" in text:
            for sample in cli.build_test_alert_samples():
                self.watcher.enqueue(sample)
        elif "Add Beemo again" in text:
            self.join(BEEMO, set(), by=OWNER)
        elif "Join again" in text:
            self.members[SECOND] = set()
            self.sync()
        elif "Leave the test server" in text:
            del self.members[SECOND]
            self.sync()
        elif "to the top" in text:
            self.roles["2"].position = 9
        else:
            emoji = "\N{CROSS MARK}" if any(p in text for p in self.answers_no) else YES
            self.reactions.setdefault((message_id, emoji), []).append(OWNER)

    def join(self, user_id: str, roles: set[str], *, by: str) -> None:
        self.members[user_id] = roles
        self.joined[user_id] = self.time.utc()
        self.log_audit("bot_add", user_id, by)

    # --- The helper bot's requests ---

    async def set_online(self, online: bool) -> None:
        self.helper_online = online
        self.sync()

    async def call(
        self, method: str, path: str, *, json: Any = None, params: dict[str, Any] | None = None
    ) -> Any:
        await self.time.sleep(0.1)
        self.requests.append((method, path))
        for wanted, pattern, handler in self._routes():
            found = re.fullmatch(pattern, path)
            if wanted == method and found:
                return handler(*map(unquote, found.groups()), body=json, params=params or {})
        raise AssertionError(f"no such route: {method} {path}")

    def _routes(self) -> tuple[tuple[str, str, Callable[..., Any]], ...]:
        test, alerts = f"/guilds/{TEST_SERVER}", f"/channels/{ALERT_CHANNEL}/messages"
        reaction = rf"{alerts}/([0-9]+)/reactions/([^/]+)"
        servers = [{"id": server} for server in self.helper_servers]
        hook = {"id": WEBHOOK, "guild_id": ALERT_SERVER, "channel_id": ALERT_CHANNEL}
        alert_roles: list[dict[str, Any]] = [{"id": ALERT_SERVER}]
        if self.time.now >= self.helper_has_role_after:
            alert_roles.append({"id": "9", "tags": {"bot_id": HELPER}})
        channels = [{"id": cid, "name": c["name"]} for cid, c in self.channels.items()]
        return (
            ("GET", "/users/@me", _always({"id": HELPER})),
            ("GET", "/applications/@me", _always({"owner": {"id": OWNER}, "team": None})),
            ("GET", "/users/@me/guilds", _always(servers)),
            ("DELETE", f"/users/@me/guilds/{TEST_SERVER}", self._leave),
            ("GET", f"/webhooks/{WEBHOOK}/FAKE_WEBHOOK_SECRET_VALUE", _always(hook)),
            ("GET", f"/guilds/{ALERT_SERVER}", _always({"roles": alert_roles})),
            ("GET", test, self._get_guild),
            ("GET", f"{test}/channels", _always(channels)),
            ("GET", f"{test}/audit-logs", self._get_audit_log),
            ("GET", rf"{test}/members/([0-9]+)", self._get_member),
            ("DELETE", rf"{test}/members/([0-9]+)", self._kick),
            ("PUT", rf"{test}/members/([0-9]+)/roles/([0-9]+)", self._add_role),
            ("DELETE", rf"{test}/members/([0-9]+)/roles/([0-9]+)", self._remove_role),
            ("POST", f"{test}/roles", self._create_role),
            ("PATCH", rf"{test}/roles/([0-9]+)", self._edit_role),
            ("DELETE", rf"{test}/roles/([0-9]+)", self._delete_role),
            ("POST", f"{test}/channels", self._create_channel),
            ("DELETE", r"/channels/([0-9]+)", self._delete_channel),
            ("PUT", r"/channels/([0-9]+)/permissions/([0-9]+)", self._set_overwrite),
            ("DELETE", r"/channels/([0-9]+)/permissions/([0-9]+)", self._set_overwrite),
            ("POST", alerts, self._say),
            ("GET", alerts, self._read),
            ("PUT", rf"{reaction}/@me", _always(None)),
            ("GET", reaction, self._get_reactions),
            ("POST", r"/channels/([0-9]+)/messages", self._post),
            ("POST", r"/channels/([0-9]+)/webhooks", self._create_webhook),
            ("POST", r"/channels/([0-9]+)/invites", _always({"code": "abc"})),
            ("PATCH", r"/webhooks/([0-9]+)", self._edit_webhook),
            ("POST", r"/webhooks/([0-9]+)/([A-Za-z_]+)", self._run_webhook),
        )

    def _need(self, permission: int) -> None:
        held = 0
        for role in self.members.get(HELPER, set()):
            held |= self.roles[role].permissions
        if not held & permission:
            raise DiscordError(403)

    def _rank(self, user_id: str) -> int:
        return max((self.roles[r].position for r in self.members[user_id]), default=0)

    def _leave(self, **_: Any) -> None:
        self.helper_servers.remove(TEST_SERVER)
        del self.members[HELPER]

    def _get_guild(self, params: dict[str, Any], **_: Any) -> dict[str, Any]:
        if TEST_SERVER not in self.helper_servers:
            raise DiscordError(403)
        guild: dict[str, Any] = {
            "name": self.guild.name,
            "owner_id": OWNER,
            "roles": [
                {
                    "id": rid,
                    "name": r.name,
                    "position": r.position,
                    "managed": bool(r.bot_id),
                    "tags": {"bot_id": r.bot_id} if r.bot_id else {},
                }
                for rid, r in self.roles.items()
            ],
        }
        if params.get("with_counts") and self.member_count is not None:
            guild["approximate_member_count"] = self.member_count
        return guild

    def _get_audit_log(self, params: dict[str, Any], **_: Any) -> dict[str, Any]:
        kind = params["action_type"]
        newest = self.time.now - self.audit_log_behind
        entries = [
            {k: v for k, v in e.items() if k != "at"}
            for e in reversed(self.audit)
            if e["action_type"] == kind and e["at"] <= newest
        ]
        return {"audit_log_entries": entries[: params["limit"]]}

    def _get_member(self, uid: str, **_: Any) -> dict[str, Any]:
        if uid not in self.members:
            raise DiscordError(404)
        user = {"id": uid, "username": NAMES[uid], "global_name": None}
        return {"user": user, "roles": sorted(self.members[uid])}

    def _kick(self, uid: str, **_: Any) -> None:
        self._need(KICK)
        if uid == OWNER or self._rank(HELPER) <= self._rank(uid):
            raise DiscordError(403)
        del self.members[uid]
        self.log_audit("kick", uid, HELPER)

    def _add_role(self, uid: str, role: str, **_: Any) -> None:
        self._need(MANAGE_ROLES)
        self.members[uid].add(role)
        self.log_audit("member_role_update", uid, HELPER, added=role)

    def _remove_role(self, uid: str, role: str, **_: Any) -> None:
        self.members[uid].remove(role)
        self.log_audit("member_role_update", uid, HELPER, removed=role)

    def _create_role(self, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        self._need(MANAGE_ROLES)
        role_id = str(self.time.new_id())
        role = self.roles[role_id] = Role(body["name"], int(body["permissions"]))
        self.log_access(
            "role_create", role_id, role.name, HELPER, permissions_after=role.permissions
        )
        return {"id": role_id}

    def _edit_role(self, role_id: str, body: dict[str, Any], **_: Any) -> None:
        self._need(MANAGE_ROLES)
        role = self.roles[role_id]
        role.name = body.get("name", role.name)
        before, role.permissions = role.permissions, int(body.get("permissions", role.permissions))
        changes = {"permissions_before": before, "permissions_after": role.permissions}
        self.log_access(
            "role_update", role_id, role.name, HELPER, **changes if "permissions" in body else {}
        )

    def _delete_role(self, role_id: str, **_: Any) -> None:
        del self.roles[role_id]
        for roles in self.members.values():
            roles.discard(role_id)

    def _create_channel(self, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        self._need(1 << 4)
        channel_id = str(self.time.new_id())
        self.channels[channel_id] = dict(body)
        self.sync()
        return {"id": channel_id}

    def _delete_channel(self, channel_id: str, **_: Any) -> None:
        del self.channels[channel_id]

    def _set_overwrite(
        self, channel_id: str, target: str, body: dict[str, Any] | None, **_: Any
    ) -> None:
        self._need(MANAGE_ROLES)
        channel = self.channels[channel_id]
        others = [o for o in channel["permission_overwrites"] if o["id"] != target]
        channel["permission_overwrites"] = [*others, {"id": target, **body}] if body else others
        self.sync()

    def _create_webhook(self, channel: str, **_: Any) -> dict[str, Any]:
        self._need(1 << 29)
        hook = str(self.time.new_id())
        self.hooks[hook] = channel
        self.log_access("webhook_create", hook, "cw-live-webhook", HELPER, channel_id=channel)
        return {"id": hook, "token": KIT_HOOK_TOKEN}

    def _edit_webhook(self, hook: str, body: dict[str, Any], **_: Any) -> None:
        self._need(1 << 29)
        moved_to = body.get("channel_id")
        self.hooks[hook] = moved_to or self.hooks[hook]
        self.log_access("webhook_update", hook, "", HELPER, channel_id=moved_to)

    def _run_webhook(self, hook: str, _token: str, **_: Any) -> dict[str, Any]:
        return self._post(self.hooks[hook], hook=hook)

    def _post(self, channel: str, hook: str | None = None, **_: Any) -> dict[str, Any]:
        message_id = str(self.time.new_id())
        self.channels[channel]["last"] = message_id
        self.sync()
        message = ChannelMessage(
            message_id=message_id, channel_id=channel, server_id=TEST_SERVER,
            created_at=self.time.utc(), kind=MessageKind.DEFAULT, author_id=hook or HELPER,
            author_is_bot=True, author_name="cw-live-webhook" if hook else "Helper",
            webhook_id=hook, webhook_name="cw-live-webhook" if hook else None,
        )  # fmt: skip
        self.guild.channel_history.setdefault(channel, []).append(message)
        self.watcher.live(0.3, message)
        return {"id": message_id}

    # --- The alert channel ---

    def _say(self, body: dict[str, Any], **_: Any) -> dict[str, Any]:
        message_id = str(self.time.new_id())
        self.messages.append({"id": message_id, "content": body["content"]})
        if "**Step " in body["content"]:
            self.person_reads(message_id, body["content"])
        if self.unreadable_after and self.unreadable_after in body["content"]:
            self.unreadable = (self.time.now, float("inf"))
        return {"id": message_id}

    def _read(self, params: dict[str, Any], **_: Any) -> list[dict[str, Any]]:
        if self.unreadable[0] < self.time.now < self.unreadable[1]:
            raise DiscordError(500)
        page = [m for m in self.messages if int(m["id"]) > int(params["after"])]
        page = page[: params["limit"]]
        if not self.content_visible:
            page = [{**m, "content": ""} for m in page]
        return page[::-1]

    def _get_reactions(self, message_id: str, emoji: str, **_: Any) -> list[dict[str, str]]:
        return [{"id": uid} for uid in self.reactions.get((message_id, emoji), [])]

    def alert_arrives(self, content: str) -> None:
        delays = next((d for title, d in self.faults.items() if title in content), [0.4])

        async def _arrive() -> None:
            self.messages.append(
                {"id": str(self.time.new_id()), "webhook_id": WEBHOOK, "content": content}
            )

        for delay in delays:
            self.time.later(delay, _arrive)


class SimWatcher:
    """The real runtime, settings and alert texts, started and stopped like the process."""

    def __init__(self, world: World) -> None:
        self._world = world
        self._store: Store | None = None
        self._runtime: WatcherRuntime | None = None
        self._config: AppConfig | None = None
        self._controller: SetupController | None = None
        self._starts = 0
        self._log = b"startup_mode mode=zero_yaml\n"
        self._env = {
            "DISCORD_TOKEN": "FAKE_TOKEN",
            "DISCORD_ALERT_WEBHOOK": WEBHOOK_URL,
            "DISCORD_WEBHOOK_MENTION_ROLE": "900000000000000009",
        }

    # --- What the kit uses ---

    def start(self) -> None:
        world = self._world
        self._starts += 1
        started = self._starts
        self._log += world.secret_in_log.encode()
        store = self._store = Store(world.tmp_path / "watcher.db")
        controller = self._controller = SetupController(store=store, env=self._env)
        config = self._config = controller.current_config()
        runtime = self._runtime = WatcherRuntime(
            config=config,
            store=store,
            backend=world.backend,
            enqueue_alert=self.enqueue,
            mono_clock=lambda: world.time.now,
            utc_clock=world.time.utc,
            settle_delay_seconds=0,
        )
        carried_over = runtime.load_persisted_state()
        runtime.mark_catchup_pending()

        async def _ready() -> None:
            if started != self._starts or self._runtime is None:
                return
            config, enrolled = controller.auto_enroll_guild(
                TEST_SERVER, owner_id=OWNER, operator_ids={OWNER}, detected_presets=()
            )
            if enrolled:
                self._config = config
                runtime.update_config(config)
            self.enqueue(
                build_startup_notice(
                    bot_count=0, channel_count=0, server_count=1, carried_over=carried_over
                )
            )
            await _poll()

        async def _poll() -> None:
            if started == self._starts and self._runtime is not None:
                await runtime.run_poll()
                world.time.later(120, _poll)

        world.time.later(3, _ready)

    def stop(self) -> None:
        self._runtime = None
        if self._store is not None:
            self._store.close()
            self._store = None

    @property
    def stopped_by_itself(self) -> bool:
        dies_at = self._world.watcher_dies_at
        return dies_at is not None and self._world.time.now >= dies_at

    async def cli(self, *args: str) -> tuple[int, str]:
        await self._world.time.sleep(1)
        if args[0] == "test-alerts":
            for sample in cli.build_test_alert_samples():
                self.enqueue(sample)
            return 0, ""

        async def _discover(_token: str) -> DiscoveryReport:
            if self._world.watcher_token_rejected:
                raise DiscordAuthError("rejected")
            guild = DiscoveredGuild(
                guild_id=TEST_SERVER, name="My Test Server", owner_id=OWNER,
                preset_bots=(), other_bots=(DiscoveredBot(HELPER, "Helper", None),),
                auto_channels=(),
            )  # fmt: skip
            joined = WATCHER in self._world.members
            return DiscoveryReport(WATCHER, OWNER, (guild,) if joined else ())

        if args[0] == "check":
            args = (*args, "--offline")
        out = io.StringIO()
        code = await cli.run_cli_async(
            args, env=self._env, stdout=out, stderr=io.StringIO(),
            deps=cli.CliDeps(discoverer=_discover),
        )  # fmt: skip
        return code, out.getvalue()

    def written(self) -> dict[str, bytes]:
        files = {p.name: p.read_bytes() for p in self._world.tmp_path.glob("watcher.db*")}
        return {"watcher.log": self._log, **files}

    # --- What Discord and the person use ---

    def live(self, delay: float, event: AuditEntry | ChannelMessage) -> None:
        """An event reaches Watcher over the gateway, if it is running then."""

        async def _arrive() -> None:
            runtime = self._runtime
            if runtime is None:
                return
            if isinstance(event, AuditEntry):
                await runtime.handle_audit_log_entry(TEST_SERVER, event)
            else:
                await runtime.handle_live_message(event)

        if self._runtime is not None:
            self._world.time.later(delay, _arrive)

    def setup(self, change: Callable[[SetupController], tuple[AppConfig, str]]) -> None:
        assert self._controller is not None and self._runtime is not None
        self._config, summary = change(self._controller)
        self.enqueue(
            Alert(
                severity=Severity.LOW,
                title=f"Watcher setup updated in {self._world.guild.name}",
                lines=(f"Updated by server owner ({OWNER}).", summary),
            )
        )
        self._runtime.update_config(self._config)

        async def _poll() -> None:
            if self._runtime is not None:
                await self._runtime.run_poll()

        self._world.time.later(0.5, _poll)

    def enqueue(self, alert: Alert) -> None:
        config = self._config or cli.load_zero_yaml_config(env=self._env, store=None)
        webhook = next(a for a in config.alerts if isinstance(a, DiscordWebhookAlertConfig))
        self._world.alert_arrives(render_discord_webhook(alert, webhook).content)
