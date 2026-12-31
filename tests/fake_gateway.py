"""In-memory fake Discord backend for deterministic gateway tests (no live Discord)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from community_watcher.core.channels import ChannelMessage, ChannelSnapshot
from community_watcher.gateway import (
    SWEEP_MAX_MESSAGES,
    AuditEntry,
    GuildSnapshot,
    MemberDetails,
    MemberLookupOutcome,
    MemberLookupStatus,
    PresenceState,
    RoleSnapshot,
    SelfMemberSnapshot,
    utc_to_snowflake,
)


@dataclass
class FakeGuildState:
    """Mutable guild state controlled by tests."""

    guild_id: str
    name: str
    everyone_role_id: str
    role_permissions: dict[str, int]
    available: bool = True
    self_member: SelfMemberSnapshot = field(
        default_factory=lambda: SelfMemberSnapshot(user_id="999000000000000001", role_ids=())
    )
    members: dict[str, MemberDetails] = field(default_factory=dict[str, MemberDetails])
    presences: dict[str, PresenceState] = field(default_factory=dict[str, PresenceState])
    channels: list[ChannelSnapshot] = field(default_factory=list[ChannelSnapshot])
    channel_history: dict[str, list[ChannelMessage]] = field(
        default_factory=dict[str, list[ChannelMessage]]
    )
    bot_by_role: dict[str, str] = field(default_factory=dict[str, str])
    audit_log: list[AuditEntry] = field(default_factory=list[AuditEntry])
    # IDs of entries Discord holds with no action type: discord.py drops them from a read
    # but counts them against the page it asked for.
    audit_untyped_ids: set[str] = field(default_factory=set[str])
    # Test fault injection flags
    gateway_query_returns_empty: bool = False
    rest_member_error: bool = False
    rest_member_raise: bool = False
    rest_self_error: bool = False
    channel_read_error: set[str] = field(default_factory=set[str])
    on_channel_read: Callable[[str], Awaitable[None]] | None = None


class FakeDiscordBackend:
    """Implements DiscordBackend protocol for fast, deterministic unit/integration tests."""

    def __init__(self, *, watcher_user_id: str = "999000000000000001") -> None:
        self._watcher_user_id = watcher_user_id
        self.connected = True
        self.guilds: dict[str, FakeGuildState] = {}
        self.query_calls: list[tuple[str, tuple[str, ...]]] = []
        self.rest_member_calls: list[tuple[str, str]] = []
        self.self_member_calls: list[str] = []
        self.audit_log_calls: list[tuple[str, tuple[str, ...] | None]] = []
        self.user_names: dict[str, str] = {}
        self.user_name_calls: list[str] = []
        self.user_name_lookup_error = False

    @property
    def watcher_user_id(self) -> str:
        return self._watcher_user_id

    def set_watcher_user_id(self, user_id: str) -> None:
        self._watcher_user_id = user_id

    def is_connected(self) -> bool:
        return self.connected

    def role(self, server_id: str, role_id: str) -> RoleSnapshot | None:
        g = self.guilds.get(server_id)
        if g is None or role_id not in g.role_permissions:
            return None
        return RoleSnapshot(g.role_permissions[role_id], g.bot_by_role.get(role_id))

    def get_guild(self, server_id: str) -> GuildSnapshot | None:
        g = self.guilds.get(server_id)
        if g is None:
            return None
        return GuildSnapshot(
            guild_id=g.guild_id,
            name=g.name,
            available=g.available,
            everyone_role_id=g.everyone_role_id,
            role_permissions=dict(g.role_permissions),
            channels=tuple(g.channels),
            bot_by_role=dict(g.bot_by_role),
        )

    def guild_name(self, server_id: str) -> str | None:
        g = self.guilds.get(server_id)
        return None if g is None else g.name

    def channel_name(self, server_id: str, channel_id: str) -> str | None:
        g = self.guilds.get(server_id)
        channels = () if g is None else g.channels
        return next(
            (ch.name for ch in channels if ch.channel_id == channel_id and not ch.hidden), None
        )

    async def fetch_self_member(self, server_id: str) -> SelfMemberSnapshot:
        self.self_member_calls.append(server_id)
        g = self.guilds.get(server_id)
        if g is None or not g.available or g.rest_self_error:
            raise RuntimeError("self member fetch failed")
        return g.self_member

    async def query_members_with_presences(
        self, server_id: str, user_ids: Sequence[str]
    ) -> dict[str, PresenceState]:
        self.query_calls.append((server_id, tuple(user_ids)))
        g = self.guilds.get(server_id)
        if g is None or not g.available:
            raise RuntimeError("guild unavailable")
        if g.gateway_query_returns_empty:
            # Simulates discord.py reconnect resolving a pending chunk request with []
            return {}
        return {
            uid: g.presences.get(uid, PresenceState.OFFLINE) for uid in user_ids if uid in g.members
        }

    async def fetch_member(self, server_id: str, user_id: str) -> MemberLookupOutcome:
        self.rest_member_calls.append((server_id, user_id))
        g = self.guilds.get(server_id)
        if g is not None and g.rest_member_raise:
            raise TimeoutError("simulated transport timeout")
        if g is None or not g.available or g.rest_member_error:
            return MemberLookupOutcome(status=MemberLookupStatus.ERROR, error="REST lookup failed")
        member = g.members.get(user_id)
        if member is None:
            return MemberLookupOutcome(status=MemberLookupStatus.NOT_FOUND)
        return MemberLookupOutcome(status=MemberLookupStatus.FOUND, member=member)

    async def fetch_user_name(self, user_id: str) -> str | None:
        self.user_name_calls.append(user_id)
        if self.user_name_lookup_error:
            raise TimeoutError("simulated user lookup timeout")
        return self.user_names.get(user_id)

    async def fetch_audit_logs(
        self,
        server_id: str,
        *,
        after_id: str | None = None,
        after_time: dt.datetime | None = None,
        actions: Sequence[str] | None = None,
        limit: int = 50,
    ) -> list[AuditEntry]:
        self.audit_log_calls.append((server_id, None if actions is None else tuple(actions)))
        g = self.guilds.get(server_id)
        if g is None or not g.available:
            raise RuntimeError("audit log unavailable")
        # Like DiscordPyClient.fetch_audit_logs over discord.py 2.7.1's Guild.audit_logs.
        typed = sorted(g.audit_log, key=lambda e: int(e.entry_id))
        if after_id is not None or after_time is not None:
            # After a bound: oldest first, entries with no action type dropped, read on
            # until `limit` are kept, so a list shorter than limit means nothing more is
            # unread. A time bound is turned into the highest ID of that millisecond.
            if after_id is not None:
                after_int = int(after_id)
            else:
                assert after_time is not None
                after_int = int(utc_to_snowflake(after_time)) + (1 << 22) - 1
            kept = [e for e in typed if int(e.entry_id) > after_int]
            if actions is not None:
                kept = [e for e in kept if e.action in set(actions)]
            return kept[:limit]
        # No bound: the newest `limit` entries Discord holds, newest first. Discord filters
        # one action type itself; entries with no action type count against `limit` and are
        # then dropped, so the list can be shorter than limit with older entries unread.
        raw: list[tuple[int, AuditEntry | None]] = [(int(e.entry_id), e) for e in typed]
        if actions is not None and len(actions) == 1:
            raw = [(i, e) for i, e in raw if e is not None and e.action == actions[0]]
        else:
            raw.extend((int(i), None) for i in g.audit_untyped_ids)
            raw.sort(key=lambda pair: pair[0])
        newest = [e for _, e in reversed(raw[max(0, len(raw) - limit) :]) if e is not None]
        if actions is not None:
            newest = [e for e in newest if e.action in set(actions)]
        return newest

    async def fetch_channel_history_first_read(
        self,
        server_id: str,
        channel_id: str,
        *,
        now: dt.datetime,
    ) -> list[ChannelMessage]:
        _ = now
        g = self.guilds.get(server_id)
        if g is None or not g.available or channel_id in g.channel_read_error:
            raise RuntimeError("channel read failed")
        msgs = list(g.channel_history.get(channel_id, []))
        msgs.sort(key=lambda m: int(m.message_id), reverse=True)
        return msgs

    async def fetch_channel_messages_after(
        self,
        server_id: str,
        channel_id: str,
        *,
        after_id: str,
    ) -> list[ChannelMessage]:
        g = self.guilds.get(server_id)
        if g is None or not g.available or channel_id in g.channel_read_error:
            raise RuntimeError("channel sweep failed")
        if g.on_channel_read is not None:
            await g.on_channel_read(channel_id)
        after_int = int(after_id)
        msgs = [m for m in g.channel_history.get(channel_id, []) if int(m.message_id) > after_int]
        msgs.sort(key=lambda m: int(m.message_id))
        return msgs[:SWEEP_MAX_MESSAGES]
