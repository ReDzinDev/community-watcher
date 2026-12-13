"""In-memory fake Discord backend for deterministic gateway tests (no live Discord)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field

from community_watcher.core.channels import ChannelMessage, ChannelSnapshot
from community_watcher.gateway import (
    AuditEntry,
    GuildSnapshot,
    MemberDetails,
    MemberLookupOutcome,
    MemberLookupStatus,
    PresenceState,
    SelfMemberSnapshot,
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
    audit_log: list[AuditEntry] = field(default_factory=list[AuditEntry])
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

    @property
    def watcher_user_id(self) -> str:
        return self._watcher_user_id

    def set_watcher_user_id(self, user_id: str) -> None:
        self._watcher_user_id = user_id

    def is_connected(self) -> bool:
        return self.connected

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
        entries = list(g.audit_log)
        if actions is not None:
            action_set = set(actions)
            entries = [e for e in entries if e.action in action_set]
        if after_id is not None:
            after_int = int(after_id)
            entries = [e for e in entries if int(e.entry_id) > after_int]
        if after_time is not None:
            entries = [e for e in entries if e.created_at >= after_time]
        # Like DiscordPyClient: oldest first after a bound, else newest first; capped to limit,
        # so after a bound a list shorter than limit means nothing more is unread.
        bounded = after_id is not None or after_time is not None
        entries.sort(key=lambda e: int(e.entry_id), reverse=not bounded)
        return entries[:limit]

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
        return msgs
