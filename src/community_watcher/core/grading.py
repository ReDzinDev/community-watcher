"""Permission grading for bots and roles (pure core, no discord.py dependency)."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from community_watcher.config import Severity

# Discord permission bit values (verified against Discord API docs & discord.py in tests)
ADMINISTRATOR_BIT = 1 << 3

KICK_MEMBERS_BIT = 1 << 1
BAN_MEMBERS_BIT = 1 << 2
MANAGE_CHANNELS_BIT = 1 << 4
MANAGE_GUILD_BIT = 1 << 5
MANAGE_MESSAGES_BIT = 1 << 13
MANAGE_NICKNAMES_BIT = 1 << 27
MANAGE_ROLES_BIT = 1 << 28
MANAGE_WEBHOOKS_BIT = 1 << 29
MANAGE_EXPRESSIONS_BIT = 1 << 30
MANAGE_EVENTS_BIT = 1 << 33
MANAGE_THREADS_BIT = 1 << 34
MODERATE_MEMBERS_BIT = 1 << 40

MANAGE_LEVEL_BITS: tuple[tuple[str, int], ...] = (
    ("Kick Members", KICK_MEMBERS_BIT),
    ("Ban Members", BAN_MEMBERS_BIT),
    ("Timeout Members", MODERATE_MEMBERS_BIT),
    ("Manage Channels", MANAGE_CHANNELS_BIT),
    ("Manage Server", MANAGE_GUILD_BIT),
    ("Manage Messages", MANAGE_MESSAGES_BIT),
    ("Manage Nicknames", MANAGE_NICKNAMES_BIT),
    ("Manage Roles", MANAGE_ROLES_BIT),
    ("Manage Webhooks", MANAGE_WEBHOOKS_BIT),
    ("Manage Expressions", MANAGE_EXPRESSIONS_BIT),
    ("Manage Events", MANAGE_EVENTS_BIT),
    ("Manage Threads", MANAGE_THREADS_BIT),
)


@dataclass(frozen=True, slots=True)
class GradeResult:
    """Result of grading a newly added bot's effective server permissions."""

    severity: Severity
    mention: bool
    matched_permissions: tuple[str, ...]
    unknown: bool
    summary: str


def combine_role_permissions(role_bitfields: Iterable[int]) -> int:
    """Combine base permissions across a member's roles (including @everyone)."""
    combined = 0
    for bits in role_bitfields:
        if isinstance(bits, bool) or bits < 0:
            raise ValueError("role permission bitfield must be a non-negative integer")
        combined |= bits
    return combined


def gained_permissions(before: int, after: int) -> int:
    """Administrator and manage-level bits a role has after a change and hadn't before."""
    if before & ADMINISTRATOR_BIT:  # it could do everything already
        return 0
    graded = ADMINISTRATOR_BIT
    for _, bit in MANAGE_LEVEL_BITS:
        graded |= bit
    return after & ~before & graded


def grade_bot_permissions(permissions: int | None) -> GradeResult:
    """Grade an added bot's Discord permission bitfield per spec section 2."""
    if permissions is None:
        return GradeResult(
            severity=Severity.HIGH,
            mention=True,
            matched_permissions=(),
            unknown=True,
            summary="Permissions unknown (bot left or lookup failed)",
        )
    if isinstance(permissions, bool):
        raise ValueError("permissions must be an integer bitfield or None")
    if permissions < 0:
        raise ValueError("permissions must be a non-negative integer bitfield")

    has_admin = bool(permissions & ADMINISTRATOR_BIT)
    manage_names = tuple(name for name, bit in MANAGE_LEVEL_BITS if permissions & bit)

    if has_admin:
        matched = ("Administrator", *manage_names)
        return GradeResult(
            severity=Severity.HIGH,
            mention=True,
            matched_permissions=matched,
            unknown=False,
            summary="Administrator" + (f" (+ {', '.join(manage_names)})" if manage_names else ""),
        )

    count = len(manage_names)
    if count >= 3:
        return GradeResult(
            severity=Severity.HIGH,
            mention=True,
            matched_permissions=manage_names,
            unknown=False,
            summary=", ".join(manage_names),
        )
    if count >= 1:
        return GradeResult(
            severity=Severity.MEDIUM,
            mention=False,
            matched_permissions=manage_names,
            unknown=False,
            summary=", ".join(manage_names),
        )
    return GradeResult(
        severity=Severity.LOW,
        mention=False,
        matched_permissions=(),
        unknown=False,
        summary="No Administrator or manage-level permissions",
    )
