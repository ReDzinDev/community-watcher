"""Tests for bot-added permission grading."""

from __future__ import annotations

import discord
import pytest

from community_watcher.config import Severity
from community_watcher.core.grading import (
    ADMINISTRATOR_BIT,
    MANAGE_LEVEL_BITS,
    combine_role_permissions,
    grade_bot_permissions,
)


def test_bit_constants_match_discord_py_flags() -> None:
    assert discord.Permissions.administrator.flag == ADMINISTRATOR_BIT
    expected = {
        "Kick Members": discord.Permissions.kick_members.flag,
        "Ban Members": discord.Permissions.ban_members.flag,
        "Timeout Members": discord.Permissions.moderate_members.flag,
        "Manage Channels": discord.Permissions.manage_channels.flag,
        "Manage Server": discord.Permissions.manage_guild.flag,
        "Manage Messages": discord.Permissions.manage_messages.flag,
        "Manage Nicknames": discord.Permissions.manage_nicknames.flag,
        "Manage Roles": discord.Permissions.manage_roles.flag,
        "Manage Webhooks": discord.Permissions.manage_webhooks.flag,
        "Manage Expressions": discord.Permissions.manage_expressions.flag,
        "Manage Events": discord.Permissions.manage_events.flag,
        "Manage Threads": discord.Permissions.manage_threads.flag,
    }
    assert dict(MANAGE_LEVEL_BITS) == expected


def test_administrator_grades_high_with_mention() -> None:
    result = grade_bot_permissions(ADMINISTRATOR_BIT)
    assert result.severity is Severity.HIGH
    assert result.mention is True
    assert result.unknown is False
    assert "Administrator" in result.matched_permissions


def test_three_or_more_manage_level_permissions_grade_high_with_mention() -> None:
    # Spec section 13 example: Ban, Kick and Manage Roles -> HIGH
    perms = (
        discord.Permissions.ban_members.flag
        | discord.Permissions.kick_members.flag
        | discord.Permissions.manage_roles.flag
    )
    result = grade_bot_permissions(perms)
    assert result.severity is Severity.HIGH
    assert result.mention is True
    assert result.unknown is False
    assert set(result.matched_permissions) == {"Ban Members", "Kick Members", "Manage Roles"}

    # All 12 manage-level permissions -> HIGH
    all_manage = 0
    for _, bit in MANAGE_LEVEL_BITS:
        all_manage |= bit
    result_all = grade_bot_permissions(all_manage)
    assert result_all.severity is Severity.HIGH
    assert result_all.mention is True
    assert len(result_all.matched_permissions) == 12


@pytest.mark.parametrize(
    ("perms", "expected_names"),
    [
        (discord.Permissions.kick_members.flag, ("Kick Members",)),
        (discord.Permissions.ban_members.flag, ("Ban Members",)),
        (discord.Permissions.moderate_members.flag, ("Timeout Members",)),
        (
            discord.Permissions.manage_messages.flag | discord.Permissions.manage_threads.flag,
            ("Manage Messages", "Manage Threads"),
        ),
    ],
)
def test_one_or_two_manage_level_permissions_grade_medium(
    perms: int, expected_names: tuple[str, ...]
) -> None:
    result = grade_bot_permissions(perms)
    assert result.severity is Severity.MEDIUM
    assert result.mention is False
    assert result.unknown is False
    assert set(result.matched_permissions) == set(expected_names)


def test_zero_manage_level_permissions_grade_low_and_mention_everyone_excluded() -> None:
    # Zero permissions -> LOW
    res0 = grade_bot_permissions(0)
    assert res0.severity is Severity.LOW
    assert res0.mention is False
    assert res0.unknown is False
    assert res0.matched_permissions == ()

    # Mention Everyone + ordinary permissions -> still LOW
    non_manage = (
        discord.Permissions.mention_everyone.flag
        | discord.Permissions.send_messages.flag
        | discord.Permissions.view_channel.flag
        | discord.Permissions.read_message_history.flag
        | discord.Permissions.embed_links.flag
        | discord.Permissions.attach_files.flag
    )
    res1 = grade_bot_permissions(non_manage)
    assert res1.severity is Severity.LOW
    assert res1.mention is False
    assert res1.matched_permissions == ()

    # Two manage-level + Mention Everyone -> still MEDIUM (not bumped to HIGH)
    two_plus_mention = (
        discord.Permissions.kick_members.flag
        | discord.Permissions.ban_members.flag
        | discord.Permissions.mention_everyone.flag
    )
    res2 = grade_bot_permissions(two_plus_mention)
    assert res2.severity is Severity.MEDIUM
    assert res2.mention is False


def test_unknown_permissions_grade_high_with_mention() -> None:
    result = grade_bot_permissions(None)
    assert result.severity is Severity.HIGH
    assert result.mention is True
    assert result.unknown is True
    assert result.matched_permissions == ()
    assert "unknown" in result.summary.lower()


def test_rejects_negative_or_boolean_permission_values() -> None:
    with pytest.raises(ValueError, match="non-negative"):
        grade_bot_permissions(-1)
    with pytest.raises(ValueError, match="integer"):
        grade_bot_permissions(True)


def test_combine_role_permissions() -> None:
    combined = combine_role_permissions(
        [
            discord.Permissions.view_channel.flag,
            discord.Permissions.kick_members.flag,
            discord.Permissions.manage_roles.flag,
        ]
    )
    res = grade_bot_permissions(combined)
    assert res.severity is Severity.MEDIUM
    assert set(res.matched_permissions) == {"Kick Members", "Manage Roles"}

    with pytest.raises(ValueError, match="non-negative"):
        combine_role_permissions([-1])
    with pytest.raises(ValueError, match="non-negative"):
        combine_role_permissions([False])
