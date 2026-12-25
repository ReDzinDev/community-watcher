"""Tests and Hypothesis properties for channel watch core."""

from __future__ import annotations

import asyncio
import datetime as dt
import tempfile
from pathlib import Path
from typing import Any, cast

import discord
import pytest
from hypothesis import given
from hypothesis import strategies as st

from community_watcher.config import ChannelWatchConfig
from community_watcher.core.channels import (
    FIRST_READ_MAX_MESSAGES,
    READ_MESSAGE_HISTORY_BIT,
    SEND_MESSAGES_BIT,
    VIEW_AUDIT_LOG_BIT,
    VIEW_CHANNEL_BIT,
    ChannelKind,
    ChannelMessage,
    ChannelSnapshot,
    ChannelWatcher,
    FindingsCommit,
    MessageKind,
    PermissionOverwrite,
    SenderKind,
    compute_watched_channels,
    resolve_sender,
    should_continue_first_read,
    watcher_can_read_channel,
    watcher_has_audit_log,
)
from community_watcher.core.grading import ADMINISTRATOR_BIT
from community_watcher.gateway import SWEEP_MAX_MESSAGES
from community_watcher.store import Store

UTC = dt.UTC
WATCHER_ID = "999000000000000001"


def _msg(
    msg_id: int,
    *,
    created_at: dt.datetime,
    kind: MessageKind = MessageKind.DEFAULT,
    author_id: str = "100000000000000001",
    author_is_bot: bool = False,
    webhook_id: str | None = None,
    interaction_user_id: str | None = None,
    channel_id: str = "500000000000000001",
) -> ChannelMessage:
    return ChannelMessage(
        message_id=str(msg_id),
        channel_id=channel_id,
        server_id="111111111111111111",
        created_at=created_at,
        kind=kind,
        author_id=author_id,
        author_is_bot=author_is_bot,
        webhook_id=webhook_id,
        interaction_user_id=interaction_user_id,
    )


def test_channel_permission_bits_match_discord_py() -> None:
    assert discord.Permissions.view_audit_log.flag == VIEW_AUDIT_LOG_BIT
    assert discord.Permissions.view_channel.flag == VIEW_CHANNEL_BIT
    assert discord.Permissions.send_messages.flag == SEND_MESSAGES_BIT
    assert discord.Permissions.read_message_history.flag == READ_MESSAGE_HISTORY_BIT


@pytest.mark.parametrize(
    ("kind", "author_id", "author_is_bot", "webhook_id", "interaction_user_id", "expected"),
    [
        (
            MessageKind.DEFAULT,
            "101",
            False,
            None,
            None,
            (SenderKind.USER, "user:101", "101", None, None),
        ),
        (
            MessageKind.REPLY,
            "202",
            True,
            None,
            None,
            (SenderKind.BOT, "user:202", "202", None, None),
        ),
        (
            MessageKind.CHAT_INPUT_COMMAND,
            "202",
            True,
            None,
            "303",
            (SenderKind.INTERACTION_USER, "user:303", "303", None, "202"),
        ),
        (
            MessageKind.DEFAULT,
            "202",
            True,
            None,
            "304",
            (SenderKind.INTERACTION_USER, "user:304", "304", None, "202"),
        ),
        (
            MessageKind.CONTEXT_MENU_COMMAND,
            "202",
            True,
            None,
            None,
            (SenderKind.BOT, "user:202", "202", None, None),
        ),
        (
            MessageKind.DEFAULT,
            "404",
            True,
            "404",
            None,
            (SenderKind.WEBHOOK, "webhook:404", None, "404", None),
        ),
        (
            MessageKind.CHAT_INPUT_COMMAND,
            "404",
            True,
            "404",
            "305",
            (SenderKind.INTERACTION_USER, "user:305", "305", None, "404"),
        ),
        (MessageKind.OTHER, "101", False, None, None, None),
        (MessageKind.DEFAULT, WATCHER_ID, True, None, None, None),
        (MessageKind.CHAT_INPUT_COMMAND, "202", True, None, WATCHER_ID, None),
    ],
)
def test_resolve_sender_table(
    kind: MessageKind,
    author_id: str,
    author_is_bot: bool,
    webhook_id: str | None,
    interaction_user_id: str | None,
    expected: tuple[SenderKind, str, str | None, str | None, str | None] | None,
) -> None:
    msg = _msg(
        1000,
        created_at=dt.datetime(2026, 12, 7, 12, 0, tzinfo=UTC),
        kind=kind,
        author_id=author_id,
        author_is_bot=author_is_bot,
        webhook_id=webhook_id,
        interaction_user_id=interaction_user_id,
    )
    resolved = resolve_sender(msg, watcher_user_id=WATCHER_ID)
    if expected is None:
        assert resolved is None
    else:
        assert resolved is not None
        assert (
            resolved.kind,
            resolved.key,
            resolved.user_id,
            resolved.webhook_id,
            resolved.via_bot_id,
        ) == expected


def test_automatic_channel_set_overwrites_gated_server_and_hidden_announcement() -> None:
    everyone_id = "111111111111111111"
    verified_id = "222222222222222222"

    channels = [
        ChannelSnapshot("1", everyone_id, "announcements", ChannelKind.ANNOUNCEMENT, ()),
        ChannelSnapshot(
            "2",
            everyone_id,
            "staff-news",
            ChannelKind.ANNOUNCEMENT,
            (PermissionOverwrite(everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT),),
        ),
        ChannelSnapshot(
            "3",
            everyone_id,
            "rules",
            ChannelKind.TEXT,
            (PermissionOverwrite(everyone_id, "role", allow=0, deny=SEND_MESSAGES_BIT),),
        ),
        ChannelSnapshot("4", everyone_id, "general", ChannelKind.TEXT, ()),
        ChannelSnapshot("5", everyone_id, "voice", ChannelKind.OTHER, ()),
    ]

    res = compute_watched_channels(
        channels,
        everyone_role_id=everyone_id,
        everyone_permissions=VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT,
        member_role_permissions=None,
        config=ChannelWatchConfig(auto=True, include=("4", "5"), exclude=("1",)),
    )
    assert [c.channel_id for c in res.watched] == ["3", "4"]
    assert res.invalid_included == ("5",)

    # auto=False watches only explicit valid includes
    manual_res = compute_watched_channels(
        channels,
        everyone_role_id=everyone_id,
        everyone_permissions=VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT,
        member_role_permissions=None,
        config=ChannelWatchConfig(auto=False, include=("1", "999")),
    )
    assert [c.channel_id for c in manual_res.watched] == ["1"]
    assert manual_res.invalid_included == ("999",)

    # Administrator member role can view & send -> watches announcement only, not text
    admin_res = compute_watched_channels(
        channels,
        everyone_role_id=everyone_id,
        everyone_permissions=0,
        member_role_permissions=ADMINISTRATOR_BIT,
        config=ChannelWatchConfig(auto=True, member_role=verified_id),
    )
    assert [c.channel_id for c in admin_res.watched] == ["1", "2"]

    gated_channels = [
        ChannelSnapshot(
            "10",
            everyone_id,
            "announcements",
            ChannelKind.ANNOUNCEMENT,
            (
                PermissionOverwrite(everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT),
                PermissionOverwrite(verified_id, "role", allow=VIEW_CHANNEL_BIT, deny=0),
            ),
        ),
        ChannelSnapshot(
            "11",
            everyone_id,
            "mod-announcements",
            ChannelKind.ANNOUNCEMENT,
            (PermissionOverwrite(everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT),),
        ),
        ChannelSnapshot(
            "12",
            everyone_id,
            "updates",
            ChannelKind.TEXT,
            (
                PermissionOverwrite(everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT),
                PermissionOverwrite(
                    verified_id, "role", allow=VIEW_CHANNEL_BIT, deny=SEND_MESSAGES_BIT
                ),
            ),
        ),
        ChannelSnapshot(
            "13",
            everyone_id,
            "lounge",
            ChannelKind.TEXT,
            (
                PermissionOverwrite(everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT),
                PermissionOverwrite(
                    verified_id, "role", allow=VIEW_CHANNEL_BIT | SEND_MESSAGES_BIT, deny=0
                ),
            ),
        ),
    ]

    gated_res = compute_watched_channels(
        gated_channels,
        everyone_role_id=everyone_id,
        everyone_permissions=0,
        member_role_permissions=SEND_MESSAGES_BIT,
        config=ChannelWatchConfig(auto=True, member_role=verified_id),
    )
    assert [c.channel_id for c in gated_res.watched] == ["10", "12"]


def test_watcher_own_channel_and_audit_log_permission_calculation() -> None:
    everyone_id = "111"
    watcher_role = "333"
    watcher_role_2 = "334"
    unrelated_admin_role = "444"
    guild_roles = {
        everyone_id: 0,
        watcher_role: 0,
        watcher_role_2: 0,
        unrelated_admin_role: ADMINISTRATOR_BIT | VIEW_AUDIT_LOG_BIT,
    }

    # Role allow overrides another held role's deny (Discord union precedence)
    ch = ChannelSnapshot(
        "500",
        everyone_id,
        "rules",
        ChannelKind.TEXT,
        (
            PermissionOverwrite(
                everyone_id, "role", allow=0, deny=VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT
            ),
            PermissionOverwrite(watcher_role, "role", allow=0, deny=READ_MESSAGE_HISTORY_BIT),
            PermissionOverwrite(
                watcher_role_2, "role", allow=VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT, deny=0
            ),
        ),
    )
    assert (
        watcher_can_read_channel(
            ch,
            watcher_user_id=WATCHER_ID,
            watcher_role_ids=(watcher_role, watcher_role_2),
            everyone_role_id=everyone_id,
            role_permissions=guild_roles,
        )
        is True
    )

    ch_no_hist = ChannelSnapshot(
        "500",
        everyone_id,
        "rules",
        ChannelKind.TEXT,
        (PermissionOverwrite(WATCHER_ID, "member", allow=0, deny=READ_MESSAGE_HISTORY_BIT),),
    )
    assert (
        watcher_can_read_channel(
            ch_no_hist,
            watcher_user_id=WATCHER_ID,
            watcher_role_ids=(watcher_role,),
            everyone_role_id=everyone_id,
            role_permissions={everyone_id: VIEW_CHANNEL_BIT | READ_MESSAGE_HISTORY_BIT},
        )
        is False
    )
    assert (
        watcher_can_read_channel(
            ch_no_hist,
            watcher_user_id=WATCHER_ID,
            watcher_role_ids=(watcher_role,),
            everyone_role_id=everyone_id,
            role_permissions={everyone_id: 0},
            is_owner=True,
        )
        is True
    )
    assert (
        watcher_can_read_channel(
            ch_no_hist,
            watcher_user_id=WATCHER_ID,
            watcher_role_ids=(unrelated_admin_role,),
            everyone_role_id=everyone_id,
            role_permissions=guild_roles,
        )
        is True
    )

    # Unrelated Admin role in guild_roles MUST NOT grant audit log to the watcher
    assert (
        watcher_has_audit_log(
            watcher_role_ids=(watcher_role,),
            everyone_role_id=everyone_id,
            role_permissions=guild_roles,
        )
        is False
    )
    assert (
        watcher_has_audit_log(
            watcher_role_ids=(watcher_role,),
            everyone_role_id=everyone_id,
            role_permissions={**guild_roles, watcher_role: VIEW_AUDIT_LOG_BIT},
        )
        is True
    )
    assert (
        watcher_has_audit_log(
            watcher_role_ids=(),
            everyone_role_id=everyone_id,
            role_permissions=guild_roles,
            is_owner=True,
        )
        is True
    )


def test_first_read_window_24h_oldest_first_50_msg_floor_and_empty_first_read(
    tmp_path: Path,
) -> None:
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    db_path = tmp_path / "watcher.db"

    with Store(db_path) as store:
        watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)

        ch_fail = ChannelSnapshot("10", "111", "locked", ChannelKind.TEXT, (), last_message_id="99")
        fail_outcome = watcher.process_first_read(ch_fail, [], now=now)
        assert fail_outcome.failed_empty_read is True
        assert store.get_channel("10") is None

        ch_empty = ChannelSnapshot(
            "11", "111", "new-ch", ChannelKind.TEXT, (), last_message_id=None
        )
        empty_outcome = watcher.process_first_read(ch_empty, [], now=now)
        assert empty_outcome.failed_empty_read is False
        row_empty = store.get_channel("11")
        assert row_empty is not None
        assert row_empty.watermark == "0"

        # First read with:
        # - user:1 posted ONLY 200d ago (50-msg floor) -> retained 183d from `now`
        # - user:5 posted at exact 183d boundary -> retained 183d from `now` (does not alert in 24h)
        # - user:4 posted BOTH 200d ago AND 100d ago -> retains real 100d timestamp (expires +83d)
        # - user:2 posted 10d ago AND 1h ago -> usual (no alert)
        # - user:3 posted 10h ago AND 5h ago -> unusual (alerts ONCE on oldest msg 300)
        # - msg 600 system pin -> ignored, watermark moves to 600
        ch_norm = ChannelSnapshot(
            "12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="600"
        )
        history_newest_first = [
            _msg(
                600,
                created_at=now - dt.timedelta(minutes=30),
                kind=MessageKind.OTHER,
                author_id="9",
                channel_id="12",
            ),
            _msg(550, created_at=now - dt.timedelta(minutes=45), author_id="5", channel_id="12"),
            _msg(500, created_at=now - dt.timedelta(hours=1), author_id="2", channel_id="12"),
            _msg(400, created_at=now - dt.timedelta(hours=5), author_id="3", channel_id="12"),
            _msg(300, created_at=now - dt.timedelta(hours=10), author_id="3", channel_id="12"),
            _msg(250, created_at=now - dt.timedelta(days=100), author_id="4", channel_id="12"),
            _msg(200, created_at=now - dt.timedelta(days=10), author_id="2", channel_id="12"),
            _msg(150, created_at=now - dt.timedelta(days=183), author_id="5", channel_id="12"),
            _msg(120, created_at=now - dt.timedelta(days=200), author_id="4", channel_id="12"),
            _msg(100, created_at=now - dt.timedelta(days=200), author_id="1", channel_id="12"),
        ]
        out = watcher.process_first_read(ch_norm, history_newest_first, now=now)
        assert out.failed_empty_read is False
        assert len(out.findings) == 1
        assert out.findings[0].message.message_id == "300"
        assert out.findings[0].sender.key == "user:3"
        assert out.findings[0].found_on_first_read is True

        ch_row = store.get_channel("12")
        assert ch_row is not None
        assert ch_row.watermark == "600"

        # A3 retention checks
        store.purge_expired(now + dt.timedelta(days=1))
        assert store.is_usual_sender("12", "user:1", now=now + dt.timedelta(days=1)) is True
        # User 4's real 100d-old post MUST NOT be extended to `now` by its 200d-old post
        assert store.is_usual_sender("12", "user:4", now=now + dt.timedelta(days=84)) is False
        assert store.is_usual_sender("12", "user:2", now=now + dt.timedelta(days=174)) is True

        # Calling process_first_read on an already-initialized channel raises
        with pytest.raises(ValueError, match="already has a stored watermark"):
            watcher.process_first_read(ch_norm, history_newest_first, now=now)

        # Unwatched channels skip process_new_messages and preserve unwatched_since
        unwatched_at = now + dt.timedelta(days=1)
        watcher.reconcile_watched_channels("111", {"11"}, now=unwatched_at)
        skipped = watcher.process_new_messages(
            "12",
            [_msg(700, created_at=unwatched_at, author_id="777", channel_id="12")],
            now=unwatched_at,
        )
        assert skipped == ()
        ch12 = store.get_channel("12")
        assert ch12 is not None
        assert ch12.watermark == "600"
        assert ch12.unwatched_since == unwatched_at

        # Re-watching restores checking from watermark 600
        watcher.reconcile_watched_channels("111", {"11", "12"}, now=now + dt.timedelta(days=2))
        ch12_back = store.get_channel("12")
        assert ch12_back is not None
        assert ch12_back.unwatched_since is None
        resumed = watcher.process_new_messages(
            "12",
            [_msg(700, created_at=unwatched_at, author_id="777", channel_id="12")],
            now=now + dt.timedelta(days=2),
        )
        assert len(resumed) == 1
        assert resumed[0].message.message_id == "700"


def test_long_gap_recovery_alerts_once_without_extending_retention(tmp_path: Path) -> None:
    t0 = dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    recover_now = t0 + dt.timedelta(days=250)
    with Store(tmp_path / "gap.db") as store:
        watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
        ch = ChannelSnapshot("12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="10")
        watcher.process_first_read(
            ch,
            [_msg(10, created_at=t0 - dt.timedelta(days=5), author_id="1", channel_id="12")],
            now=t0,
        )

        # Sender 88 posted twice >183d ago (alerts ONCE in sweep, does not extend retention)
        # Sender 99 posted 200d ago AND 50d ago (alerts ONCE in sweep, keeps 50d-old timestamp)
        gap_msgs = [
            _msg(
                20, created_at=recover_now - dt.timedelta(days=200), author_id="88", channel_id="12"
            ),
            _msg(
                21, created_at=recover_now - dt.timedelta(days=199), author_id="88", channel_id="12"
            ),
            _msg(
                22, created_at=recover_now - dt.timedelta(days=200), author_id="99", channel_id="12"
            ),
            _msg(
                23, created_at=recover_now - dt.timedelta(days=50), author_id="99", channel_id="12"
            ),
        ]
        findings = watcher.process_new_messages("12", gap_msgs, now=recover_now)
        assert [(f.message.message_id, f.sender.key) for f in findings] == [
            ("20", "user:88"),
            ("22", "user:99"),
        ]
        # Sender 88's latest post is 199d old -> NOT artificially kept usual past 183d
        assert store.is_usual_sender("12", "user:88", now=recover_now) is False
        # Sender 99's latest post is 50d old -> usual now, expires after 133 more days
        assert store.is_usual_sender("12", "user:99", now=recover_now) is True
        assert (
            store.is_usual_sender("12", "user:99", now=recover_now + dt.timedelta(days=134))
            is False
        )


def test_first_read_stopping_rule_and_5000_cap(tmp_path: Path) -> None:
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    assert should_continue_first_read(49, now - dt.timedelta(days=400), now=now) is True
    assert should_continue_first_read(50, now - dt.timedelta(days=184), now=now) is False
    assert should_continue_first_read(200, now - dt.timedelta(days=30), now=now) is True
    assert (
        should_continue_first_read(FIRST_READ_MAX_MESSAGES, now - dt.timedelta(hours=1), now=now)
        is False
    )

    with Store(tmp_path / "cap.db") as store:
        watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
        ch = ChannelSnapshot("15", "111", "busy", ChannelKind.TEXT, (), last_message_id="6000")
        msgs = [
            _msg(
                6000 - i,
                created_at=now - dt.timedelta(days=2, seconds=i),
                author_id=str(i),
                channel_id="15",
            )
            for i in range(5010)
        ]
        out = watcher.process_first_read(ch, msgs, now=now)
        assert out.findings == ()
        assert store.is_usual_sender("15", "user:4999", now=now) is True
        assert store.is_usual_sender("15", "user:5000", now=now) is False


def test_live_message_during_first_read_and_sweep_is_neither_lost_nor_repeated(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        with Store(tmp_path / "watcher.db") as store:
            watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
            ch = ChannelSnapshot(
                "12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="110"
            )

            # First read concurrency: msg 110 is in history, msg 120 arrives after history
            fr_started = asyncio.Event()
            release_fr = asyncio.Event()
            fetch_calls = 0
            msg_100 = _msg(
                100, created_at=now - dt.timedelta(days=2), author_id="1", channel_id="12"
            )
            msg_110 = _msg(
                110, created_at=now - dt.timedelta(minutes=1), author_id="55", channel_id="12"
            )
            msg_120 = _msg(120, created_at=now, author_id="66", channel_id="12")

            async def fetch_history() -> list[ChannelMessage]:
                nonlocal fetch_calls
                fetch_calls += 1
                fr_started.set()
                await release_fr.wait()
                return [msg_110, msg_100]

            fr_task = asyncio.create_task(watcher.handle_first_read(ch, fetch_history, now=now))
            await fr_started.wait()
            live_dup = asyncio.create_task(watcher.handle_live_message(msg_110, now=now))
            live_after = asyncio.create_task(watcher.handle_live_message(msg_120, now=now))
            await asyncio.sleep(0.01)
            release_fr.set()

            fr_out = await fr_task
            dup_findings = await live_dup
            after_findings = await live_after
            assert [f.message.message_id for f in fr_out.findings] == ["110"]
            assert dup_findings == ()
            assert [f.message.message_id for f in after_findings] == ["120"]

            # Second handle_first_read call is idempotent and does not invoke fetch_history
            fr_second = await watcher.handle_first_read(ch, fetch_history, now=now)
            assert fetch_calls == 1
            assert fr_second.findings == ()

            # Sweep concurrency: live msg 200 already included in sweep -> handled once
            sweep_started = asyncio.Event()
            release_sweep = asyncio.Event()
            msg_200 = _msg(200, created_at=now, author_id="99", channel_id="12")

            async def fetch_including_200(after_id: str) -> list[ChannelMessage]:
                assert after_id == "120"
                sweep_started.set()
                await release_sweep.wait()
                return [msg_200]

            sweep_task = asyncio.create_task(watcher.handle_sweep(ch, fetch_including_200, now=now))
            await sweep_started.wait()
            live_task = asyncio.create_task(watcher.handle_live_message(msg_200, now=now))
            await asyncio.sleep(0.01)
            release_sweep.set()

            sweep_findings = await sweep_task
            live_findings = await live_task
            assert len(sweep_findings) + len(live_findings) == 1

            # Sweep concurrency: live msg 300 NOT in sweep -> handled once by live
            sweep2_started = asyncio.Event()
            release_sweep2 = asyncio.Event()
            msg_300 = _msg(
                300, created_at=now + dt.timedelta(seconds=5), author_id="88", channel_id="12"
            )

            async def fetch_empty(after_id: str) -> list[ChannelMessage]:
                assert after_id == "200"
                sweep2_started.set()
                await release_sweep2.wait()
                return []

            sweep2_task = asyncio.create_task(watcher.handle_sweep(ch, fetch_empty, now=now))
            await sweep2_started.wait()
            live2_task = asyncio.create_task(watcher.handle_live_message(msg_300, now=now))
            await asyncio.sleep(0.01)
            release_sweep2.set()

            s2 = await sweep2_task
            l2 = await live2_task
            assert len(s2) == 0
            assert len(l2) == 1
            assert l2[0].message.message_id == "300"

    asyncio.run(_run())


@given(
    initial_senders=st.lists(st.integers(min_value=1, max_value=5), min_size=1, max_size=8),
    post_watermark_events=st.lists(
        st.tuples(
            st.integers(min_value=1000, max_value=5000),
            st.integers(min_value=1, max_value=10),
            st.booleans(),
        ),
        min_size=1,
        max_size=25,
    ),
    unreadable_gap_events=st.lists(
        st.tuples(
            st.integers(min_value=5001, max_value=9000),
            st.integers(min_value=11, max_value=20),
        ),
        min_size=1,
        max_size=10,
    ),
)
def test_hypothesis_no_duplicate_handling_post_watermark_checked_and_gap_checked(
    initial_senders: list[int],
    post_watermark_events: list[tuple[int, int, bool]],
    unreadable_gap_events: list[tuple[int, int]],
) -> None:
    now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
    with tempfile.TemporaryDirectory() as tmp, Store(Path(tmp) / "prop.db") as store:
        watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
        ch = ChannelSnapshot(
            "12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="999"
        )

        initial_msgs = [
            _msg(
                100 + idx,
                created_at=now - dt.timedelta(days=5),
                author_id=str(sender_num),
                channel_id="12",
            )
            for idx, sender_num in enumerate(initial_senders)
        ]
        initial_msgs.reverse()
        out = watcher.process_first_read(ch, initial_msgs, now=now)
        assert out.findings == ()

        expected_usual = {f"user:{s}" for s in initial_senders}
        alerted_msg_ids: set[str] = set()

        by_id: dict[int, ChannelMessage] = {}
        for msg_id, sender_num, is_counted in post_watermark_events:
            by_id[msg_id] = _msg(
                msg_id,
                created_at=now + dt.timedelta(seconds=msg_id - 1000),
                kind=MessageKind.DEFAULT if is_counted else MessageKind.OTHER,
                author_id=str(sender_num),
                channel_id="12",
            )
        ordered_post = [by_id[k] for k in sorted(by_id)]

        mid = max(1, len(ordered_post) // 2)
        chunk1 = ordered_post[:mid]
        chunk2 = ordered_post

        for batch in (chunk1, chunk1, chunk2, chunk2):
            findings = watcher.process_new_messages("12", batch, now=now)
            for finding in findings:
                assert finding.message.message_id not in alerted_msg_ids
                alerted_msg_ids.add(finding.message.message_id)
                assert finding.sender.key not in expected_usual
                expected_usual.add(finding.sender.key)

        for msg in ordered_post:
            if msg.kind is MessageKind.DEFAULT:
                assert f"user:{msg.author_id}" in expected_usual

        # Unreadable gap: messages posted 8 days before recovery (>24h old!) MUST be checked,
        # never silently learned, and replaying initial + gap messages yields zero duplicates.
        gap_by_id: dict[int, ChannelMessage] = {}
        for idx, (msg_id, sender_num) in enumerate(unreadable_gap_events):
            gap_by_id[msg_id] = _msg(
                msg_id,
                created_at=now + dt.timedelta(days=2, seconds=idx),
                author_id=str(sender_num),
                channel_id="12",
            )
        gap_msgs = [gap_by_id[k] for k in sorted(gap_by_id)]
        recover_now = now + dt.timedelta(days=10)
        gap_findings = watcher.process_new_messages("12", gap_msgs, now=recover_now)
        distinct_gap_senders = {f"user:{m.author_id}" for m in gap_msgs}
        assert {f.sender.key for f in gap_findings} == distinct_gap_senders
        assert len(gap_findings) == len(distinct_gap_senders)
        assert watcher.process_new_messages("12", [*initial_msgs, *gap_msgs], now=recover_now) == ()


def test_prepare_alerts_awaited_even_with_empty_preview_in_all_handles(tmp_path: Path) -> None:
    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        with Store(tmp_path / "preview_mismatch.db") as store:
            watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)

            def _empty_preview(*_args: object, **_kwargs: object) -> tuple[Any, ...]:
                return ()

            cast(Any, watcher)._preview_first_read_candidates = _empty_preview
            cast(Any, watcher)._preview_new_messages_candidates = _empty_preview
            called: list[tuple[object, ...]] = []
            committed: list[tuple[str, ...]] = []

            async def prepare(candidates: tuple[object, ...]) -> Any:
                called.append(tuple(candidates))

                def _commit(findings: tuple[Any, ...]) -> None:
                    committed.append(tuple(f.message.message_id for f in findings))

                return _commit

            ch_first = ChannelSnapshot(
                "13", "111", "new-channel", ChannelKind.ANNOUNCEMENT, (), last_message_id="300"
            )
            first_msg = _msg(
                300,
                created_at=now - dt.timedelta(hours=1),
                author_id="88",
                channel_id="13",
            )

            async def fetch_history() -> list[ChannelMessage]:
                return [first_msg]

            first_out = await watcher.handle_first_read(
                ch_first, fetch_history, now=now, prepare_alerts=prepare
            )
            assert [f.message.message_id for f in first_out.findings] == ["300"]

            store.upsert_channel("12", "111", "100", first_watched_at=now - dt.timedelta(days=1))
            ch = ChannelSnapshot(
                "12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="200"
            )
            sweep_msg = _msg(200, created_at=now, author_id="77", channel_id="12")

            async def fetch_after(wm: str) -> list[ChannelMessage]:
                assert wm == "100"
                return [sweep_msg]

            sweep_findings = await watcher.handle_sweep(
                ch, fetch_after, now=now, prepare_alerts=prepare
            )
            assert [f.message.message_id for f in sweep_findings] == ["200"]

            live_msg = _msg(201, created_at=now, author_id="78", channel_id="12")
            live_findings = await watcher.handle_live_message(
                live_msg, now=now, prepare_alerts=prepare
            )
            assert [f.message.message_id for f in live_findings] == ["201"]

            assert called == [(), (), ()]
            assert committed == [("300",), ("200",), ("201",)]

    asyncio.run(_run())


def test_live_message_whose_channel_is_unwatched_meanwhile_is_checked_once_it_is_back(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        with Store(tmp_path / "watcher.db") as store:
            watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
            ch = ChannelSnapshot("12", "111", "ann", ChannelKind.ANNOUNCEMENT, ())
            store.upsert_channel("12", "111", "100", first_watched_at=now)
            first = _msg(101, created_at=now, author_id="55", channel_id="12")
            later = _msg(102, created_at=now, author_id="66", channel_id="12")

            async def _unwatched_during_lookup(_findings: object) -> FindingsCommit:
                watcher.reconcile_watched_channels("111", set(), now=now)
                return lambda _found: None

            async def _fetch(after_id: str) -> list[ChannelMessage]:
                assert after_id == "100"
                return [first, later]

            assert (
                await watcher.handle_live_message(
                    first, now=now, prepare_alerts=_unwatched_during_lookup
                )
                == ()
            )
            watcher.reconcile_watched_channels("111", {"12"}, now=now)
            assert await watcher.handle_live_message(later, now=now) == ()
            found = await watcher.handle_sweep(ch, _fetch, now=now)
            assert [f.message.message_id for f in found] == ["101", "102"]

    asyncio.run(_run())


def test_sweep_cap_keeps_channel_pending_across_live_message_and_restart(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        db_path = tmp_path / "sweep_cap.db"
        ch_id = "12"
        old_id = "100"
        full_page = [
            _msg(msg_id, created_at=now, author_id="77", channel_id=ch_id)
            for msg_id in range(101, 101 + SWEEP_MAX_MESSAGES)
        ]
        last_full_id = str(101 + SWEEP_MAX_MESSAGES - 1)
        with Store(db_path) as store:
            store.upsert_channel(ch_id, "111", old_id, first_watched_at=now - dt.timedelta(days=1))
            watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
            ch = ChannelSnapshot(
                ch_id, "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="5106"
            )

            async def fetch_full(after_id: str) -> list[ChannelMessage]:
                assert after_id == old_id
                return full_page

            findings = await watcher.handle_sweep(ch, fetch_full, now=now)
            assert [f.message.message_id for f in findings] == ["101"]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == last_full_id

            # Live traffic must not move the watermark while the backlog page is still unread.
            live = _msg(5106, created_at=now, author_id="88", channel_id=ch_id)
            assert await watcher.handle_live_message(live, now=now) == ()
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == last_full_id

        # Restart: the pending-sweep flag survives, so live still waits for the rest of the log.
        with Store(db_path) as store:
            watcher2 = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
            assert await watcher2.handle_live_message(live, now=now) == ()
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == last_full_id

            remainder = [
                _msg(msg_id, created_at=now, author_id="99", channel_id=ch_id)
                for msg_id in range(5101, 5106)
            ]
            remainder.append(live)
            remainder[2] = _msg(5103, created_at=now, author_id="attacker", channel_id=ch_id)

            async def fetch_rest(after_id: str) -> list[ChannelMessage]:
                assert after_id == last_full_id
                return remainder

            rest = await watcher2.handle_sweep(ch, fetch_rest, now=now)
            assert any(f.message.message_id == "5103" for f in rest)
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == "5106"

            # Once the backlog is fully read, live handling resumes.
            later = _msg(5107, created_at=now, author_id="100", channel_id=ch_id)
            after = await watcher2.handle_live_message(later, now=now)
            assert [f.message.message_id for f in after] == ["5107"]
            row = store.get_channel(ch_id)
            assert row is not None and row.watermark == "5107"

    asyncio.run(_run())


def test_first_read_clears_a_flag_left_from_before_the_row_was_purged(tmp_path: Path) -> None:
    async def _run() -> None:
        now = dt.datetime(2026, 12, 7, 12, 0, 0, tzinfo=UTC)
        with Store(tmp_path / "stale_flag.db") as store:
            watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
            store.upsert_channel("12", "111", "100", first_watched_at=now - dt.timedelta(days=60))
            ch = ChannelSnapshot(
                "12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="200"
            )

            async def failing_fetch(_wm: str) -> list[ChannelMessage]:
                raise RuntimeError("read failed")

            with pytest.raises(RuntimeError, match="read failed"):
                await watcher.handle_sweep(ch, failing_fetch, now=now)
            store.mark_channel_unwatched("12", now - dt.timedelta(days=31))
            store.purge_expired(now=now)
            assert store.get_channel("12") is None

            async def fetch_history() -> list[ChannelMessage]:
                return [_msg(200, created_at=now, author_id="77", channel_id="12")]

            await watcher.handle_first_read(ch, fetch_history, now=now)
            live = await watcher.handle_live_message(
                _msg(201, created_at=now, author_id="78", channel_id="12"), now=now
            )
            assert [f.message.message_id for f in live] == ["201"]

    asyncio.run(_run())


def test_channel_watcher_process_new_messages_rolls_back_watermark_and_senders(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t0 = dt.datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    with Store(tmp_path / "channel_rollback.db") as store:
        watcher = ChannelWatcher(store=store, watcher_user_id=WATCHER_ID)
        ch = ChannelSnapshot("12", "111", "ann", ChannelKind.ANNOUNCEMENT, (), last_message_id="10")
        watcher.process_first_read(
            ch,
            [_msg(10, created_at=t0 - dt.timedelta(days=5), author_id="1", channel_id="12")],
            now=t0,
        )

        original_upsert_channel = store.upsert_channel

        def _boom(
            channel_id: str,
            server_id: str,
            watermark: str,
            *,
            first_watched_at: dt.datetime,
            unwatched_since: dt.datetime | None = None,
        ) -> None:
            original_upsert_channel(
                channel_id,
                server_id,
                watermark,
                first_watched_at=first_watched_at,
                unwatched_since=unwatched_since,
            )
            raise RuntimeError("simulated crash")

        monkeypatch.setattr(store, "upsert_channel", _boom)
        later = t0 + dt.timedelta(hours=1)
        with pytest.raises(RuntimeError, match="simulated crash"):
            watcher.process_new_messages(
                "12",
                [_msg(11, created_at=later, author_id="2", channel_id="12")],
                now=later,
            )
        row = store.get_channel("12")
        assert row is not None
        assert row.watermark == "10"
        assert store.is_usual_sender("12", "user:2", now=later) is False
        assert store.is_usual_sender("12", "user:1", now=later) is True

        monkeypatch.undo()
        findings = watcher.process_new_messages(
            "12",
            [_msg(11, created_at=later, author_id="2", channel_id="12")],
            now=later,
        )
        assert len(findings) == 1
        assert findings[0].sender.key == "user:2"
        row_after = store.get_channel("12")
        assert row_after is not None
        assert row_after.watermark == "11"
