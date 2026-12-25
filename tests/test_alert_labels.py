"""Server and channel names in alerts come from discord.py's cache, not from a full snapshot."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, cast

import pytest

from community_watcher.config import (
    AppConfig,
    BotWatchModuleConfig,
    ChannelWatchConfig,
    ModulesConfig,
    SecretStr,
    ServerConfig,
)
from community_watcher.gateway import DiscordPyClient, WatcherRuntime
from community_watcher.store import Store

SERVER = "222222222222222222"
CHANNEL = "333333333333333333"
GONE = "444444444444444444"


def test_labels_match_the_snapshot_names_without_building_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A snapshot converts every role and channel overwrite of the server.

    Building two for each unusual sender, and two for each channel in one alert, held up
    every live event on a large server.
    """

    async def _run() -> None:
        config = AppConfig(
            discord_token_env="DISCORD_TOKEN",
            discord_token=SecretStr("fake-token"),
            modules=ModulesConfig(bot_watch=BotWatchModuleConfig()),
            servers=(ServerConfig(id=SERVER, bots=(), channels=ChannelWatchConfig()),),
            alerts=(),
        )
        client = DiscordPyClient(config=config)
        cast(Any, client)._connection._add_guild_from_data(
            {
                "id": SERVER,
                "name": "Test Server",
                "roles": [],
                "channels": [
                    {
                        "id": CHANNEL,
                        "type": 0,
                        "name": "rules",
                        "position": 0,
                        "permission_overwrites": [],
                    }
                ],
            }
        )
        snapshot = client.get_guild(SERVER)
        assert snapshot is not None

        def _no_snapshot(server_id: str) -> None:
            raise AssertionError(f"snapshot of {server_id} built for a name")

        monkeypatch.setattr(client, "get_guild", _no_snapshot)
        with Store(tmp_path / "labels.db") as store:
            runtime = cast(
                Any,
                WatcherRuntime(
                    config=config, store=store, backend=client, enqueue_alert=lambda _a: None
                ),
            )
            assert runtime._server_label(SERVER) == snapshot.name == "Test Server"
            assert runtime._channel_label(SERVER, CHANNEL) == snapshot.channels[0].name == "rules"
            assert runtime._channel_label(SERVER, GONE) == GONE
            assert runtime._channel_label(GONE, CHANNEL) == CHANNEL
            assert runtime._server_label(GONE) == GONE

    asyncio.run(_run())
