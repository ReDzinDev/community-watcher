"""The helper bot: what it can do on Discord, and the checks before it may do anything.

It changes things only in the test server. In the alert server it reads the alert channel and
writes the steps for the person running the test.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
from typing import Any, Protocol, cast
from urllib.parse import quote

import aiohttp
import discord
from discord.http import Route
from scripts.live_test.judge import SeenAlert, parse_alert

MAX_MEMBERS = 8  # two people, Watcher, the helper, one security bot, and some room
PREFIX = "cw-live-"  # everything the kit creates is called this
REQUEST_TIMEOUT = 60.0

VIEW, SEND, HISTORY = 1 << 10, 1 << 11, 1 << 16
KICK, BAN, MANAGE_CHANNELS, REACT, AUDIT_LOG = 1 << 1, 1 << 2, 1 << 4, 1 << 6, 1 << 7
CREATE_INVITE, MANAGE_ROLES, MANAGE_WEBHOOKS = 1, 1 << 28, 1 << 29
TEST_SERVER_PERMISSIONS = (
    VIEW | SEND | HISTORY | KICK | BAN | MANAGE_CHANNELS | AUDIT_LOG | CREATE_INVITE
) | (MANAGE_ROLES | MANAGE_WEBHOOKS)
ALERT_SERVER_PERMISSIONS = VIEW | SEND | HISTORY | REACT

AUDIT_ROLE_UPDATE, AUDIT_BOT_ADD = 25, 28
YES, NO = "\N{WHITE HEAVY CHECK MARK}", "\N{CROSS MARK}"


class DiscordError(Exception):
    """A request to Discord failed. Holds the status only: never a URL, a token or a reply."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Discord answered {status}" if status else "Discord didn't answer")
        self.status = status


class Refused(Exception):
    """The kit won't run on this server."""


class ContentHidden(Exception):
    """Alerts arrive but their text is empty: the helper's Message Content intent is off."""


class Discord(Protocol):
    """The two things the helper needs from Discord."""

    async def call(
        self, method: str, path: str, *, json: object = None, params: dict[str, Any] | None = None
    ) -> Any: ...

    async def set_online(self, online: bool) -> None: ...


class RealDiscord:
    """Discord through discord.py: its REST client, plus a gateway session to be online."""

    def __init__(self, token: str) -> None:
        self._token = token
        self._rest = discord.Client(intents=discord.Intents.none())
        self._session: tuple[discord.Client, asyncio.Task[None]] | None = None

    async def login(self) -> None:
        try:
            await self._rest.login(self._token)
        except discord.HTTPException as exc:
            raise DiscordError(exc.status) from None

    async def close(self) -> None:
        await self.set_online(False)
        await self._rest.close()

    async def call(
        self, method: str, path: str, *, json: object = None, params: dict[str, Any] | None = None
    ) -> Any:
        options: dict[str, Any] = {}
        if json is not None:
            options["json"] = json
        if params is not None:
            options["params"] = params
        try:
            async with asyncio.timeout(REQUEST_TIMEOUT):
                return await self._rest.http.request(Route(method, path), **options)
        except discord.HTTPException as exc:
            raise DiscordError(exc.status) from None
        except (TimeoutError, OSError, aiohttp.ClientError, discord.DiscordException):
            raise DiscordError(0) from None

    async def set_online(self, online: bool) -> None:
        if self._session is not None:
            client, task = self._session
            self._session = None
            await client.close()
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        if online:
            client = discord.Client(intents=discord.Intents(guilds=True))
            task = asyncio.create_task(client.start(self._token))
            self._session = (client, task)
            ready = asyncio.create_task(client.wait_until_ready())
            await asyncio.wait({ready, task}, timeout=30, return_when=asyncio.FIRST_COMPLETED)
            if not client.is_ready():
                ready.cancel()
                raise DiscordError(0)


class HelperBot:
    def __init__(self, discord_api: Discord, *, test_server: str, webhook_url: str) -> None:
        self._api = discord_api
        self.test_server = test_server
        self._webhook_path = "/webhooks/" + webhook_url.partition("/webhooks/")[2]
        self.user_id = ""
        self.owner_id = ""  # of the helper's application: the person running the test
        self.alert_server = ""
        self.alert_channel = ""
        self._alert_webhook = ""

    # --- Before the test ---

    async def look_around(self) -> None:
        """Learn who we are and where the alerts go. Changes nothing."""
        self.user_id = str((await self._api.call("GET", "/users/@me"))["id"])
        app = await self._api.call("GET", "/applications/@me")
        team = app.get("team")
        self.owner_id = str(team["owner_user_id"] if team else app["owner"]["id"])
        webhook = await self._api.call("GET", self._webhook_path)
        self.alert_server = str(webhook["guild_id"])
        self.alert_channel = str(webhook["channel_id"])
        self._alert_webhook = str(webhook["id"])
        if self.alert_server == self.test_server:
            raise Refused("The alert webhook must be in another server than the test server.")

    def invite_url(self, server: str) -> str:
        perms = TEST_SERVER_PERMISSIONS if server == self.test_server else ALERT_SERVER_PERMISSIONS
        return bot_invite(self.user_id, perms, server)

    async def servers(self) -> set[str]:
        found = await self._api.call("GET", "/users/@me/guilds")
        return {str(g["id"]) for g in found}

    async def refuse_other_servers(self) -> None:
        extra = await self.servers() - {self.test_server, self.alert_server}
        if extra:
            raise Refused(
                f"The helper bot is in {len(extra)} other server(s). Remove it there first: it "
                "may only be in the test server and the alert server."
            )

    async def check_test_server(self) -> tuple[str, int]:
        """The test server's name and member count, or Refused."""
        await self.refuse_other_servers()
        guild = await self._api.call(
            "GET", f"/guilds/{self.test_server}", params={"with_counts": "true"}
        )
        members = guild.get("approximate_member_count")
        if not isinstance(members, int) or members < 1:
            raise Refused("Discord didn't say how many members the test server has.")
        if members > MAX_MEMBERS:
            raise Refused(
                f"The test server has {members} members, more than {MAX_MEMBERS}. "
                "This kit kicks and changes roles, so it only runs in an empty test server."
            )
        if str(guild["owner_id"]) != self.owner_id:
            raise Refused("The test server doesn't belong to the owner of the helper bot.")
        return str(guild["name"]), members

    async def alert_role(self) -> str | None:
        """The helper's own role in the alert server: Watcher can ping it without bothering you."""
        guild = await self._api.call("GET", f"/guilds/{self.alert_server}")
        for role in guild["roles"]:
            tags = cast(dict[str, Any], role.get("tags") or {})
            if str(tags.get("bot_id")) == self.user_id:
                return str(role["id"])
        return None

    # --- The alert channel ---

    async def say(self, text: str, *, ping: bool = False) -> int:
        """Write in the alert channel. The ID it returns is the starting time of a check."""
        body = {
            "content": f"<@{self.owner_id}> {text}" if ping else text,
            "allowed_mentions": {"users": [self.owner_id] if ping else [], "parse": []},
            "flags": 4,  # no link previews
        }
        message = await self._api.call(
            "POST", f"/channels/{self.alert_channel}/messages", json=body
        )
        return int(message["id"])

    async def read_alerts(self, after_id: int) -> tuple[list[SeenAlert], int]:
        """Watcher's alerts after `after_id`, and the newest message ID read."""
        alerts: list[SeenAlert] = []
        while True:
            page = cast(
                list[dict[str, Any]],
                await self._api.call(
                    "GET",
                    f"/channels/{self.alert_channel}/messages",
                    params={"after": after_id, "limit": 100},
                ),
            )
            for message in page:
                after_id = max(after_id, int(message["id"]))
                if str(message.get("webhook_id")) != self._alert_webhook:
                    continue
                if not message.get("content"):
                    raise ContentHidden
                alerts.append(parse_alert(int(message["id"]), message["content"]))
            if len(page) < 100:
                return alerts, after_id

    async def add_answers(self, message_id: int) -> None:
        for emoji in (YES, NO):
            await self._api.call("PUT", f"{self._reactions(message_id, emoji)}/@me")

    async def answer(self, message_id: int) -> bool | None:
        """The owner's click on one of the answers, if there is one."""
        for emoji in (NO, YES):
            users = await self._api.call("GET", self._reactions(message_id, emoji))
            if any(str(u["id"]) == self.owner_id for u in users):
                return emoji == YES
        return None

    def _reactions(self, message_id: int, emoji: str) -> str:
        channel = f"/channels/{self.alert_channel}"
        return f"{channel}/messages/{message_id}/reactions/{quote(emoji)}"

    # --- The test server ---

    async def is_member(self, user_id: str) -> bool:
        try:
            await self._api.call("GET", f"/guilds/{self.test_server}/members/{user_id}")
        except DiscordError as exc:
            if exc.status == 404:
                return False
            raise
        return True

    async def name_of(self, user_id: str) -> str:
        member = await self._api.call("GET", f"/guilds/{self.test_server}/members/{user_id}")
        user = member["user"]
        name = member.get("nick") or user.get("global_name") or user["username"]
        return re.sub(r"[^\w .-]", "", str(name)) or "unnamed"

    async def outranks(self, user_id: str) -> bool:
        """Whether Discord lets the helper kick this member: its highest role must be higher."""
        guild = await self._api.call("GET", f"/guilds/{self.test_server}")
        rank = {str(r["id"]): (int(r["position"]), -int(r["id"])) for r in guild["roles"]}

        async def _top(uid: str) -> tuple[int, int]:
            member = await self._api.call("GET", f"/guilds/{self.test_server}/members/{uid}")
            return max((rank[str(r)] for r in member["roles"] if str(r) in rank), default=(0, 0))

        return await _top(self.user_id) > await _top(user_id)

    async def audit_entry(self, action: int, target_id: str) -> tuple[int, str] | None:
        """ID and actor of the newest audit-log entry of this kind about `target_id`."""
        log = await self._api.call(
            "GET",
            f"/guilds/{self.test_server}/audit-logs",
            params={"action_type": action, "limit": 50},
        )
        ours = [e for e in log["audit_log_entries"] if str(e.get("target_id")) == target_id]
        if not ours:
            return None
        newest = max(ours, key=lambda e: int(e["id"]))
        return int(newest["id"]), str(newest["user_id"])

    async def kick(self, user_id: str) -> None:
        if user_id in {self.owner_id, self.user_id}:
            raise Refused("The kit never kicks the owner or itself.")
        await self._api.call("DELETE", f"/guilds/{self.test_server}/members/{user_id}")

    async def create_role(self, name: str, permissions: int) -> str:
        role = await self._api.call(
            "POST",
            f"/guilds/{self.test_server}/roles",
            json={"name": PREFIX + name, "permissions": str(permissions)},
        )
        return str(role["id"])

    async def set_role(self, user_id: str, role_id: str, *, on: bool) -> None:
        path = f"/guilds/{self.test_server}/members/{user_id}/roles/{role_id}"
        await self._api.call("PUT" if on else "DELETE", path)

    async def edit_role(self, role_id: str, **changes: str) -> None:
        path = f"/guilds/{self.test_server}/roles/{role_id}"
        await self._api.call("PATCH", path, json=changes)

    async def create_channel(self, name: str, *, read_only: bool) -> str:
        overwrites = [
            {"id": self.test_server, "type": 0, "allow": "0", "deny": str(SEND)},
            {"id": self.user_id, "type": 1, "allow": str(VIEW | SEND), "deny": "0"},
        ]
        if not read_only:
            overwrites = [{"id": self.test_server, "type": 0, "allow": str(SEND), "deny": "0"}]
        channel = await self._api.call(
            "POST",
            f"/guilds/{self.test_server}/channels",
            json={"name": PREFIX + name, "type": 0, "permission_overwrites": overwrites},
        )
        return str(channel["id"])

    async def hide_channel(self, channel_id: str, user_id: str, *, hidden: bool) -> None:
        """Take one member's View Channel away in one channel, or give it back."""
        path = f"/channels/{channel_id}/permissions/{user_id}"
        if hidden:
            await self._api.call("PUT", path, json={"type": 1, "allow": "0", "deny": str(VIEW)})
        else:
            await self._api.call("DELETE", path)

    async def post(self, channel_id: str, text: str) -> int:
        message = await self._api.call(
            "POST", f"/channels/{channel_id}/messages", json={"content": text}
        )
        return int(message["id"])

    async def create_webhook(self, channel_id: str) -> tuple[str, str]:
        """ID and token."""
        hook = await self._api.call(
            "POST", f"/channels/{channel_id}/webhooks", json={"name": PREFIX + "webhook"}
        )
        return str(hook["id"]), str(hook["token"])

    async def edit_webhook(self, webhook_id: str, **changes: str) -> None:
        await self._api.call("PATCH", f"/webhooks/{webhook_id}", json=changes)

    async def post_as_webhook(self, webhook_id: str, token: str, text: str) -> int:
        message = await self._api.call(
            "POST",
            f"/webhooks/{webhook_id}/{token}",
            json={"content": text},
            params={"wait": "true"},
        )
        return int(message["id"])

    async def create_invite(self, channel_id: str) -> str:
        invite = await self._api.call(
            "POST", f"/channels/{channel_id}/invites", json={"max_age": 7200, "unique": True}
        )
        return f"https://discord.gg/{invite['code']}"

    async def set_online(self, online: bool) -> None:
        await self._api.set_online(online)

    # --- Afterwards ---

    async def _leftovers(self) -> list[str]:
        """The kit's roles and channels. A channel's webhooks and invites go with it."""
        guild = await self._api.call("GET", f"/guilds/{self.test_server}")
        channels = await self._api.call("GET", f"/guilds/{self.test_server}/channels")
        return [
            f"/guilds/{self.test_server}/roles/{r['id']}"
            for r in guild["roles"]
            if str(r["name"]).startswith(PREFIX) and not r.get("managed")
        ] + [f"/channels/{c['id']}" for c in channels if str(c["name"]).startswith(PREFIX)]

    async def clean_up(self) -> list[str]:
        """Delete what the kit created. Returns what is still there."""
        for path in await self._leftovers():
            with contextlib.suppress(DiscordError):
                await self._api.call("DELETE", path)
        return await self._leftovers()

    async def leave_test_server(self) -> None:
        """Nobody needs a bot that can kick there any longer."""
        if self.test_server in await self.servers():
            await self._api.call("DELETE", f"/users/@me/guilds/{self.test_server}")


def bot_invite(app_id: str, permissions: int, server: str) -> str:
    return (
        f"https://discord.com/oauth2/authorize?client_id={app_id}&scope=bot"
        f"&permissions={permissions}&guild_id={server}&disable_guild_select=true"
    )
