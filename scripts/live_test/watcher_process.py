"""Runs the Watcher under test as its own process, with nothing but its own settings."""

from __future__ import annotations

import asyncio
import base64
import binascii
import os
import re
import subprocess
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Protocol
from urllib.parse import urlparse

SRC = Path(__file__).resolve().parents[2] / "src"
CLI_TIMEOUT = 120.0
# What a Python program needs from this PC. Everything else, such as a CONFIG_PATH or another
# bot's token, stays out.
_KEEP_ENV = (
    *("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE"),
    *("LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTPS_PROXY"),
)


class Watcher(Protocol):
    def start(self) -> None: ...

    def stop(self) -> None: ...

    @property
    def stopped_by_itself(self) -> bool: ...

    async def cli(self, *args: str) -> tuple[int, str]: ...

    def written(self) -> dict[str, bytes]: ...


class WatcherProcess:
    def __init__(self, run_dir: Path, settings: Mapping[str, str]) -> None:
        self._dir = run_dir
        self._log = run_dir / "watcher.log"
        self._data = run_dir / "watcher-data"
        self._env = {k: os.environ[k] for k in _KEEP_ENV if k in os.environ}
        self._env |= {"PYTHONPATH": str(SRC), "PYTHONUNBUFFERED": "1", "PYTHONUTF8": "1"}
        self._env |= {**settings, "DATA_DIR": str(self._data)}
        self._command = [sys.executable, "-m", "community_watcher.cli"]
        self._process: subprocess.Popen[bytes] | None = None

    def start(self) -> None:
        with self._log.open("ab") as log:
            self._process = subprocess.Popen(  # noqa: S603
                [*self._command, "run"], cwd=self._dir, env=self._env, stdout=log, stderr=log
            )

    def stop(self) -> None:
        """As `docker stop` does: ask, wait 10 s, kill. Windows can't ask, so it kills."""
        process, self._process = self._process, None
        if process is None:
            return
        process.terminate()
        try:
            process.wait(10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()

    @property
    def stopped_by_itself(self) -> bool:
        return self._process is not None and self._process.poll() is not None

    async def cli(self, *args: str) -> tuple[int, str]:
        """Exit code and standard output of one command. The log gets both that and errors."""
        with self._log.open("ab") as log:
            process = await asyncio.create_subprocess_exec(
                *self._command, *args, cwd=self._dir, env=self._env, stdout=-1, stderr=log
            )
            try:
                out, _ = await asyncio.wait_for(process.communicate(), CLI_TIMEOUT)
            except TimeoutError:
                process.kill()
                await process.wait()
                return -1, ""
            log.write(out)
        return process.returncode or 0, out.decode("utf-8", "replace")

    def written(self) -> dict[str, bytes]:
        """Everything Watcher wrote: its log and its database files."""
        paths = [self._log, *self._data.glob("**/*")]
        return {p.name: p.read_bytes() for p in paths if p.is_file()}


def secret_parts(secret: str) -> list[str]:
    """The pieces of a token or link that must not turn up anywhere. None: can't be searched."""
    text = secret.strip().lstrip("\ufeff").strip()
    if text.startswith("https://"):
        url = urlparse(text)
        text = f"{url.path}?{url.query}".strip("/?")
    pieces = [p for p in re.split(r"[/.:?=&]", text) if p and not _is_an_id(p)]
    # A short piece may be an ordinary word, so it only counts if there is nothing longer.
    long = [p for p in pieces if len(p) >= 12]
    return long or [p for p in dict.fromkeys((text, *pieces)) if len(p) >= 6]


def _is_an_id(part: str) -> bool:
    """A Discord ID, also as the first part of a bot token. IDs are public."""
    if part.isdigit():
        return True
    try:
        return base64.b64decode(part + "=" * (-len(part) % 4), validate=True).isdigit()
    except binascii.Error:
        return False


def bot_id_from_token(token: str) -> str:
    """The first part of a bot token is the bot's ID."""
    part = token.strip().partition(".")[0]
    try:
        decoded = base64.b64decode(part + "=" * (-len(part) % 4), validate=True).decode("ascii")
    except (binascii.Error, UnicodeDecodeError):
        decoded = ""
    if not re.fullmatch(r"[0-9]{15,21}", decoded):
        raise ValueError("That isn't a Discord bot token.")
    return decoded
