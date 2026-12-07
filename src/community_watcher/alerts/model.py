"""Structured alert model shared across all delivery destinations."""

from __future__ import annotations

from dataclasses import dataclass

from community_watcher.config import Severity


@dataclass(frozen=True, slots=True)
class AlertLink:
    """Named outbound link attached to an alert (discord.com or configured status page only)."""

    label: str
    url: str


@dataclass(frozen=True, slots=True)
class Alert:
    """Format-agnostic alert rendered independently for each configured destination."""

    severity: Severity
    title: str
    lines: tuple[str, ...]
    links: tuple[AlertLink, ...] = ()
    mention: bool = False
    is_resolved: bool = False
    is_test: bool = False
    bypass_min_severity: bool = False
    exclude_destination: str | None = None
    silent: bool = False

    @property
    def effective_mention(self) -> bool:
        """Mentions are allowed strictly on real, non-resolved, non-test HIGH alerts."""
        return (
            self.mention
            and self.severity is Severity.HIGH
            and not self.is_resolved
            and not self.is_test
        )

    @property
    def telegram_disable_notification(self) -> bool:
        """HIGH and MEDIUM notify; LOW and resolved are sent silently on Telegram."""
        return self.silent or self.is_resolved or self.severity is Severity.LOW
