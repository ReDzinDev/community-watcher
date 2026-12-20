"""Tests and Hypothesis escaping properties for alert model and renderers."""

from __future__ import annotations

import re
from html.parser import HTMLParser

from hypothesis import given
from hypothesis import strategies as st

from community_watcher.alerts.model import Alert, AlertLink
from community_watcher.alerts.render import (
    escape_discord,
    escape_plain,
    escape_slack,
    escape_telegram_html,
    render_discord_dm,
    render_discord_webhook,
    render_slack,
    render_telegram_html,
    render_telegram_plain,
    visible_html_length,
)
from community_watcher.config import (
    DiscordDmAlertConfig,
    DiscordWebhookAlertConfig,
    SecretStr,
    Severity,
    SlackAlertConfig,
    TelegramAlertConfig,
)

SLACK_WORKING_LINK_OR_MENTION_RE = re.compile(r"<[^>]+>")
SLACK_WORKING_MARKUP_RE = re.compile(r"[*_~`|]")
SLACK_LEADING_QUOTE_RE = re.compile(r"^&gt;")
WORKING_URL_RE = re.compile(r"(?i)(?:https?://|ftp://|mailto:|www\.|\w[.\u3002\uff0e\uff61]\w{2,})")
TG_MENTION_RE = re.compile(r"@[A-Za-z0-9_]")
TG_COMMAND_RE = re.compile(r"(?:^|[^\w/])/[A-Za-z0-9_]")
DISCORD_UNESCAPED_MENTION_RE = re.compile(r"(?<!\\)<[@#]|@(?:everyone|here)")
DISCORD_UNESCAPED_LINK_RE = re.compile(r"(?<!\\)\[.*?(?<!\\)\]\(.*?\)")
DISCORD_UNESCAPED_MARKUP_RE = re.compile(r"(?<!\\)[*_~`|<>[\]()]")
DISCORD_ORDERED_LIST_RE = re.compile(r"^\s*[0-9]+\.\s")

VALID_MSG_URL = (
    "https://discord.com/channels/111111111111111111/222222222222222222/333333333333333333"
)


def _assert_rendered_discord_safe(content: str, name: str) -> None:
    escaped = escape_discord(name)
    lines = content.splitlines()
    assert len(lines) == 3
    title = escaped.strip()
    assert lines[0] == (f"**[MEDIUM] {title}**" if title else "**[MEDIUM]**")
    assert lines[1] == escaped
    assert lines[2] == f"[{escaped}](<{VALID_MSG_URL}>)"
    title_part = lines[0][len("**[MEDIUM] ") : -2] if title else ""
    for part in (title_part, lines[1], escaped):
        assert not DISCORD_UNESCAPED_MENTION_RE.search(part)
        assert not DISCORD_UNESCAPED_LINK_RE.search(part)
        assert not DISCORD_UNESCAPED_MARKUP_RE.search(part)
        assert not DISCORD_ORDERED_LIST_RE.search(part)
        assert not WORKING_URL_RE.search(part)


class _TagBalanceChecker(HTMLParser):
    """Validates well-formedness of rendered Telegram HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.visible_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.stack.append(tag)

    def handle_endtag(self, tag: str) -> None:
        assert self.stack and self.stack[-1] == tag, f"mismatched </{tag}> with stack {self.stack}"
        self.stack.pop()

    def handle_data(self, data: str) -> None:
        self.visible_text.append(data)


@given(
    name=st.text(
        alphabet=st.characters(
            blacklist_categories=("Cs",),
        ),
        max_size=120,
    )
)
def test_hypothesis_no_generated_name_produces_mention_link_or_markup(name: str) -> None:
    slack_escaped = escape_slack(name)
    assert "\n" not in slack_escaped and "\r" not in slack_escaped
    assert not SLACK_WORKING_LINK_OR_MENTION_RE.search(slack_escaped)
    assert not SLACK_WORKING_MARKUP_RE.search(slack_escaped)
    assert not SLACK_LEADING_QUOTE_RE.search(slack_escaped)
    assert not WORKING_URL_RE.search(slack_escaped)

    tg_escaped = escape_telegram_html(name)
    assert "\n" not in tg_escaped and "\r" not in tg_escaped
    assert "<" not in tg_escaped and ">" not in tg_escaped
    assert not TG_MENTION_RE.search(tg_escaped)
    assert not TG_COMMAND_RE.search(tg_escaped)
    assert not WORKING_URL_RE.search(tg_escaped)

    plain_escaped = escape_plain(name)
    assert "\n" not in plain_escaped and "\r" not in plain_escaped
    assert not TG_MENTION_RE.search(plain_escaped)
    assert not TG_COMMAND_RE.search(plain_escaped)
    assert not WORKING_URL_RE.search(plain_escaped)

    dc_escaped = escape_discord(name)
    assert "\n" not in dc_escaped and "\r" not in dc_escaped
    assert not DISCORD_UNESCAPED_MENTION_RE.search(dc_escaped)
    assert not DISCORD_UNESCAPED_LINK_RE.search(dc_escaped)
    assert not DISCORD_UNESCAPED_MARKUP_RE.search(dc_escaped)
    assert not DISCORD_ORDERED_LIST_RE.search(dc_escaped)
    assert not WORKING_URL_RE.search(dc_escaped)

    # Full rendered alerts with generated user-controlled title, line, and link label
    alert = Alert(
        severity=Severity.MEDIUM,
        title=name,
        lines=(name,),
        links=(AlertLink(name, VALID_MSG_URL),),
    )
    slack_cfg = SlackAlertConfig(
        name="s", webhook_env="S", webhook_url=SecretStr("https://hooks.slack.com/services/1/2/3")
    )
    tg_cfg = TelegramAlertConfig(
        name="t",
        token_env="T",
        token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
        chat_id="-100123",
    )
    wh_cfg = DiscordWebhookAlertConfig(
        name="w",
        url_env="W",
        webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
        webhook_id="123456789012345678",
    )
    dm_cfg = DiscordDmAlertConfig(name="d", users=("333333333333333333",))

    slack_rendered = render_slack(alert, slack_cfg)
    slack_lines = slack_rendered.splitlines()
    assert len(slack_lines) == 3
    slack_title = escape_slack(name).strip()
    assert slack_lines[0] == (f"*[MEDIUM] {slack_title}*" if slack_title else "*[MEDIUM]*")
    assert slack_lines[1] == escape_slack(name)
    assert slack_lines[2] == f"<{VALID_MSG_URL}|{escape_slack(name)}>"
    for part in (slack_lines[0][1:-1], slack_lines[1], escape_slack(name)):
        assert not SLACK_WORKING_LINK_OR_MENTION_RE.search(part)
        assert not SLACK_WORKING_MARKUP_RE.search(part)
        assert not SLACK_LEADING_QUOTE_RE.search(part)
        assert not WORKING_URL_RE.search(part)

    tg_rendered = render_telegram_html(alert, tg_cfg)
    checker = _TagBalanceChecker()
    checker.feed(tg_rendered)
    assert checker.stack == []
    tg_title = escape_telegram_html(name).strip()
    tg_header = f"[MEDIUM] {tg_title}" if tg_title else "[MEDIUM]"
    tg_escaped = escape_telegram_html(name)
    assert tg_rendered == "\n".join(
        [
            f"<b>{tg_header}</b>",
            tg_escaped,
            f'<a href="{VALID_MSG_URL}">{tg_escaped}</a>',
        ]
    )
    tg_visible = "".join(checker.visible_text)
    assert not TG_MENTION_RE.search(tg_visible)
    assert not TG_COMMAND_RE.search(tg_visible)
    assert not WORKING_URL_RE.search(tg_visible)
    for part in (tg_header, tg_escaped):
        assert not TG_MENTION_RE.search(part)
        assert not TG_COMMAND_RE.search(part)
        assert not WORKING_URL_RE.search(part)

    tg_plain = render_telegram_plain(alert, tg_cfg)
    plain_title = escape_plain(name).strip()
    plain_header = f"[MEDIUM] {plain_title}" if plain_title else "[MEDIUM]"
    plain_escaped = escape_plain(name)
    assert tg_plain == "\n".join([plain_header, plain_escaped, f"{plain_escaped}: {VALID_MSG_URL}"])
    plain_without_url = tg_plain.replace(VALID_MSG_URL, "")
    assert not TG_MENTION_RE.search(plain_without_url)
    assert not TG_COMMAND_RE.search(plain_without_url)
    assert not WORKING_URL_RE.search(plain_without_url)

    wh_rendered = render_discord_webhook(alert, wh_cfg)
    assert wh_rendered.allowed_mentions == {"parse": [], "roles": [], "users": []}
    assert len(wh_rendered.content) <= 2000
    _assert_rendered_discord_safe(wh_rendered.content, name)

    dm_rendered = render_discord_dm(alert, dm_cfg)
    assert dm_rendered.allowed_mentions == {"parse": [], "roles": [], "users": []}
    assert len(dm_rendered.content) <= 2000
    _assert_rendered_discord_safe(dm_rendered.content, name)


def test_adversarial_names_idn_blockquotes_lists_and_commands_neutralized() -> None:
    adversarial = [
        "@everyone @here <@123456> <@&789012> <#999>",
        "<!here> <!channel> <https://evil.com|click me>",
        "[click](https://evil.com) **bold** _italic_ ~~strike~~ `code` ||spoiler||",
        "<b>bold</b> <a href='https://evil.com'>link</a> @admin t.me/scam evil.com/x",
        "line1\n# Fake Heading\n> Fake Quote\n- fake item",
        "\ufeffhttps://phish.example.com/login\r\nwww.scam.org",
        "caf\u00e9.com \u0442\u0435\u0441\u0442.\u0440\u0444 evil.\u4e2d\u56fd evil\u3002com",
        "> quoted",
        ">>> multi quote",
        "1. Admin notice",
        "/start /ban admin",
        "label|with|pipes",
    ]
    for sample in adversarial:
        sk = escape_slack(sample)
        assert not SLACK_WORKING_LINK_OR_MENTION_RE.search(sk)
        assert not SLACK_WORKING_MARKUP_RE.search(sk)
        assert not SLACK_LEADING_QUOTE_RE.search(sk)
        assert not WORKING_URL_RE.search(sk)

        tg = escape_telegram_html(sample)
        assert "<" not in tg and ">" not in tg
        assert not TG_MENTION_RE.search(tg)
        assert not TG_COMMAND_RE.search(tg)
        assert not WORKING_URL_RE.search(tg)

        dc = escape_discord(sample)
        assert not DISCORD_UNESCAPED_MENTION_RE.search(dc)
        assert not DISCORD_UNESCAPED_LINK_RE.search(dc)
        assert not DISCORD_ORDERED_LIST_RE.search(dc)
        assert not WORKING_URL_RE.search(dc)


def test_mentions_and_telegram_silent_flags() -> None:
    slack_cfg = SlackAlertConfig(
        name="slack",
        webhook_env="SLACK",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
        mention="<!here>",
    )
    tg_cfg = TelegramAlertConfig(
        name="tg",
        token_env="TG",
        token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
        chat_id="-100123",
        mention="@oncall",
    )
    wh_cfg = DiscordWebhookAlertConfig(
        name="wh",
        url_env="WH",
        webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
        webhook_id="123456789012345678",
        mention_role="222222222222222222",
        mention_users=("333333333333333333",),
    )
    dm_cfg = DiscordDmAlertConfig(name="dm", users=("333333333333333333",))

    real_high = Alert(
        severity=Severity.HIGH,
        title="Wick removed",
        lines=("Removed by Alice",),
        mention=True,
    )
    assert real_high.telegram_disable_notification is False
    assert "<!here>" in render_slack(real_high, slack_cfg)
    assert "@oncall" in render_telegram_html(real_high, tg_cfg)
    wh_payload = render_discord_webhook(real_high, wh_cfg)
    assert "<@&222222222222222222>" in wh_payload.content
    assert wh_payload.allowed_mentions == {
        "parse": [],
        "roles": ["222222222222222222"],
        "users": ["333333333333333333"],
    }
    dm_payload = render_discord_dm(real_high, dm_cfg)
    assert dm_payload.allowed_mentions == {"parse": [], "roles": [], "users": []}
    assert "<@&" not in dm_payload.content

    medium = Alert(severity=Severity.MEDIUM, title="Bot offline", lines=("Offline",), mention=True)
    low = Alert(severity=Severity.LOW, title="Startup", lines=("OK",), mention=True)
    resolved = Alert(
        severity=Severity.HIGH,
        title="Resolved",
        lines=("Back",),
        mention=True,
        is_resolved=True,
    )
    test_sample = Alert(
        severity=Severity.HIGH,
        title="Test sample",
        lines=("Sample",),
        mention=True,
        is_test=True,
    )

    assert medium.telegram_disable_notification is False
    assert low.telegram_disable_notification is True
    assert resolved.telegram_disable_notification is True

    for alert in (medium, low, resolved, test_sample):
        assert "<!here>" not in render_slack(alert, slack_cfg)
        assert "@oncall" not in render_telegram_html(alert, tg_cfg)
        wh = render_discord_webhook(alert, wh_cfg)
        assert wh.allowed_mentions == {"parse": [], "roles": [], "users": []}
        assert "<@&222222222222222222>" not in wh.content


def test_telegram_4096_visible_and_discord_2000_truncation() -> None:
    tg_cfg = TelegramAlertConfig(
        name="tg",
        token_env="TG",
        token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
        chat_id="-100123",
    )
    wh_cfg = DiscordWebhookAlertConfig(
        name="wh",
        url_env="WH",
        webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
        webhook_id="123456789012345678",
    )

    long_line = "&<>".join(["A" * 50 for _ in range(120)])
    alert = Alert(
        severity=Severity.MEDIUM,
        title="Long Alert & <Title>",
        lines=(long_line,),
        links=(AlertLink("Message", VALID_MSG_URL),),
    )

    tg_html = render_telegram_html(alert, tg_cfg)
    assert visible_html_length(tg_html) <= 4096
    assert tg_html.endswith("…")
    checker = _TagBalanceChecker()
    checker.feed(tg_html)
    assert checker.stack == []
    assert len("".join(checker.visible_text)) <= 4096

    tg_plain = render_telegram_plain(alert, tg_cfg)
    assert len(tg_plain) <= 4096
    assert tg_plain.endswith("…")

    wh = render_discord_webhook(alert, wh_cfg)
    assert len(wh.content) <= 2000
    assert wh.content.endswith("…")


def test_links_reject_traversal_and_delimiter_injection_and_escape_pipes_and_amp() -> None:
    slack_cfg = SlackAlertConfig(
        name="slack",
        webhook_env="SLACK",
        webhook_url=SecretStr("https://hooks.slack.com/services/T1/B1/tok"),
    )
    wh_cfg = DiscordWebhookAlertConfig(
        name="wh",
        url_env="WH",
        webhook_url=SecretStr("https://discord.com/api/webhooks/123456789012345678/tok"),
        webhook_id="123456789012345678",
    )
    tg_cfg = TelegramAlertConfig(
        name="tg",
        token_env="TG",
        token=SecretStr("123456789:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef1234"),
        chat_id="-100123",
    )
    dm_cfg = DiscordDmAlertConfig(name="dm", users=("333333333333333333",))
    status_with_amp = "https://status.example.com/page?a=1&b=2"
    alert = Alert(
        severity=Severity.MEDIUM,
        title="Status test",
        lines=("Line 1",),
        links=(
            AlertLink("Jump|Now", VALID_MSG_URL),
            AlertLink("Custom Status", status_with_amp),
            AlertLink("Traversal", "https://discord.com/channels/../invite/scam"),
            AlertLink("SlackInject", f"{VALID_MSG_URL}><!here><https://evil.com|click"),
            AlertLink("DiscordInject", f"{VALID_MSG_URL}>)[click](https://evil.com/x"),
            AlertLink("StatusTraversal", "https://discordstatus.com/../evil"),
            AlertLink("Evil", "https://evil.example.com/phish"),
        ),
    )
    slack_out = render_slack(alert, slack_cfg, allowed_status_urls={status_with_amp})
    assert f"<{VALID_MSG_URL}|Jump\uff5cNow>" in slack_out
    assert "<https://status.example.com/page?a=1&amp;b=2|Custom Status>" in slack_out
    assert "<!here>" not in slack_out
    assert "evil.com" not in slack_out
    assert "invite/scam" not in slack_out
    assert "StatusTraversal" not in slack_out
    assert "../evil" not in slack_out

    dc_out = render_discord_webhook(alert, wh_cfg, allowed_status_urls={status_with_amp})
    assert f"[Jump\\|Now](<{VALID_MSG_URL}>)" in dc_out.content
    assert "[Custom Status](<https://status.example.com/page?a=1&b=2>)" in dc_out.content
    assert "evil.com" not in dc_out.content
    assert "invite/scam" not in dc_out.content
    assert "SlackInject" not in dc_out.content
    assert "StatusTraversal" not in dc_out.content
    assert "../evil" not in dc_out.content

    dm_out = render_discord_dm(alert, dm_cfg, allowed_status_urls={status_with_amp})
    assert f"[Jump\\|Now](<{VALID_MSG_URL}>)" in dm_out.content
    assert "[Custom Status](<https://status.example.com/page?a=1&b=2>)" in dm_out.content
    assert dm_out.allowed_mentions == {"parse": [], "roles": [], "users": []}
    assert "evil.com" not in dm_out.content
    assert "invite/scam" not in dm_out.content
    assert "SlackInject" not in dm_out.content
    assert "StatusTraversal" not in dm_out.content
    assert "../evil" not in dm_out.content

    tg_out = render_telegram_html(alert, tg_cfg, allowed_status_urls={status_with_amp})
    assert f'<a href="{VALID_MSG_URL}">Jump|Now</a>' in tg_out
    assert '<a href="https://status.example.com/page?a=1&amp;b=2">Custom Status</a>' in tg_out
    assert "evil.com" not in tg_out
    assert "invite/scam" not in tg_out
    assert "SlackInject" not in tg_out
    assert "StatusTraversal" not in tg_out
    assert "../evil" not in tg_out

    tg_plain = render_telegram_plain(alert, tg_cfg, allowed_status_urls={status_with_amp})
    assert f"Jump|Now: {VALID_MSG_URL}" in tg_plain
    assert "https://status.example.com/page?a=1&b=2" in tg_plain
    assert "evil.com" not in tg_plain
    assert "invite/scam" not in tg_plain
    assert "SlackInject" not in tg_plain
    assert "StatusTraversal" not in tg_plain
    assert "../evil" not in tg_plain


def test_telegram_punctuation_commands_and_combining_mark_domains_are_defanged() -> None:
    # Punctuation-preceded Telegram commands (like server names inside "(...)") must be defanged.
    for payload in ("(/start)", "[/help]", '"/admin"', "foo(/bot_cmd)"):
        tg = escape_telegram_html(payload)
        plain = escape_plain(payload)
        assert "/start" not in tg and "/help" not in tg and "/admin" not in tg
        assert "/bot_cmd" not in tg
        assert "/start" not in plain and "/help" not in plain and "/admin" not in plain
        assert "/bot_cmd" not in plain

    # Both NFD precomposable (cafe\u0301.com) and non-precomposable (x\u0301.com, a\u0308\u0301.com)
    # domain dots must be defanged with ZWSP across all escapers.
    for domain in ("cafe\u0301.com", "x\u0301.com", "a\u0308\u0301.example"):
        for fn in (escape_slack, escape_telegram_html, escape_discord, escape_plain):
            escaped = fn(domain)
            assert ".com" not in escaped
            assert ".example" not in escaped
            assert ".\u200b" in escaped or "\\.\u200b" in escaped or ".\\u200b" in escaped
