"""Notifications: what is sent, where, and that the past is not replayed."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web.notify import Channels, Notifier, NotifyError, render


if TYPE_CHECKING:
    from pathlib import Path


class _Overview:
    def __init__(self) -> None:
        self.page: dict[str, Any] = {"findings": [], "needs_you": [], "modes": {}}

    def build(self, *, now: datetime | None = None) -> dict[str, Any]:
        del now
        return self.page


class _State:
    def __init__(self, data_dir: Path) -> None:
        self.data_dir = data_dir
        self.overview = _Overview()


class _Poster:
    def __init__(self) -> None:
        self.sent: list[tuple[str, bytes, dict[str, str]]] = []
        self.fail: Exception | None = None

    def __call__(self, url: str, body: bytes, headers: dict[str, str]) -> None:
        if self.fail:
            raise self.fail
        self.sent.append((url, body, headers))


#: Before the digest hour in any local time zone, so only events are sent.
MORNING = datetime(2026, 12, 16, 0, 30, tzinfo=UTC)

CRIT = {
    "id": "HHV-2026-0001", "title": "SSRF to RCE in the importer", "severity": "critical",
    "status": "reproduced", "mode": "zero_day", "path": "projects/a/findings/x",
    "description": "the secret details",
}  # fmt: skip


@pytest.fixture
def setup(tmp_path: Path) -> tuple[_State, Notifier, _Poster]:
    state = _State(tmp_path)
    poster = _Poster()
    notifier = Notifier(state, poster=poster)
    notifier.channels.save(
        {"kind": "webhook", "url": "https://hooks.example/x", "events": ["finding", "attention"]}
    )
    notifier.channels.settings({"base_url": "https://lab.home", "digest_hour": 23})
    return state, notifier, poster


def test_turning_it_on_does_not_replay_the_past(setup: tuple[_State, Notifier, _Poster]) -> None:
    state, notifier, poster = setup
    state.overview.page["findings"] = [CRIT]

    assert notifier.tick(now=MORNING) == 0
    assert poster.sent == []


def test_a_new_reproduced_critical_is_sent_once(setup: tuple[_State, Notifier, _Poster]) -> None:
    state, notifier, poster = setup
    notifier.tick(now=MORNING)
    state.overview.page["findings"] = [CRIT]

    assert notifier.tick(now=MORNING) == 1
    assert notifier.tick(now=MORNING) == 0, "once"

    url, body, _ = poster.sent[0]
    message = json.loads(body)
    assert url == "https://hooks.example/x"
    assert message["severity"] == "critical"
    assert "HHV-2026-0001" in message["text"]
    assert message["url"].startswith("https://lab.home/")
    assert "secret details" not in body.decode(), "the description stays home"


def test_unchecked_and_low_findings_are_not_news(setup: tuple[_State, Notifier, _Poster]) -> None:
    state, notifier, _ = setup
    notifier.tick(now=MORNING)
    state.overview.page["findings"] = [
        {**CRIT, "id": "a", "status": "unverified"},
        {**CRIT, "id": "b", "severity": "medium"},
    ]

    assert notifier.tick(now=MORNING) == 0


def test_an_active_scans_high_is_sent(setup: tuple[_State, Notifier, _Poster]) -> None:
    state, notifier, _ = setup
    notifier.tick(now=MORNING)
    state.overview.page["findings"] = [
        {"id": "v1", "title": "SQLi", "severity": "high", "status": "open", "mode": "active",
         "run": "bounty"},
    ]  # fmt: skip

    assert notifier.tick(now=MORNING) == 1


def test_something_breaking_is_sent(setup: tuple[_State, Notifier, _Poster]) -> None:
    state, notifier, poster = setup
    notifier.tick(now=MORNING)
    state.overview.page["needs_you"] = [
        {"key": "run:x:failed:t", "title": "Acme failed", "detail": "rate limited", "run": "x"},
        {"kind": "suggestions", "title": "3 suggestions"},  # no key: not news
    ]

    assert notifier.tick(now=MORNING) == 1
    assert json.loads(poster.sent[0][1])["title"] == "Acme failed"


def test_a_channel_only_hears_what_it_asked_for(tmp_path: Path) -> None:
    state = _State(tmp_path)
    poster = _Poster()
    notifier = Notifier(state, poster=poster)
    notifier.channels.save({"kind": "webhook", "url": "https://h.example/", "events": ["finding"]})
    notifier.channels.settings({"digest_hour": 23})
    notifier.tick(now=MORNING)
    state.overview.page["needs_you"] = [{"key": "k", "title": "broke"}]

    assert notifier.tick(now=MORNING) == 0


def test_the_digest_is_sent_once_a_day(tmp_path: Path) -> None:
    state = _State(tmp_path)
    poster = _Poster()
    notifier = Notifier(state, poster=poster)
    notifier.channels.save({"kind": "slack", "url": "https://hooks.slack/x", "events": ["digest"]})
    notifier.channels.settings({"digest_hour": 0})
    state.overview.page["modes"] = {"zero_day": {"runs": 2, "findings": 1, "running": 0}}

    assert notifier.tick(now=MORNING) == 1
    assert notifier.tick(now=MORNING) == 0
    assert "0-lab: 2 runs, 1 findings" in json.loads(poster.sent[0][1])["text"]


def test_a_failing_channel_says_why_and_hides_its_token(tmp_path: Path) -> None:
    state = _State(tmp_path)
    poster = _Poster()
    notifier = Notifier(state, poster=poster)
    channel = notifier.channels.save(
        {"kind": "telegram", "token": "123:SECRET", "chat_id": "42", "events": ["finding"]}
    )
    poster.fail = OSError("refused for https://api.telegram.org/bot123:SECRET/sendMessage")

    with pytest.raises(NotifyError) as error:
        notifier.test(channel["id"])

    assert "SECRET" not in str(error.value)
    public = notifier.channels.public()["channels"][0]
    assert public["last_error"] and "SECRET" not in public["last_error"]


def test_secrets_are_kept_private(tmp_path: Path) -> None:
    channels = Channels(tmp_path)
    saved = channels.save(
        {
            "kind": "discord",
            "url": "https://discord.com/api/webhooks/1/abcdefghijk",
            "events": ["finding"],
        }
    )

    public = channels.public()["channels"][0]
    assert "abcdefgh" not in json.dumps(public)
    assert public["target"].endswith("hijk")
    assert stat.S_IMODE(channels.path.stat().st_mode) == 0o600

    # Saved again without the URL: the URL is kept.
    channels.save({"id": saved["id"], "kind": "discord", "events": ["digest"]})
    assert channels.read()["channels"][0]["url"].endswith("abcdefghijk")


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ({"kind": "pager", "events": ["finding"]}, "Pick one of"),
        ({"kind": "webhook", "url": "https://x.example", "events": []}, "at least one"),
        ({"kind": "webhook", "url": "file:///etc/passwd", "events": ["finding"]}, "http"),
        ({"kind": "telegram", "token": "nocolon", "chat_id": "1", "events": ["finding"]}, "token"),
    ],
)
def test_bad_channels_are_refused(tmp_path: Path, raw: dict[str, Any], message: str) -> None:
    with pytest.raises(NotifyError, match=message):
        Channels(tmp_path).save(raw)


def test_each_service_gets_its_own_shape() -> None:
    message = {"event": "finding", "title": "Critical: X", "text": "HHV-1", "url": "https://l/",
               "severity": "critical"}  # fmt: skip

    url, body, _ = render({"kind": "telegram", "token": "1:a", "chat_id": "9"}, message)
    assert url == "https://api.telegram.org/bot1:a/sendMessage"
    assert json.loads(body)["chat_id"] == "9"

    _, body, _ = render({"kind": "discord", "url": "https://d/"}, message)
    assert json.loads(body)["allowed_mentions"] == {"parse": []}, "no @everyone from a title"

    _, body, headers = render({"kind": "ntfy", "url": "https://ntfy.sh/t"}, message)
    assert headers["Priority"] == "high" and headers["Click"] == "https://l/"
    assert b"HHV-1" in body
