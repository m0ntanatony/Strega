"""Tell the operator when something happens, so the page is not the only way.

The instance runs by itself and is looked at once a day or once a week. A
reproduced critical, or a scan that broke on a Friday night, should not wait
for that. Channels are what the operator configures in Settings:

- ``webhook``: a JSON POST of ``{event, title, text, url, severity, at}``
- ``telegram``: a bot token and a chat id
- ``slack`` / ``discord``: an incoming-webhook URL
- ``ntfy``: a topic URL (``https://ntfy.sh/<topic>`` or a self-hosted one)

What is sent is deliberately small: a title, a severity, an identifier and a
link back to this instance. A finding's description, its target and its
exploit stay here: the operator chose the channel, but an unpublished bug
should not sit in a chat service's history in full.

Events come from the Overview, read on a timer, rather than from hooks in
every place a finding can be filed: what the page shows is what is announced,
and nothing that files a finding has to know about notifications. On the
first pass everything already there is marked as seen, so turning this on
does not replay the past.
"""

from __future__ import annotations

import json
import logging
import os
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

KINDS = ("webhook", "telegram", "slack", "discord", "ntfy")
#: finding: a reproduced high/critical, or a high/critical from an active scan.
#: attention: something under "Needs you" that broke or is blocked.
#: digest: once a day, at the hour the operator picks.
EVENTS = ("finding", "attention", "digest")
SEVERE = {"critical", "high"}
POLL_SECONDS = 120
SEND_TIMEOUT = 10.0
_MAX_SEEN = 2000
_MAX_CHANNELS = 10


class NotifyError(ValueError):
    """A channel that cannot be saved, or a message that could not be sent."""


def _now() -> datetime:
    return datetime.now(UTC)


def _mask(secret: str) -> str:
    return "" if not secret else ("•" * 6 + secret[-4:] if len(secret) > 8 else "•" * 6)


def _http_url(raw: Any, what: str) -> str:
    url = str(raw or "").strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise NotifyError(f"{what} must be an http(s) URL.")
    return url


def _hour(raw: Any) -> int:
    try:
        hour = int(raw)
    except (TypeError, ValueError):
        return 8
    return hour if 0 <= hour <= 23 else 8


# -- the channels ------------------------------------------------------------------


class Channels:
    """Channel settings, kept 0600: webhook URLs and bot tokens are secrets."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".web" / "notify.json"
        self._lock = threading.Lock()

    def read(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        channels = [c for c in raw.get("channels") or [] if isinstance(c, dict)]
        return {
            "channels": channels,
            "base_url": str(raw.get("base_url") or ""),
            "digest_hour": _hour(raw.get("digest_hour")),
        }

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=1)
        tmp.replace(self.path)

    def public(self) -> dict[str, Any]:
        """What the page may see: secrets only as their last characters."""
        data = self.read()
        return {
            "base_url": data["base_url"],
            "digest_hour": data["digest_hour"],
            "channels": [
                {
                    "id": c.get("id"),
                    "kind": c.get("kind"),
                    "name": c.get("name") or c.get("kind"),
                    "events": c.get("events") or [],
                    "target": _mask(str(c.get("url") or c.get("token") or "")),
                    "chat_id": c.get("chat_id") or "",
                    "last_error": c.get("last_error") or "",
                    "last_sent_at": c.get("last_sent_at") or "",
                }
                for c in data["channels"]
            ],
        }

    def save(self, raw: dict[str, Any]) -> dict[str, Any]:
        """Add a channel, or change one (``id`` given; empty secrets are kept)."""
        kind = str(raw.get("kind") or "")
        if kind not in KINDS:
            raise NotifyError(f"Pick one of: {', '.join(KINDS)}.")
        events = [e for e in raw.get("events") or [] if e in EVENTS]
        if not events:
            raise NotifyError("Pick at least one thing to be told about.")
        with self._lock:
            data = self.read()
            held = next((c for c in data["channels"] if c.get("id") == raw.get("id")), None)
            channel: dict[str, Any] = dict(held or {"id": uuid.uuid4().hex[:12]})
            if held is not None and held.get("kind") != kind:
                channel = {"id": channel["id"]}  # a new kind keeps nothing secret
            channel.update(kind=kind, events=events, name=str(raw.get("name") or "")[:60])
            if kind == "telegram":
                token = str(raw.get("token") or "").strip() or str(channel.get("token") or "")
                chat = str(raw.get("chat_id") or channel.get("chat_id") or "").strip()
                if not token or ":" not in token:
                    raise NotifyError("A Telegram bot token looks like 123456:ABC…")
                if not chat:
                    raise NotifyError("Give the chat id the bot should write to.")
                channel.update(token=token, chat_id=chat)
            else:
                given = str(raw.get("url") or "").strip()
                channel["url"] = _http_url(given or channel.get("url"), "The URL")
            if held is None:
                if len(data["channels"]) >= _MAX_CHANNELS:
                    raise NotifyError("That is enough channels.")
                data["channels"].append(channel)
            else:
                data["channels"] = [channel if c is held else c for c in data["channels"]]
            self._write(data)
            return channel

    def remove(self, channel_id: str) -> bool:
        with self._lock:
            data = self.read()
            kept = [c for c in data["channels"] if c.get("id") != channel_id]
            if len(kept) == len(data["channels"]):
                return False
            data["channels"] = kept
            self._write(data)
            return True

    def remove_or_raise(self, channel_id: str) -> None:
        if not self.remove(channel_id):
            raise NotifyError("No such channel.")

    def settings(self, raw: dict[str, Any]) -> None:
        with self._lock:
            data = self.read()
            if "base_url" in raw:
                url = str(raw.get("base_url") or "").strip()
                data["base_url"] = _http_url(url, "The address") if url else ""
            if "digest_hour" in raw:
                try:
                    hour = int(raw["digest_hour"])
                except (TypeError, ValueError):
                    raise NotifyError("The digest hour is 0 to 23.") from None
                if not 0 <= hour <= 23:
                    raise NotifyError("The digest hour is 0 to 23.")
                data["digest_hour"] = hour
            self._write(data)

    def note(self, channel_id: str, *, error: str) -> None:
        """Remember how the last send went, for the Settings page."""
        with self._lock:
            data = self.read()
            for channel in data["channels"]:
                if channel.get("id") == channel_id:
                    channel["last_error"] = error[:300]
                    if not error:
                        channel["last_sent_at"] = _now().isoformat(timespec="seconds")
            self._write(data)


# -- sending -------------------------------------------------------------------------


def _post(url: str, body: bytes, headers: dict[str, str]) -> None:
    request = urllib.request.Request(url, data=body, method="POST", headers=headers)  # noqa: S310 - http(s) only, checked on save
    with urllib.request.urlopen(request, timeout=SEND_TIMEOUT) as response:  # noqa: S310
        response.read(4096)


def render(channel: dict[str, Any], message: dict[str, Any]) -> tuple[str, bytes, dict[str, str]]:
    """The request one channel expects for one message: url, body, headers."""
    title, text, link = message["title"], message.get("text") or "", message.get("url") or ""
    plain = "\n".join(part for part in (title, text, link) if part)
    kind = channel["kind"]
    if kind == "telegram":
        url = f"https://api.telegram.org/bot{channel['token']}/sendMessage"
        body = {"chat_id": channel["chat_id"], "text": plain, "disable_web_page_preview": True}
        return url, json.dumps(body).encode(), {"Content-Type": "application/json"}
    if kind == "slack":
        body = {"text": plain}
        return channel["url"], json.dumps(body).encode(), {"Content-Type": "application/json"}
    if kind == "discord":
        body = {"content": plain[:1900], "allowed_mentions": {"parse": []}}
        return channel["url"], json.dumps(body).encode(), {"Content-Type": "application/json"}
    if kind == "ntfy":
        headers = {
            # Header values are latin-1; a title is not worth a failed send.
            "Title": title.encode("latin-1", "replace").decode("latin-1")[:200],
            "Priority": "high" if message.get("severity") == "critical" else "default",
            "Tags": "rotating_light" if message.get("severity") in SEVERE else "information_source",
        }
        if link:
            headers["Click"] = link
        return channel["url"], "\n".join(p for p in (text, link) if p).encode(), headers
    body = {
        "event": message.get("event"),
        "title": title,
        "text": text,
        "url": link,
        "severity": message.get("severity") or "",
        "at": _now().isoformat(timespec="seconds"),
    }
    return channel["url"], json.dumps(body).encode(), {"Content-Type": "application/json"}


class Notifier:
    """Reads the Overview on a timer and announces what is new."""

    def __init__(self, state: Any, *, poster: Any = None) -> None:
        self.state = state
        self.channels = Channels(state.data_dir)
        self.seen_path = state.data_dir / ".web" / "notify-seen.json"
        self._post = poster or _post
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # -- the loop -----------------------------------------------------------------

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._loop, name="notify", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def _loop(self) -> None:
        while not self._stop.wait(POLL_SECONDS):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - the loop must outlive one bad pass
                logger.warning("notify: pass failed", exc_info=True)

    # -- one pass ------------------------------------------------------------------

    def _seen(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.seen_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return raw if isinstance(raw, dict) else {}

    def _save_seen(self, seen: dict[str, Any]) -> None:
        keys = list(seen.get("keys") or [])[-_MAX_SEEN:]
        seen["keys"] = keys
        self.seen_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.seen_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(seen), encoding="utf-8")
        tmp.replace(self.seen_path)

    def tick(self, *, now: datetime | None = None) -> int:
        """Announce what is new since the last pass. Returns messages sent."""
        settings = self.channels.read()
        if not settings["channels"]:
            return 0
        moment = now or _now()
        page = self.state.overview.build(now=moment)
        candidates = self._events(page, settings["base_url"])
        seen = self._seen()
        first = "keys" not in seen
        known = set(seen.get("keys") or [])
        fresh = [m for m in candidates if m["key"] not in known]
        seen.setdefault("keys", [])
        seen["keys"].extend(m["key"] for m in fresh)
        sent = 0
        if not first:  # the first pass only learns what is already there
            for message in fresh:
                sent += self.send(message)
        if self._digest_due(seen, settings["digest_hour"], moment):
            seen["digest"] = moment.astimezone().date().isoformat()
            sent += self.send(self._digest(page, settings["base_url"]))
        self._save_seen(seen)
        return sent

    def _events(self, page: dict[str, Any], base: str) -> list[dict[str, Any]]:
        out = []
        for row in page.get("findings") or []:
            severity = str(row.get("severity") or "").lower()
            if severity not in SEVERE:
                continue
            active = row.get("mode") == "active"
            if not active and row.get("status") != "reproduced":
                continue
            lab = "1-lab" if row.get("mode") == "one_day" or row.get("bypass_of") else "0-lab"
            out.append(
                {
                    "event": "finding",
                    "key": f"finding:{row.get('run') or ''}:{row.get('id')}:{row.get('status')}",
                    "severity": severity,
                    "title": f"{severity.capitalize()}: {row.get('title') or row.get('id')}",
                    "text": f"{row.get('id')} · "
                    + ("active scan" if active else f"{lab}, reproduced"),
                    "url": _link(base, run=row.get("run"), path=row.get("path")),
                }
            )
        for item in page.get("needs_you") or []:
            if not item.get("key"):
                continue  # suggestions and the like: not news
            out.append(
                {
                    "event": "attention",
                    "key": "attention:" + str(item["key"]),
                    "severity": "",
                    "title": str(item.get("title") or ""),
                    "text": str(item.get("detail") or "")[:300],
                    "url": _link(base, run=item.get("run"), cve=item.get("cve")),
                }
            )
        return out

    @staticmethod
    def _digest_due(seen: dict[str, Any], hour: int, now: datetime) -> bool:
        local = now.astimezone()
        return local.hour >= hour and seen.get("digest") != local.date().isoformat()

    @staticmethod
    def _digest(page: dict[str, Any], base: str) -> dict[str, Any]:
        modes = page.get("modes") or {}
        lines = []
        for key, label in (("active", "Active scans"), ("zero_day", "0-lab"), ("one_day", "1-lab")):
            mode = modes.get(key) or {}
            lines.append(
                f"{label}: {mode.get('runs', 0)} runs, {mode.get('findings', 0)} findings, "
                f"{mode.get('running', 0)} running"
            )
        needs = [i for i in page.get("needs_you") or [] if i.get("key")]
        if needs:
            lines.append(f"Needs you: {len(needs)} — " + "; ".join(i["title"] for i in needs[:3]))
        coming = page.get("coming_up") or []
        if coming:
            lines.append(f"Next: {coming[0].get('what')}")
        return {
            "event": "digest",
            "key": "digest",
            "severity": "",
            "title": "Strix lab — the last day",
            "text": "\n".join(lines),
            "url": _link(base),
        }

    def send(self, message: dict[str, Any], *, only: str = "") -> int:
        """Send to every channel that wants this event; returns how many took it."""
        delivered = 0
        for channel in self.channels.read()["channels"]:
            if only and channel.get("id") != only:
                continue
            if not only and message["event"] not in (channel.get("events") or []):
                continue
            try:
                self._post(*render(channel, message))
            except (OSError, urllib.error.URLError, ValueError) as exc:
                error = str(getattr(exc, "reason", "") or exc)
                # A bot token is in the Telegram URL; never echo it back.
                if channel.get("token"):
                    error = error.replace(str(channel["token"]), "…")
                logger.info("notify: %s failed: %s", channel.get("kind"), error)
                self.channels.note(str(channel.get("id")), error=error or "Could not send.")
                if only:
                    raise NotifyError(error or "Could not send.") from None
            else:
                self.channels.note(str(channel.get("id")), error="")
                delivered += 1
        return delivered

    def test(self, channel_id: str) -> None:
        settings = self.channels.read()
        if not any(c.get("id") == channel_id for c in settings["channels"]):
            raise NotifyError("No such channel.")
        message = {
            "event": "test",
            "key": "test",
            "severity": "",
            "title": "Strix lab: notifications work",
            "text": "This channel will be told about what you picked.",
            "url": _link(settings["base_url"]),
        }
        self.send(message, only=channel_id)


def _link(base: str, *, run: Any = None, path: Any = None, cve: Any = None) -> str:
    if not base:
        return ""
    query: dict[str, str] = {}
    if run:
        query = {"run": str(run), "view": "activity"}
    elif path:
        query = {"view": "lab"}
    elif cve:
        query = {"view": "cves", "cve": str(cve)}
    return base.rstrip("/") + "/" + ("?" + urllib.parse.urlencode(query) if query else "")


__all__ = ["EVENTS", "KINDS", "Channels", "Notifier", "NotifyError", "render"]
