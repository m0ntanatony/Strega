"""The web UI's incremental transcripts must match the engine's own full rebuild."""

from __future__ import annotations

import asyncio
import base64
import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.core.sessions import open_agent_session, replace_session_items
from strix.interface.viewer.transcript import build_run_state
from strix.interface.web import transcripts
from strix.interface.web.transcripts import TranscriptCache
from strix.llm import compaction


if TYPE_CHECKING:
    from pathlib import Path

    from strix.interface.web.server import WebState
    from tests.test_web import Client

from tests.test_compaction import _patch_budget, _patch_summary
from tests.test_web import config_file, fake_scan, web  # noqa: F401 - fixtures


ROOT, CHILD = "root0001", "child002"


def _user(text: str) -> dict[str, Any]:
    return {"role": "user", "content": text}


def _say(text: str) -> dict[str, Any]:
    return {
        "type": "message",
        "role": "assistant",
        "content": [{"type": "output_text", "text": text}],
    }


def _call(call_id: str, name: str, args: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": "function_call",
        "call_id": call_id,
        "name": name,
        "arguments": json.dumps(args),
    }


def _output(call_id: str, output: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call_id, "output": output}


class Run:
    """A run directory written the way the engine writes it."""

    def __init__(self, run_dir: Path) -> None:
        self.dir = run_dir
        self.state = run_dir / ".state"
        self.state.mkdir(parents=True)
        (run_dir / "run.json").write_text(
            json.dumps(
                {
                    "run_name": run_dir.name,
                    "status": "running",
                    "start_time": "2026-01-01T00:00:00+00:00",
                    "user_instruction": "Test the login form",
                }
            )
        )
        self.agents: dict[str, dict[str, Any]] = {}

    def agent(self, agent_id: str, name: str, parent: str | None, status: str = "running") -> None:
        self.agents[agent_id] = {"name": name, "parent": parent, "status": status}
        (self.state / "agents.json").write_text(
            json.dumps(
                {
                    "statuses": {a: v["status"] for a, v in self.agents.items()},
                    "names": {a: v["name"] for a, v in self.agents.items()},
                    "parent_of": {a: v["parent"] for a, v in self.agents.items()},
                }
            )
        )

    def add(self, agent_id: str, *items: dict[str, Any]) -> None:
        async def go() -> None:
            session = open_agent_session(agent_id, self.state / "agents.db")
            try:
                await session.add_items(list(items))
            finally:
                session.close()

        asyncio.run(go())

    def rewrite(self, agent_id: str, *items: dict[str, Any]) -> None:
        async def go() -> None:
            session = open_agent_session(agent_id, self.state / "agents.db")
            try:
                await replace_session_items(session, list(items))
            finally:
                session.close()

        asyncio.run(go())


def _normalized(payload: dict[str, Any]) -> dict[str, Any]:
    """What the UI shows, per agent and in order (event ids and the moment of hydration aside)."""
    agents = sorted(
        (a["id"], a["name"], a.get("parent_id"), a["status"]) for a in payload["agents"]
    )
    per_agent: dict[str, list[Any]] = {}
    events = sorted(payload["events"], key=lambda e: int(str(e["id"]).rsplit("_", 1)[-1]))
    for event in events:
        per_agent.setdefault(event["agent_id"], []).append(
            (event["type"], event.get("version"), event["timestamp"], event["data"])
        )
    return {"agents": agents, "events": per_agent}


@pytest.fixture
def run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Run:
    monkeypatch.setattr(transcripts, "_MIN_REBUILD_SECONDS", 0.0)
    return Run(tmp_path / "run-1")


def _incremental(cache: TranscriptCache, run: Run) -> bool:
    """Whether the run is served by the live view (not the full-rebuild fallback)."""
    state = cache._runs[str(run.dir.resolve())]
    return state.view is not None


def _check(cache: TranscriptCache, run: Run, cursor: str | None = None) -> dict[str, Any]:
    incremental = cache.payload(run.dir, cursor)
    if not incremental["delta"]:
        assert _normalized(incremental) == _normalized(build_run_state(run.dir))
    return incremental


def test_incremental_transcript_matches_the_full_rebuild(run: Run) -> None:
    cache = TranscriptCache()
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("You are the root. Test the login form."), _say("Starting recon."))
    first = _check(cache, run)
    assert [e["data"].get("content") for e in first["events"] if e["type"] == "chat"][-1] == (
        "Starting recon."
    )

    # A tool call, then (in a later write) its output: the call's event changes.
    run.add(ROOT, _call("c1", "exec_command", {"cmd": "curl -s target"}))
    step = cache.payload(run.dir, first["cursor"])
    assert step["delta"] is True
    assert [e["type"] for e in step["events"]] == ["tool"]
    run.add(ROOT, _output("c1", "HTTP/1.1 200 OK"))
    step2 = cache.payload(run.dir, step["cursor"])
    assert [e["id"] for e in step2["events"]] == [e["id"] for e in step["events"]]
    assert step2["events"][0]["version"] > step["events"][0]["version"]

    # A sub-agent appears with a backlog of rows, while the root keeps working.
    run.agent(CHILD, "Recon", ROOT)
    run.add(CHILD, _user("Your task: map the app."), _say("Mapping."))
    run.add(ROOT, _say("Waiting for Recon."))
    run.add(CHILD, _call("c2", "list_requests", {}), _output("c2", "[]"))
    run.agent(CHILD, "Recon", ROOT, status="completed")
    step3 = cache.payload(run.dir, step2["cursor"])
    assert step3["delta"] is True
    assert {e["agent_id"] for e in step3["events"]} == {ROOT, CHILD}
    assert next(a for a in step3["agents"] if a["id"] == CHILD)["status"] == "completed"

    assert _incremental(cache, run)
    # Every answer so far adds up to the full rebuild.
    full = cache.payload(run.dir)
    assert _normalized(full) == _normalized(build_run_state(run.dir))

    # Nothing new: an empty delta, no rebuild.
    idle = cache.payload(run.dir, full["cursor"])
    assert idle["events"] == []
    assert idle["cursor"] == full["cursor"]


def test_a_rewritten_session_rebuilds_the_run(run: Run) -> None:
    cache = TranscriptCache()
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("task"), _say("one"), _say("two"), _say("three"))
    before = _check(cache, run)
    # Context compaction: the session is cleared and a summary stored.
    run.rewrite(ROOT, _user("task"), _say("Summary of one, two, three."))
    after = cache.payload(run.dir, before["cursor"])
    assert after["delta"] is False  # the old cursor no longer applies
    assert _normalized(after) == _normalized(build_run_state(run.dir))
    texts = [e["data"].get("content") for e in after["events"] if e["type"] == "chat"]
    assert "Summary of one, two, three." in texts
    assert "two" not in texts
    assert _incremental(cache, run)


def test_a_broken_engine_internal_falls_back_to_the_full_rebuild(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("task"), _say("hello"))

    def gone(*_: Any, **__: Any) -> None:
        raise AttributeError("upstream renamed it")

    # Only the incremental path uses this; the full rebuild does not.
    monkeypatch.setattr(transcripts, "_sqlite_timestamp_to_iso", gone)
    cache = TranscriptCache()
    payload = cache.payload(run.dir)
    assert not _incremental(cache, run)
    assert _normalized(payload) == _normalized(build_run_state(run.dir))
    chat = [e["data"].get("content") for e in payload["events"] if e["type"] == "chat"]
    assert chat == ["Test the login form", "hello"]


# -- what the browser gets: big results as previews --------------------------------------


def test_a_big_result_travels_as_a_preview_and_comes_back_whole(tmp_path: Path) -> None:
    run = Run(tmp_path / "run")
    run.agent(ROOT, "Root", None)
    output = "first line\n" + "x" * 50_000 + "\nProcess exited with code 0"
    call = _call("c1", "terminal_execute", {"command": "ls"})
    run.add(ROOT, _user("go"), call, _output("c1", output))
    cache = TranscriptCache()

    light = json.loads(cache.body(run.dir, light=True))
    tool = next(e for e in light["events"] if e["type"] == "tool")
    preview = tool["data"]["result"]
    assert len(json.dumps(preview)) < 2_000
    # The start and the end survive: that is where an exit code or an error is.
    assert "first line" in str(preview) and "Process exited with code 0" in str(preview)
    assert "characters not loaded" in str(preview)
    assert tool["data"]["cut"] > 50_000
    assert tool["data"]["full"] == f"/api/transcript/event?run=run&event={tool['id']}"

    assert cache.event_result(run.dir, tool["id"]) == output
    # Everything else still gets the whole thing.
    whole = cache.payload(run.dir)
    assert next(e for e in whole["events"] if e["type"] == "tool")["data"]["result"] == output


def test_a_small_result_is_sent_as_it_is(tmp_path: Path) -> None:
    run = Run(tmp_path / "run")
    run.agent(ROOT, "Root", None)
    call = _call("c1", "terminal_execute", {"command": "id"})
    run.add(ROOT, _user("go"), call, _output("c1", "uid=0"))
    light = json.loads(TranscriptCache().body(run.dir, light=True))
    tool = next(e for e in light["events"] if e["type"] == "tool")
    assert tool["data"]["result"] == "uid=0"
    assert "cut" not in tool["data"] and "full" not in tool["data"]


def test_an_image_in_a_result_becomes_a_link_to_it(tmp_path: Path) -> None:
    run = Run(tmp_path / "run")
    run.agent(ROOT, "Root", None)
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 6_000
    shot = "data:image/png;base64," + base64.b64encode(png).decode()
    run.add(
        ROOT,
        _user("go"),
        _call("c1", "browser_action", {"action": "screenshot"}),
        _output("c1", json.dumps({"screenshot": shot, "url": "http://app/"})),
    )
    cache = TranscriptCache()
    tool = next(
        e for e in json.loads(cache.body(run.dir, light=True))["events"] if e["type"] == "tool"
    )
    link = tool["data"]["result"]["screenshot"]
    assert link.startswith("/api/transcript/image?") and link.endswith("&path=screenshot")
    assert tool["data"]["result"]["url"] == "http://app/"

    found = transcripts.image_at(cache.event_result(run.dir, tool["id"]), "screenshot")
    assert found == ("image/png", png)
    assert transcripts.image_at({"x": "not an image"}, "x") is None
    assert transcripts.image_at({"x": "data:image/svg+xml;base64,PHN2Zz4="}, "x") is None


def test_an_unknown_event_is_a_key_error(tmp_path: Path) -> None:
    run = Run(tmp_path / "run")
    run.agent(ROOT, "Root", None)
    run.add(ROOT, _user("go"))
    with pytest.raises(KeyError):
        TranscriptCache().event_result(run.dir, "tool_999")


def test_the_routes_serve_a_cut_result_and_its_image(
    web: tuple[Client, WebState],  # noqa: F811 - the fixture
) -> None:
    client, state = web
    run = Run(state.data_dir / "strix_runs" / "shots")
    run.agent(ROOT, "Root", None)
    png = b"\x89PNG\r\n\x1a\n" + b"\x01" * 4_000
    shot = "data:image/png;base64," + base64.b64encode(png).decode()
    body = json.dumps({"screenshot": shot, "html": "<p>" * 3_000})
    call = _call("c1", "browser_action", {"action": "goto"})
    run.add(ROOT, _user("go"), call, _output("c1", body))
    # Signed out, none of it is served.
    assert client.request("/api/transcript/event?run=shots&event=tool_1")[0] == 401
    client.login()

    status, transcript = client.get("/api/transcript?run=shots")
    assert status == 200
    tool = next(e for e in transcript["events"] if e["type"] == "tool")
    assert "data:image" not in json.dumps(tool)

    status, full = client.get(tool["data"]["full"])
    assert status == 200
    assert full["result"]["screenshot"] == shot
    status, raw, headers = client.request(tool["data"]["result"]["screenshot"])
    assert status == 200
    assert raw == png and headers["Content-Type"] == "image/png"
    assert client.get("/api/transcript/event?run=shots&event=tool_999")[0] == 404
    not_an_image = f"/api/transcript/image?run=shots&event={tool['id']}&path=html"
    assert client.request(not_an_image)[0] == 404


def test_a_compacted_run_still_shows_its_first_messages(
    run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compaction shortens what the model sees, not what the operator can read."""

    cache = TranscriptCache()
    run.agent(ROOT, "Root Agent", None)
    run.agent(CHILD, "Child", ROOT)
    run.add(ROOT, _user("Test the login form"), *[_say(f"early step {i}") for i in range(12)])
    run.add(CHILD, _user("child task"), _say("child step"))
    before = cache.payload(run.dir)

    _patch_budget(monkeypatch, keep_tokens=60, window=4_000)
    _patch_summary(monkeypatch, "SUMMARY OF THE EARLY STEPS")

    def compact() -> None:
        async def go() -> bool:
            session = open_agent_session(ROOT, run.state / "agents.db")
            try:
                return await compaction.maybe_compact(session, model="m", force=True)
            finally:
                session.close()

        assert asyncio.run(go()) is True

    compact()
    run.add(ROOT, *[_say(f"middle step {i}") for i in range(10)])
    run.add(CHILD, _say("child later"))
    compact()  # again: the first summary is itself compacted away
    run.add(ROOT, _say("after the summary"))

    expected = [
        "Test the login form",
        *[f"early step {i}" for i in range(12)],
        *[f"middle step {i}" for i in range(10)],
        "after the summary",
    ]
    for payload in (cache.payload(run.dir, before["cursor"]), build_run_state(run.dir)):
        texts = [
            e["data"].get("content")
            for e in payload["events"]
            if e["type"] == "chat" and e["agent_id"] == ROOT
        ]
        # Everything, in order, once; the summary the model reads is not shown.
        assert texts == expected
        child = [e["data"].get("content") for e in payload["events"] if e["agent_id"] == CHILD]
        assert "child step" in child and "child later" in child
    assert _normalized(cache.payload(run.dir)) == _normalized(build_run_state(run.dir))


def test_a_failed_compaction_does_not_show_the_conversation_twice(run: Run) -> None:
    run.agent(ROOT, "Root Agent", None)
    run.add(ROOT, _user("task"), _say("one"), _say("two"), _say("three"))

    async def go() -> None:
        session = open_agent_session(ROOT, run.state / "agents.db")
        real_add = session.add_items
        calls = 0

        async def add_items(items: list[Any]) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("disk full")
            await real_add(items)

        session.add_items = add_items  # type: ignore[method-assign]
        try:
            with pytest.raises(RuntimeError):
                await replace_session_items(session, [_say("summary")], compacted=3)
        finally:
            session.close()

    asyncio.run(go())
    events = build_run_state(run.dir)["events"]
    texts = [e["data"].get("content") for e in events if e["type"] == "chat"]
    assert texts == ["Test the login form", "one", "two", "three"]
