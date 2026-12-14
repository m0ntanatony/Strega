"""Home as a conversation: proposing, approving, and handing over to a scan.

The planner is a fake throughout. What is being tested is the layer around it:
that nothing launches without a click, that a made-up target cannot become a
scan, and that once a thread owns a run the thread talks to that run.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.interface.web import chat


if TYPE_CHECKING:
    from pathlib import Path


class FakeJobs:
    """Stands in for JobManager: records launches instead of making them."""

    def __init__(self) -> None:
        self.launched: list[Any] = []

    def launch(self, request: Any, **_links: Any) -> str:
        self.launched.append(request)
        return f"scan-{len(self.launched)}"


def _answering(payload: dict[str, Any]) -> Any:
    def ask(_system: str, _messages: Any, **_kwargs: Any) -> str:
        return json.dumps(payload)

    return ask


def _service(tmp_path: Path, payload: dict[str, Any]) -> tuple[chat.ChatService, FakeJobs]:
    jobs = FakeJobs()
    service = chat.ChatService(tmp_path, jobs, ask=_answering(payload))  # type: ignore[arg-type]
    return service, jobs


# -- the planner's output ----------------------------------------------------------


def test_a_product_name_with_no_host_is_a_question_not_a_scan() -> None:
    """"strapi testing" names no machine. Guessing one would scan a stranger."""
    result = chat.plan(
        "strapi testing",
        [],
        {},
        _answering(
            {
                "reply": "Which host runs Strapi?",
                "launch": {"target": "strapi", "scan_mode": "deep", "instruction": "", "goals": []},
            }
        ),
    )
    assert result["launch"] is None
    assert result["reply"] == "Which host runs Strapi?"


@pytest.mark.parametrize(
    "target",
    ["", "strapi", "the admin panel", "it", "localhost ", "a CMS somewhere"],
)
def test_a_target_that_is_not_a_host_is_refused(target: str) -> None:
    assert chat._clean_launch({"target": target, "scan_mode": "deep"}) is None


@pytest.mark.parametrize(
    "target",
    ["https://cms.example.com", "cms.example.com", "example.com:8443", "http://a.b.co/admin"],
)
def test_a_real_looking_host_is_accepted(target: str) -> None:
    proposal = chat._clean_launch({"target": target, "scan_mode": "quick"})
    assert proposal is not None
    assert proposal["target"] == target
    assert proposal["scan_mode"] == "quick"


def test_an_unknown_scan_mode_falls_back_to_deep() -> None:
    proposal = chat._clean_launch({"target": "example.com", "scan_mode": "exhaustive"})
    assert proposal is not None
    assert proposal["scan_mode"] == "deep"


def test_the_planner_is_told_what_this_instance_has_already_scanned() -> None:
    seen: dict[str, Any] = {}

    def ask(_system: str, messages: Any, **_kwargs: Any) -> str:
        seen["messages"] = messages
        return json.dumps({"reply": "ok", "launch": None})

    chat.plan(
        "same again",
        [],
        {"recent_runs": [{"target": "cms.example.com", "status": "completed"}], "live_run": "s1"},
        ask,
    )
    block = seen["messages"][0]["content"]
    assert "cms.example.com" in block
    assert "running right now: s1" in block


# -- nothing starts without a click ------------------------------------------------


def test_a_proposal_is_a_card_and_launches_nothing_on_its_own(tmp_path: Path) -> None:
    service, jobs = _service(
        tmp_path,
        {
            "reply": "Here's what I'd run.",
            "launch": {
                "target": "https://cms.example.com",
                "scan_mode": "deep",
                "instruction": "Admin API, JWT handling, upload endpoints.",
                "goals": ["Settle whether the admin API is reachable unauthenticated"],
            },
        },
    )
    thread = service.create()
    thread = service.send(thread["id"], "test the strapi on cms.example.com")

    card = thread["messages"][-1]["cards"][0]
    assert card["kind"] == "launch"
    assert card["status"] == "pending"
    assert thread["run"] is None
    # The scan has NOT started.
    assert jobs.launched == []


def test_approving_the_card_launches_exactly_one_scan(tmp_path: Path) -> None:
    service, jobs = _service(
        tmp_path,
        {
            "reply": "Ready.",
            "launch": {
                "target": "https://cms.example.com",
                "scan_mode": "quick",
                "instruction": "Admin API first.",
                "goals": ["g1", "g2"],
            },
        },
    )
    thread = service.create()
    thread = service.send(thread["id"], "test cms.example.com")
    card_id = thread["messages"][-1]["cards"][0]["id"]

    thread = service.act(thread["id"], card_id, "start")
    assert len(jobs.launched) == 1
    request = jobs.launched[0]
    assert request.targets == ["https://cms.example.com"]
    assert request.scan_mode == "quick"
    assert request.instruction == "Admin API first."
    assert request.goals == ["g1", "g2"]
    assert thread["run"] == "scan-1"

    # The same card cannot be pressed twice into a second scan.
    with pytest.raises(ValueError, match="already been answered"):
        service.act(thread["id"], card_id, "start")
    assert len(jobs.launched) == 1


def test_declining_the_card_leaves_it_answered_and_launches_nothing(tmp_path: Path) -> None:
    service, jobs = _service(
        tmp_path,
        {"reply": "Ready.", "launch": {"target": "example.com", "scan_mode": "deep"}},
    )
    thread = service.create()
    thread = service.send(thread["id"], "test example.com")
    card_id = thread["messages"][-1]["cards"][0]["id"]

    thread = service.act(thread["id"], card_id, "skip")
    assert thread["messages"][-1]["cards"][0]["status"] == "skipped"
    assert jobs.launched == []
    assert thread["run"] is None


def test_an_unknown_card_action_changes_nothing(tmp_path: Path) -> None:
    service, jobs = _service(
        tmp_path, {"reply": "Ready.", "launch": {"target": "example.com", "scan_mode": "deep"}}
    )
    thread = service.create()
    thread = service.send(thread["id"], "test example.com")
    card_id = thread["messages"][-1]["cards"][0]["id"]

    with pytest.raises(ValueError, match="Unknown action"):
        service.act(thread["id"], card_id, "launch-it-now")
    assert jobs.launched == []
    assert service.thread(thread["id"])["messages"][-1]["cards"][0]["status"] == "pending"


# -- once a thread owns a scan -----------------------------------------------------


def test_a_thread_with_a_live_scan_steers_it_instead_of_planning_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sent: list[dict[str, Any]] = []

    def fake_control(_run_dir: Any, path: str, payload: Any = None, **_kw: Any) -> dict[str, Any]:
        if path == "/agents":
            return {"agents": [{"agent_id": "root-1", "parent_id": None, "reachable": True}]}
        sent.append({"path": path, "payload": payload})
        return {"ok": True}

    def never(*_a: Any, **_k: Any) -> str:
        raise AssertionError("the planner must not run while the thread drives a live scan")

    monkeypatch.setattr(chat, "call_control", fake_control)
    service = chat.ChatService(tmp_path, FakeJobs(), ask=never)  # type: ignore[arg-type]
    thread = service.create()
    thread["run"] = "scan-1"
    service._save(thread)

    thread = service.send(thread["id"], "also check the upload endpoint")
    assert sent == [
        {
            "path": "/steer",
            "payload": {"agent_id": "root-1", "message": "also check the upload endpoint"},
        }
    ]
    assert thread["messages"][-1]["steered"] == "scan-1"


def test_when_the_scan_is_gone_the_thread_falls_back_to_planning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def dead(*_a: Any, **_k: Any) -> dict[str, Any]:
        raise chat.ControlUnavailableError("that scan is no longer running")

    monkeypatch.setattr(chat, "call_control", dead)
    service, _jobs = _service(tmp_path, {"reply": "That scan has finished.", "launch": None})
    thread = service.create()
    thread["run"] = "scan-1"
    service._save(thread)

    thread = service.send(thread["id"], "carry on")
    assert thread["messages"][-1]["text"] == "That scan has finished."
    assert "steered" not in thread["messages"][-1]


# -- threads -----------------------------------------------------------------------


def test_a_thread_is_named_after_the_first_thing_you_said(tmp_path: Path) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    thread = service.create()
    assert thread["title"] == "New conversation"

    thread = service.send(thread["id"], "look at the gitlab for leaked secrets")
    assert thread["title"] == "look at the gitlab for leaked secrets"

    # A later message does not rename it.
    thread = service.send(thread["id"], "and the wiki too")
    assert thread["title"] == "look at the gitlab for leaked secrets"


def test_a_very_long_first_message_makes_a_short_title() -> None:
    title = chat.title_from("x" * 400)
    assert len(title) <= chat.MAX_TITLE_CHARS
    assert title.endswith("…")


def test_threads_are_listed_newest_first_without_their_messages(tmp_path: Path) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    first = service.send(service.create()["id"], "one")
    second = service.send(service.create()["id"], "two")

    listed = service.threads()
    assert [t["id"] for t in listed][:2] == [second["id"], first["id"]]
    assert all("messages" not in t or isinstance(t["messages"], int) for t in listed)


def test_threads_survive_a_restart(tmp_path: Path) -> None:
    service, jobs = _service(tmp_path, {"reply": "ok", "launch": None})
    thread = service.send(service.create()["id"], "remember this")

    reopened = chat.ChatService(tmp_path, jobs, ask=_answering({}))  # type: ignore[arg-type]
    assert reopened.thread(thread["id"])["messages"][0]["text"] == "remember this"


def test_a_deleted_thread_is_gone(tmp_path: Path) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    thread = service.create()
    service.delete(thread["id"])
    with pytest.raises(ValueError, match="no longer here"):
        service.thread(thread["id"])


@pytest.mark.parametrize("thread_id", ["../../etc/passwd", "..", "/etc/passwd", ""])
def test_a_thread_id_cannot_walk_out_of_its_folder(tmp_path: Path, thread_id: str) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    with pytest.raises(ValueError, match=r"no longer here|Unknown thread"):
        service.thread(thread_id)


def test_an_empty_message_is_refused(tmp_path: Path) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    thread = service.create()
    with pytest.raises(ValueError, match="Say what"):
        service.send(thread["id"], "   ")


def test_an_enormous_message_is_refused(tmp_path: Path) -> None:
    service, _ = _service(tmp_path, {"reply": "ok", "launch": None})
    thread = service.create()
    with pytest.raises(ValueError, match="longer than"):
        service.send(thread["id"], "x" * (chat.MAX_MESSAGE_CHARS + 1))


def test_a_model_that_fails_says_so_rather_than_losing_the_message(tmp_path: Path) -> None:
    def broken(*_a: Any, **_k: Any) -> str:
        raise RuntimeError("no API key")

    service = chat.ChatService(tmp_path, FakeJobs(), ask=broken)  # type: ignore[arg-type]
    thread = service.create()
    thread = service.send(thread["id"], "test example.com")

    assert thread["messages"][0]["text"] == "test example.com"
    assert thread["messages"][-1]["error"] is True
    assert "Settings" in thread["messages"][-1]["text"]
