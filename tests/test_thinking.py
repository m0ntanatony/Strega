"""Each model thinks as its card says, and what it thought shows in the transcript."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.config.settings import LlmSettings
from strix.core.inputs import make_model_settings
from strix.interface.tui.live_view import TuiLiveView, split_think_tags
from strix.interface.viewer.transcript import build_run_state
from strix.interface.web import models_store
from strix.interface.web.transcripts import THOUGHT_LIMIT, TranscriptCache, lighten
from tests.test_web_transcripts import ROOT, Run, _say, _user


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


@pytest.fixture(autouse=True)
def _own_config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.delenv("STRIX_MODEL_THINKING", raising=False)
    previous = loader._override
    loader.apply_config_override(tmp_path / "cli-config.json")
    yield
    loader._override = previous
    loader._cached = None


# -- what is sent ---------------------------------------------------------------------


def test_the_scan_reads_each_models_thinking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(
        "STRIX_MODEL_THINKING",
        json.dumps({"openai/qwen3-235b": "high", "openai/qwen3-8b": "off", "x": "loud"}),
    )
    assert LlmSettings().model_thinking == {"openai/qwen3-235b": "high", "openai/qwen3-8b": "off"}


def test_an_openai_compatible_server_gets_both_ways_of_saying_it() -> None:
    on = make_model_settings(
        None, model_name="openai/qwen3-235b", thinking="medium", extra_body={"top_k": 20}
    )
    assert on.reasoning is not None and on.reasoning.effort == "medium"
    assert on.extra_body == {"top_k": 20, "chat_template_kwargs": {"enable_thinking": True}}

    off = make_model_settings("high", model_name="openai/qwen3-8b", thinking="off")
    assert off.reasoning is None
    assert off.extra_body == {"chat_template_kwargs": {"enable_thinking": False}}


def test_a_litellm_route_gets_only_the_effort_litellm_translates() -> None:
    on = make_model_settings(None, model_name="ollama/qwen3:32b", thinking="low")
    assert on.reasoning is not None and on.reasoning.effort == "low"
    assert not on.extra_body


def test_max_travels_as_a_raw_body_field() -> None:
    """The deepest level, sent the way ``_reasoning_settings`` sends it.

    The OpenAI SDK's ``Reasoning.effort`` does accept "max" now, but LiteLLM's
    DeepSeek mapping collapses every ``reasoning_effort`` level to plain
    thinking-enabled, so it goes as a body field instead -- and identically on
    both kinds of route, so one model's "max" means the same as another's.
    """
    lite = make_model_settings(None, model_name="ollama/deepseek-r1", thinking="max")
    assert lite.reasoning is None
    assert lite.extra_body == {"reasoning_effort": "max"}

    local = make_model_settings(
        None, model_name="openai/qwen3-235b", thinking="max", extra_body={"top_k": 20}
    )
    assert local.reasoning is None
    assert local.extra_body == {
        "top_k": 20,
        "reasoning_effort": "max",
        "chat_template_kwargs": {"enable_thinking": True},
    }


def test_xhigh_goes_the_ordinary_way() -> None:
    """Only "max" needs the body-field route; the step below it is a normal effort."""
    lite = make_model_settings(None, model_name="ollama/qwen3:32b", thinking="xhigh")
    assert lite.reasoning is not None and lite.reasoning.effort == "xhigh"
    assert not lite.extra_body


def test_auto_leaves_the_request_as_it_was() -> None:
    before = make_model_settings("high", model_name="openai/qwen3-235b")
    assert make_model_settings("high", model_name="openai/qwen3-235b", thinking=None) == before
    assert before.reasoning is None  # an unknown local model: nothing was ever sent


# -- the Models page ------------------------------------------------------------------


def _card(name: str, model: str, uses: list[str], thinking: str = "auto") -> dict[str, Any]:
    return {
        "name": name,
        "model": model,
        "api_base": "http://gpu.lab:8000/v1",
        "api_key": "",
        "api_type": "auto",
        "size": "large",
        "thinking": thinking,
        "uses": uses,
    }


def test_a_card_keeps_its_thinking_and_the_scan_gets_it() -> None:
    models_store.save(
        [
            _card("big", "openai/qwen3-235b", ["hunting"], "high"),
            _card("small", "openai/qwen3-8b", ["quick", "children"], "off"),
            _card("other", "openai/glm", ["lab"]),
        ]
    )
    shown = {card["name"]: card["thinking"] for card in models_store.describe()["models"]}
    assert shown == {"big": "high", "small": "off", "other": "auto"}
    assert models_store.describe()["thinking"] == [
        "auto",
        "off",
        "low",
        "medium",
        "high",
        "xhigh",
        "max",
    ]

    env = models_store.scan_env()
    assert json.loads(env["STRIX_MODEL_THINKING"] or "") == {
        "openai/qwen3-235b": "high",
        "openai/qwen3-8b": "off",
    }
    assert "thinking" not in (env["STRIX_EFFORT_LLM_CONNECTIONS"] or "")
    assert models_store.connection_for("quick") == {
        "model": "openai/qwen3-8b",
        "api_base": "http://gpu.lab:8000/v1",
        "thinking": "off",
    }
    assert "thinking" not in (models_store.connection_for("lab") or {})


def test_a_card_says_what_thinking_can_be() -> None:
    reply = models_store.save([_card("big", "openai/qwen3", ["hunting"], "lots")])
    assert reply["ok"] is False
    assert "thinking is auto, off, low, medium, high, xhigh or max" in reply["error"]


def test_a_card_can_think_as_hard_as_it_likes() -> None:
    reply = models_store.save([_card("big", "openai/qwen3", ["hunting"], "max")])
    assert reply["ok"] is True
    assert json.loads(models_store.scan_env()["STRIX_MODEL_THINKING"]) == {"openai/qwen3": "max"}


# -- what is shown --------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "thought", "reply"),
    [
        ("<think>check the login</think>Trying admin.", "check the login", "Trying admin."),
        ("check the login\n</think>\n\nTrying admin.", "check the login", "Trying admin."),
        ("Trying admin.", "", "Trying admin."),
        ("Say <think>x</think> here.", "", "Say <think>x</think> here."),
        ("<think>only thinking</think>", "only thinking", ""),
    ],
)
def test_think_tags_are_split_from_the_reply(text: str, thought: str, reply: str) -> None:
    assert split_think_tags(text) == (thought, reply)


def _reasoning(text: str, *, where: str = "summary") -> dict[str, Any]:
    kind = "summary_text" if where == "summary" else "reasoning_text"
    return {"type": "reasoning", "id": "__fake_id__", where: [{"type": kind, "text": text}]}


def test_the_transcript_shows_what_each_model_thought(tmp_path: Path) -> None:
    run = Run(tmp_path / "run-1")
    run.agent(ROOT, "Root Agent", None)
    run.add(
        ROOT,
        _user("task"),
        _reasoning("The login form posts to /auth."),
        _say("Looking at the login."),
        _reasoning("Ollama style.", where="content"),
        {"type": "reasoning", "id": "rs_1", "summary": [], "encrypted_content": "gAAA"},
        _say("<think>A bare model's thought.</think>Trying admin."),
    )
    events = [(e["type"], e["data"].get("content")) for e in build_run_state(run.dir)["events"]]
    assert events == [
        ("chat", "Test the login form"),
        ("thinking", "The login form posts to /auth."),
        ("chat", "Looking at the login."),
        ("thinking", "Ollama style."),
        ("thinking", "A bare model's thought."),
        ("chat", "Trying admin."),
    ]


def test_a_long_thought_comes_cut_and_whole_on_request(tmp_path: Path) -> None:
    run = Run(tmp_path / "run-1")
    run.agent(ROOT, "Root Agent", None)
    long = "step " * 2_000
    run.add(ROOT, _user("task"), _reasoning(long))
    cache = TranscriptCache()
    event = next(e for e in cache.payload(run.dir)["events"] if e["type"] == "thinking")

    light = lighten(event, run.dir.name)
    assert len(light["data"]["content"]) == THOUGHT_LIMIT
    assert light["data"]["cut"] == len(long.strip())
    assert cache.event_result(run.dir, light["data"]["full"].rsplit("=", 1)[1]) == long.strip()
    assert lighten({**event, "data": {"content": "short"}}, "r")["data"] == {"content": "short"}


def test_the_terminal_ui_view_takes_the_new_event_too() -> None:
    view = TuiLiveView()
    view.upsert_agent("a", name="A", parent_id=None, status="running")
    view._ingest_session_history_item("a", _reasoning("hm"), timestamp="2026-01-01T00:00:00Z")
    assert [e["type"] for e in view.events] == ["thinking"]
