"""The Models page: one card per model, and which job each one does."""

from __future__ import annotations

import asyncio
import json
import sys
import time
from typing import TYPE_CHECKING, Any

import pytest

from strix.config import loader
from strix.config.settings import Settings
from strix.interface.web import llm, models_store
from strix.interface.web.extensions import KEEP_SECRET
from strix.interface.web.jobs import JobManager


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_LLM_VARS = (
    "STRIX_LLM",
    "LLM_API_KEY",
    "LLM_API_BASE",
    "OPENAI_API_KEY",
    "OPENAI_API_BASE",
    "OPENAI_BASE_URL",
    "LITELLM_BASE_URL",
    "OLLAMA_API_BASE",
    "STRIX_API_TYPE",
    "STRIX_FORCE_API",
    "STRIX_EFFORT_LLMS",
    "STRIX_EFFORT_LLM_CONNECTIONS",
    "STRIX_DEDUPE_MODEL",
    "DEDUPE_LLM_API_KEY",
    "DEDUPE_LLM_API_BASE",
    "STRIX_ACTION_APPROVAL_MODEL",
    "ACTION_APPROVAL_API_KEY",
    "ACTION_APPROVAL_API_BASE",
)


@pytest.fixture(autouse=True)
def config(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A settings file of our own, and no model settings from the shell."""
    for var in _LLM_VARS:
        monkeypatch.delenv(var, raising=False)
    path = tmp_path / "cli-config.json"
    previous = loader._override
    loader.apply_config_override(path)
    yield path
    loader._override = previous
    loader._cached = None


def _settings_file(path: Path, env: dict[str, str]) -> None:
    path.write_text(json.dumps({"env": env}), encoding="utf-8")
    loader._cached = None


BIG = {
    "name": "big-vps",
    "model": "openai/qwen3-235b",
    "api_base": "http://vps.lan:8000/v1",
    "api_key": "sk-big",
    "api_type": "auto",
    "size": "large",
    "uses": ["hunting", "lab", "children"],
}
SMALL = {
    "name": "small-mac",
    "model": "openai/qwen3-8b",
    "api_base": "http://mac.lan:11434/v1",
    "api_key": "",
    "api_type": "chat_completions",
    "size": "small",
    "uses": ["quick", "dedupe", "children"],
}


def _save(*cards: dict[str, Any]) -> None:
    result = models_store.save([dict(card) for card in cards])
    assert result == {"ok": True}, result


# -- the page ---------------------------------------------------------------------------


def test_before_a_first_save_the_page_shows_the_general_settings_as_cards(config: Path) -> None:
    _settings_file(
        config,
        {
            "STRIX_LLM": "openai/qwen3-235b",
            "LLM_API_BASE": "http://vps.lan:8000/v1",
            "LLM_API_KEY": "sk-main",
            "STRIX_EFFORT_LLMS": "openai/qwen3-8b,openai/qwen3-235b",
            "STRIX_DEDUPE_MODEL": "openai/qwen3-8b",
        },
    )
    page = models_store.describe()

    assert page["saved"] is False
    cards = {card["model"]: card for card in page["models"]}
    assert cards["openai/qwen3-235b"]["uses"] == ["hunting", "children"]
    assert cards["openai/qwen3-235b"]["name"] == "main"
    assert sorted(cards["openai/qwen3-8b"]["uses"]) == ["children", "dedupe"]
    assert cards["openai/qwen3-8b"]["api_base"] == "http://vps.lan:8000/v1"
    # Keys never reach the browser.
    assert "sk-main" not in json.dumps(page)
    assert cards["openai/qwen3-235b"]["api_key"] == KEEP_SECRET
    # Nothing is written until the operator saves, and scans are unaffected.
    assert not models_store.path().exists()
    assert models_store.scan_env() == {}


def test_a_kept_key_survives_a_save_even_the_first_one(config: Path) -> None:
    _settings_file(config, {"STRIX_LLM": "openai/qwen3-235b", "LLM_API_KEY": "sk-main"})
    cards = models_store.describe()["models"]
    assert models_store.save(cards) == {"ok": True}

    stored = json.loads(models_store.path().read_text())
    assert stored[0]["api_key"] == "sk-main"
    assert models_store.describe()["saved"] is True
    assert oct(models_store.path().stat().st_mode & 0o777) == "0o600"


def test_a_job_runs_on_one_model() -> None:
    result = models_store.save([BIG, {**SMALL, "uses": ["hunting"]}])
    assert result["ok"] is False
    assert "Hunting is ticked on both big-vps and small-mac" in result["error"]


def test_child_agents_can_run_on_several_models_but_not_one_id_twice() -> None:
    _save(BIG, SMALL)
    twin = {**SMALL, "name": "twin", "uses": ["children"]}
    result = models_store.save([BIG, SMALL, twin])
    assert result["ok"] is False
    assert "child-agent models" in result["error"]


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"name": ""}, "a name is"),
        ({"model": "has space"}, "model id"),
        ({"api_base": "ftp://x"}, "http:// or https://"),
        ({"size": "huge"}, "small, medium or large"),
        ({"api_type": "grpc"}, "unknown API type"),
    ],
)
def test_a_bad_card_says_what_to_fix(change: dict[str, str], message: str) -> None:
    result = models_store.save([{**SMALL, **change}])
    assert result["ok"] is False
    assert message in result["error"]


# -- what scans run on ------------------------------------------------------------------


def test_a_scan_gets_each_jobs_model_and_nothing_left_over() -> None:
    _save(BIG, SMALL)
    env = models_store.scan_env()

    assert env["STRIX_NO_PERSIST"] == "1"
    assert env["STRIX_LLM"] == "openai/qwen3-235b"
    assert env["LLM_API_BASE"] == "http://vps.lan:8000/v1"
    assert env["LLM_API_KEY"] == "sk-big"
    assert env["STRIX_API_TYPE"] == "chat_completions"  # its own server, auto
    assert env["OPENAI_API_KEY"] is None  # the shell's key does not follow it there
    assert env["STRIX_DEDUPE_MODEL"] == "openai/qwen3-8b"
    assert env["DEDUPE_LLM_API_BASE"] == "http://mac.lan:11434/v1"
    # Nobody does approvals: cleared, so the hunting model does them.
    assert env["STRIX_ACTION_APPROVAL_MODEL"] == ""
    # Child agents smallest first, each on its own server.
    assert env["STRIX_EFFORT_LLMS"] == "openai/qwen3-8b,openai/qwen3-235b"
    assert json.loads(env["STRIX_EFFORT_LLM_CONNECTIONS"] or "") == [
        {"api_base": "http://mac.lan:11434/v1", "api_type": "chat_completions"},
        {"api_base": "http://vps.lan:8000/v1", "api_key": "sk-big"},
    ]


def test_the_scan_reads_those_values_as_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    _save(BIG, SMALL)
    for key, value in models_store.scan_env().items():
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    settings = Settings()

    assert settings.llm.model == "openai/qwen3-235b"
    assert settings.llm.effort_models == ["openai/qwen3-8b", "openai/qwen3-235b"]
    assert settings.llm.effort_connections[0]["api_base"] == "http://mac.lan:11434/v1"
    assert settings.dedupe.model == "openai/qwen3-8b"
    assert not settings.action_approvals.model


def test_a_scan_started_by_the_web_server_runs_with_those_models(tmp_path: Path) -> None:
    _save(BIG, SMALL)
    seen = tmp_path / "env.json"
    script = tmp_path / "dump_env.py"
    script.write_text(
        f"import json, os, sys\nopen({str(seen)!r}, 'w').write(json.dumps(dict(os.environ)))\n",
        encoding="utf-8",
    )
    jobs = JobManager(tmp_path / "data", strix_command=[sys.executable, str(script)])
    jobs._spawn("models-run", [], run_name_env="models-run")
    deadline = time.monotonic() + 20
    while not seen.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    env = json.loads(seen.read_text())

    assert env["STRIX_LLM"] == "openai/qwen3-235b"
    assert env["STRIX_NO_PERSIST"] == "1"
    assert env["STRIX_EFFORT_LLMS"] == "openai/qwen3-8b,openai/qwen3-235b"


# -- the web server's own jobs ------------------------------------------------------------


def test_a_job_uses_its_own_model_else_the_hunting_one() -> None:
    assert models_store.connection_for("quick") is None  # nothing saved: General settings
    _save(BIG, SMALL)
    assert models_store.connection_for("quick") == {
        "model": "openai/qwen3-8b",
        "api_base": "http://mac.lan:11434/v1",
        "api_type": "chat_completions",
    }
    assert models_store.connection_for("approvals") == models_store.connection_for("hunting")
    assert llm.model_name("lab") == "openai/qwen3-235b"


def test_a_quick_job_whose_model_is_down_asks_the_hunting_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _save(BIG, SMALL)
    asked: list[str] = []

    async def fake(connection: Any, *_args: Any, **_kwargs: Any) -> str:
        asked.append(connection["model"])
        if connection["model"] == "openai/qwen3-8b":
            raise ConnectionError("small model unreachable")
        return "from the big one"

    monkeypatch.setattr(llm, "_ask_once", fake)
    assert llm.ask_sync("system", "hello", role="quick") == "from the big one"
    assert asked == ["openai/qwen3-8b", "openai/qwen3-235b"]

    # The hunting model itself has nowhere else to go: its failure is raised.
    asked.clear()
    monkeypatch.setattr(llm, "_ask_once", _always_down)
    with pytest.raises(ConnectionError):
        asyncio.run(llm.ask("system", "hello", role="hunting"))


async def _always_down(*_args: Any, **_kwargs: Any) -> str:
    raise ConnectionError("down")


def test_the_test_button_reports_failure_without_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    _save(BIG)

    async def leaky(connection: Any, *_args: Any, **_kwargs: Any) -> str:
        raise ConnectionError(f"401 for key {connection['api_key']}")

    monkeypatch.setattr(llm, "_ask_once", leaky)
    # The browser sends the kept-key sentinel; the stored key is used and never echoed.
    result = models_store.probe({**BIG, "api_key": KEEP_SECRET})
    assert result["ok"] is False
    assert "sk-big" not in result["error"]
    assert "<key>" in result["error"]


def test_the_test_button_times_a_working_model(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fine(*_args: Any, **_kwargs: Any) -> str:
        return " OK "

    monkeypatch.setattr(llm, "_ask_once", fine)
    result = models_store.probe({**SMALL, "name": ""})
    assert result["ok"] is True
    assert result["reply"] == "OK"
    assert isinstance(result["ms"], int)
