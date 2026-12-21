"""The models the operator has set up, and which job each one does.

Like the MCP servers: one entry per model, each with its own server address,
key and API, kept in one file next to the settings (``~/.strix/models.json``).
Each entry also says what it is used for, so a small model can read scopes and
write goals while the large one hunts.

Jobs and where they take effect:

- ``hunting``: the scan's lead agent (``STRIX_LLM``), and the model every job
  nobody else is ticked for falls back to.
- ``children``: sub-agents. Several models may take it; they are offered to
  the lead agent as effort levels, smallest first (``STRIX_EFFORT_LLMS``), each
  on its own server (``STRIX_EFFORT_LLM_CONNECTIONS``).
- ``quick``: the web server's own small jobs: reading a scope, writing and
  reviewing goals, vendor lookups.
- ``lab``: the research lab's deployment agent.
- ``dedupe``: the duplicate-finding check (``STRIX_DEDUPE_MODEL``).
- ``approvals``: action approvals (``STRIX_ACTION_APPROVAL_MODEL``).

With no file yet, nothing changes: scans read the General settings as before,
and the Models page shows those settings as the cards it would save.

Keys never reach the browser: it gets ``KEEP_SECRET`` back for a stored key
and sends it back unchanged to keep it.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import urlparse

from strix.config.settings import THINKING_LEVELS
from strix.interface.web.extensions import KEEP_SECRET
from strix.utils.secret_files import write_secret_text


logger = logging.getLogger(__name__)

#: Every job, in the order the page lists them. ``single``: one model at most.
ROLES: list[dict[str, Any]] = [
    {"id": "hunting", "label": "Hunting", "hint": "The scan's lead agent", "single": True},
    {
        "id": "children",
        "label": "Child agents",
        "hint": "Sub-agents, offered smallest first",
        "single": False,
    },
    {
        "id": "quick",
        "label": "Quick jobs",
        "hint": "Scope reading, goals, vendor lookups",
        "single": True,
    },
    {"id": "lab", "label": "Lab deployment", "hint": "The lab's deploy agent", "single": True},
    {"id": "dedupe", "label": "Duplicate check", "hint": "Is a finding new?", "single": True},
    {
        "id": "approvals",
        "label": "Action approvals",
        "hint": "Allow or block risky steps",
        "single": True,
    },
]
ROLE_IDS = [role["id"] for role in ROLES]
SINGLE_ROLES = {role["id"] for role in ROLES if role["single"]}
_LABELS = {role["id"]: role["label"] for role in ROLES}

SIZES = ("small", "medium", "large")
API_TYPES = ("auto", "chat_completions", "responses")
# "auto" leaves thinking to the model server's defaults (and the General settings).
THINKING = ("auto", *THINKING_LEVELS)
MAX_MODELS = 20

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}")
_MAX_MODEL_CHARS = 200
_MAX_URL_CHARS = 500
_MAX_KEY_CHARS = 4000

# Process environment names that would otherwise hand a card with no key or
# address the main provider's (``LlmSettings.api_key`` / ``api_base`` aliases).
_KEY_ALIASES = ("OPENAI_API_KEY",)
_BASE_ALIASES = ("OPENAI_API_BASE", "OPENAI_BASE_URL", "LITELLM_BASE_URL", "OLLAMA_API_BASE")


class ModelsError(ValueError):
    """A save the operator has to fix; the message says what."""


def path() -> Any:
    from strix.interface.web import settings_store  # noqa: PLC0415 - import cycle

    return settings_store.config_path().parent / "models.json"


def _read() -> list[dict[str, Any]] | None:
    """The saved models, or None when the operator has not saved any yet."""
    try:
        data = json.loads(path().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError):
        logger.warning("models file %s is unreadable; using the General settings", path())
        return None
    if not isinstance(data, list):
        return None
    return [entry for entry in data if isinstance(entry, dict)]


def _slug(model: str) -> str:
    """A card name from a model id: ``openai/qwen3-8b`` -> ``qwen3-8b``."""
    tail = model.strip().rsplit("/", 1)[-1] or model
    name = re.sub(r"[^A-Za-z0-9 ._-]", "-", tail).strip("-. ") or "model"
    return name[:40]


def from_settings() -> list[dict[str, Any]]:
    """The cards the current General settings amount to (shown before a first save)."""
    from strix.config import load_settings  # noqa: PLC0415

    settings = load_settings()
    llm = settings.llm
    main = (llm.model or "").strip()
    cards: list[dict[str, Any]] = []
    main_connection = {
        "api_base": (llm.api_base or "").strip(),
        "api_key": (llm.api_key or "").strip(),
    }

    def card_for(model: str, connection: dict[str, str], *, size: str) -> dict[str, Any]:
        for card in cards:
            if card["model"] == model and card["api_base"] == connection["api_base"]:
                return card
        names = {card["name"].lower() for card in cards}
        name = "main" if not cards else _slug(model)
        while name.lower() in names:
            name = f"{name[:36]}-{len(cards) + 1}"
        card = {
            "name": name,
            "model": model,
            "api_base": connection["api_base"],
            "api_key": connection["api_key"],
            "api_type": llm.api_type or "auto" if not cards else "auto",
            "size": size,
            "thinking": "auto",
            "uses": [],
        }
        cards.append(card)
        return card

    if main:
        card_for(main, main_connection, size="large")["uses"].append("hunting")
    efforts = [name.strip() for name in llm.effort_models if name.strip()]
    for index, name in enumerate(efforts):
        size = SIZES[
            min(len(SIZES) - 1, round(index * (len(SIZES) - 1) / max(1, len(efforts) - 1)))
        ]
        card = card_for(name, main_connection, size=size if name != main else "large")
        if "children" not in card["uses"]:
            card["uses"].append("children")
    for role, section in (("dedupe", settings.dedupe), ("approvals", settings.action_approvals)):
        model = (section.model or "").strip()
        if not model:
            continue
        own = {
            "api_base": (section.api_base or "").strip(),
            "api_key": (section.api_key or "").strip(),
        }
        connection = own if own["api_base"] or own["api_key"] else main_connection
        card_for(model, connection, size="small")["uses"].append(role)
    return cards


def saved() -> bool:
    """Whether the operator has saved models (they then override the General settings)."""
    return _read() is not None


def _current() -> tuple[list[dict[str, Any]], bool]:
    saved = _read()
    return (saved, True) if saved is not None else (from_settings(), False)


def describe() -> dict[str, Any]:
    cards, saved = _current()
    public = []
    for card in cards:
        shown = {key: card.get(key) for key in ("name", "model", "api_base", "api_type", "size")}
        shown["thinking"] = card.get("thinking") or "auto"
        shown["uses"] = [use for use in card.get("uses") or [] if use in ROLE_IDS]
        shown["api_key"] = KEEP_SECRET if card.get("api_key") else ""
        public.append(shown)
    return {
        "path": str(path()),
        "models": public,
        "saved": saved,
        "keep_secret": KEEP_SECRET,
        "roles": ROLES,
        "sizes": list(SIZES),
        "api_types": list(API_TYPES),
        "thinking": list(THINKING),
    }


def _clean_url(raw: Any, label: str) -> str:
    url = str(raw or "").strip()
    if not url:
        return ""
    parsed = urlparse(url)
    if len(url) > _MAX_URL_CHARS or parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ModelsError(f"{label}: the address must be an http:// or https:// URL.")
    return url


def _clean(entry: Any, index: int, previous: dict[str, dict[str, Any]]) -> dict[str, Any]:
    if not isinstance(entry, dict):
        raise ModelsError(f"Model {index + 1} is not an object.")
    name = " ".join(str(entry.get("name") or "").split())
    label = name or f"Model {index + 1}"
    if not _NAME.fullmatch(name):
        raise ModelsError(
            f"{label}: a name is 1 to 40 letters, digits, spaces, dots, dashes or underscores."
        )
    model = str(entry.get("model") or "").strip()
    if not model or len(model) > _MAX_MODEL_CHARS or any(c.isspace() for c in model):
        raise ModelsError(f"{label}: the model id is required and has no spaces.")
    key = entry.get("api_key")
    if key == KEEP_SECRET:
        key = str((previous.get(name.lower()) or {}).get("api_key") or "")
    key = str(key or "").strip()
    if len(key) > _MAX_KEY_CHARS:
        raise ModelsError(f"{label}: the key is too long.")
    api_type = str(entry.get("api_type") or "auto")
    if api_type not in API_TYPES:
        raise ModelsError(f"{label}: unknown API type {api_type!r}.")
    size = str(entry.get("size") or "medium")
    if size not in SIZES:
        raise ModelsError(f"{label}: size is small, medium or large.")
    thinking = str(entry.get("thinking") or "auto")
    if thinking not in THINKING:
        raise ModelsError(f"{label}: thinking is auto, off, low, medium, high, xhigh or max.")
    uses_raw = entry.get("uses") or []
    if not isinstance(uses_raw, list):
        raise ModelsError(f"{label}: uses must be a list.")
    uses = [role for role in ROLE_IDS if role in {str(u) for u in uses_raw}]
    return {
        "name": name,
        "model": model,
        "api_base": _clean_url(entry.get("api_base"), label),
        "api_key": key,
        "api_type": api_type,
        "size": size,
        "thinking": thinking,
        "uses": uses,
    }


def save(models: Any) -> dict[str, Any]:
    """Validate and store the models; ``{"ok": False, "error"}`` says what to fix."""
    if not isinstance(models, list):
        return {"ok": False, "error": "models must be a list"}
    if len(models) > MAX_MODELS:
        return {"ok": False, "error": f"At most {MAX_MODELS} models."}
    current, _saved = _current()
    previous = {str(card.get("name") or "").lower(): card for card in current}
    try:
        cleaned = [_clean(entry, index, previous) for index, entry in enumerate(models)]
        _check_together(cleaned)
    except ModelsError as exc:
        return {"ok": False, "error": str(exc)}
    write_secret_text(path(), json.dumps(cleaned, indent=2))
    return {"ok": True}


def _check_together(cards: list[dict[str, Any]]) -> None:
    names: set[str] = set()
    holder: dict[str, str] = {}
    child_models: dict[str, str] = {}
    for card in cards:
        if card["name"].lower() in names:
            raise ModelsError(f"Two models are called {card['name']!r}.")
        names.add(card["name"].lower())
        for role in card["uses"]:
            if role in SINGLE_ROLES:
                if role in holder:
                    raise ModelsError(
                        f"{_LABELS[role]} is ticked on both {holder[role]} and {card['name']}; "
                        "a job runs on one model."
                    )
                holder[role] = card["name"]
        if "children" in card["uses"]:
            if card["model"] in child_models:
                raise ModelsError(
                    f"{child_models[card['model']]} and {card['name']} are both child-agent "
                    f"models with the id {card['model']!r}; keep one of them."
                )
            child_models[card["model"]] = card["name"]


# -- what each job runs on ------------------------------------------------------------


def _saved_card(role: str) -> dict[str, Any] | None:
    for card in _read() or []:
        if role in (card.get("uses") or []) and card.get("model"):
            return card
    return None


def _connection(card: dict[str, Any]) -> dict[str, str]:
    return {
        key: str(card.get(key) or "")
        for key in ("model", "api_base", "api_key", "api_type", "thinking")
        if card.get(key) and card.get(key) != "auto"
    }


def connection_for(role: str) -> dict[str, str] | None:
    """The model a web-side job runs on: its own, else the hunting one, else None.

    None means the General settings, exactly as before the Models page existed.
    """
    card = _saved_card(role) or (_saved_card("hunting") if role != "hunting" else None)
    return _connection(card) if card else None


def _children() -> list[dict[str, Any]]:
    cards = [card for card in _read() or [] if "children" in (card.get("uses") or [])]
    order = {size: index for index, size in enumerate(SIZES)}
    return sorted(cards, key=lambda card: order.get(str(card.get("size")), 1))


def scan_env() -> dict[str, str | None]:
    """Environment for a scan process: set a value, or remove it (None).

    Empty with no saved models: the scan reads the General settings as before.
    Environment values win over the settings file in the scan, so each job's
    variables are always all set together, to the card's values or to empty
    (which means "the hunting model").
    """
    if _read() is None:
        return {}
    # The scan must not copy these into the operator's settings file.
    env: dict[str, str | None] = {"STRIX_NO_PERSIST": "1"}

    hunting = _saved_card("hunting")
    if hunting:
        env["STRIX_LLM"] = str(hunting["model"])
        env["LLM_API_KEY"] = str(hunting.get("api_key") or "")
        env["LLM_API_BASE"] = str(hunting.get("api_base") or "")
        for alias in (*_KEY_ALIASES, *_BASE_ALIASES):
            env[alias] = None
        api_type = str(hunting.get("api_type") or "auto")
        if api_type == "auto" and hunting.get("api_base"):
            api_type = "chat_completions"  # what OpenAI-compatible servers speak
        env["STRIX_API_TYPE"] = None if api_type == "auto" else api_type
        env["STRIX_FORCE_API"] = None

    for role, model_var, key_var, base_var in (
        ("dedupe", "STRIX_DEDUPE_MODEL", "DEDUPE_LLM_API_KEY", "DEDUPE_LLM_API_BASE"),
        (
            "approvals",
            "STRIX_ACTION_APPROVAL_MODEL",
            "ACTION_APPROVAL_API_KEY",
            "ACTION_APPROVAL_API_BASE",
        ),
    ):
        card = _saved_card(role)
        env[model_var] = str(card["model"]) if card else ""
        env[key_var] = str(card.get("api_key") or "") if card else ""
        env[base_var] = str(card.get("api_base") or "") if card else ""

    children = _children()
    env["STRIX_EFFORT_LLMS"] = ",".join(str(card["model"]) for card in children)
    env["STRIX_EFFORT_LLM_CONNECTIONS"] = json.dumps(
        [
            {
                key: value
                for key, value in _connection(card).items()
                if key not in {"model", "thinking"}
            }
            for card in children
        ]
    )
    # Each model's thinking, wherever in the scan that model runs.
    env["STRIX_MODEL_THINKING"] = json.dumps(
        {
            str(card["model"]): str(card["thinking"])
            for card in _read() or []
            if card.get("uses") and (card.get("thinking") or "auto") != "auto"
        }
    )
    return env


def probe(entry: Any) -> dict[str, Any]:
    """Send one tiny prompt to a card as typed (a kept key is looked up by name)."""
    import asyncio  # noqa: PLC0415

    from strix.interface.web import llm  # noqa: PLC0415 - import cycle

    if not isinstance(entry, dict):
        return {"ok": False, "error": "model must be an object"}
    current, _saved = _current()
    previous = {str(card.get("name") or "").lower(): card for card in current}
    try:
        card = _clean({**entry, "name": entry.get("name") or "Test"}, 0, previous)
    except ModelsError as exc:
        return {"ok": False, "error": str(exc)}
    return asyncio.run(llm.probe(_connection(card)))
