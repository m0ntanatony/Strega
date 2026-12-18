"""Read and write Strix configuration for the web Settings page.

Settings live in the same ``~/.strix/cli-config.json`` ``{"env": {...}}`` file
the CLI persists to, so scans launched from the web and from a shell share one
configuration. The field catalogue is derived from the pydantic ``Settings``
model, so every option the engine understands is editable and nothing drifts.

Secret values are never sent back to the browser: the API reports only whether
a secret is set, and an omitted secret is left unchanged on save.
"""

from __future__ import annotations

import json
import os
import typing
from typing import TYPE_CHECKING, Any, Literal, get_args, get_origin

from pydantic import BaseModel, ValidationError

from strix.config import loader
from strix.config.settings import Settings
from strix.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path


_GROUP_LABELS = {
    "llm": "LLM",
    "dedupe": "Deduplication model",
    "action_approvals": "Action approvals",
    "runtime": "Sandbox runtime",
    "context": "Context window",
    "telemetry": "Telemetry",
    "integrations": "Integrations",
    "viewer": "Viewer",
}

# Shown first in the UI; everything else is "advanced".
_ESSENTIAL = {
    "STRIX_LLM",
    "LLM_API_KEY",
    "LLM_API_BASE",
    "STRIX_REASONING_EFFORT",
    "PERPLEXITY_API_KEY",
    "EXA_API_KEY",
    "STRIX_GITHUB_TOKEN",
    "NVD_API_KEY",
    "STRIX_IMAGE",
    "STRIX_ACTION_APPROVALS",
    "STRIX_ACTION_APPROVAL_MODE",
    "STRIX_TELEMETRY",
}

_MAX_VALUE_CHARS = 16_384

# Written by the Models page for each scan, never typed here.
_MANAGED_ELSEWHERE = {"STRIX_EFFORT_LLM_CONNECTIONS"}


def config_path() -> Path:
    return loader._override or loader._DEFAULT_PATH


def _primary_alias(finfo: Any) -> str | None:
    aliases = loader._aliases_for(finfo)
    return aliases[0].upper() if aliases else None


def _kind(annotation: Any) -> tuple[str, list[str] | None]:  # noqa: PLR0911
    args = get_args(annotation)
    origin = get_origin(annotation)
    if origin is typing.Union or (origin is not None and type(None) in args):
        non_none = [a for a in args if a is not type(None)]
        if len(non_none) == 1:
            return _kind(non_none[0])
    if origin is Literal:
        return "choice", [str(a) for a in args]
    if origin is typing.Annotated:
        return _kind(args[0])
    if annotation is bool:
        return "bool", None
    if annotation in (int, float):
        return "number", None
    if annotation is dict or origin is dict:
        return "json", None
    if annotation is list or origin is list:
        return "list", None
    return "text", None


def _field_catalogue() -> list[dict[str, Any]]:
    fields: list[dict[str, Any]] = []
    for group_name, group_info in Settings.model_fields.items():
        sub_cls = group_info.annotation
        if not (isinstance(sub_cls, type) and issubclass(sub_cls, BaseModel)):
            continue
        for fname, finfo in sub_cls.model_fields.items():
            key = _primary_alias(finfo)
            if not key or key in _MANAGED_ELSEWHERE:
                continue
            kind, choices = _kind(finfo.annotation)
            default = finfo.get_default(call_default_factory=True)
            fields.append(
                {
                    "key": key,
                    "aliases": [a.upper() for a in loader._aliases_for(finfo)],
                    "group": group_name,
                    "group_label": _GROUP_LABELS.get(group_name, group_name),
                    "field": fname,
                    "kind": kind,
                    "choices": choices,
                    "secret": finfo.repr is False,
                    "default": None if finfo.repr is False else _jsonable(default),
                    "description": finfo.description,
                    "essential": key in _ESSENTIAL,
                }
            )
    return fields


def _jsonable(value: Any) -> Any:
    try:
        json.dumps(value)
    except TypeError:
        return str(value)
    return value


def _read_block() -> dict[str, Any]:
    return loader._read_env_block(config_path())


def describe() -> dict[str, Any]:
    block = _read_block()
    out = []
    for field in _field_catalogue():
        stored_key = next((a for a in field["aliases"] if a in block), None)
        env_key = next((a for a in field["aliases"] if a in os.environ), None)
        value = block.get(stored_key) if stored_key else None
        entry = {k: v for k, v in field.items() if k != "aliases"}
        entry["is_set"] = stored_key is not None and value not in (None, "")
        entry["value"] = None if field["secret"] else value
        # Environment variables win over the file in every scan process.
        entry["env_override"] = env_key is not None
        out.append(entry)
    from strix.interface.web import models_store  # noqa: PLC0415 - import cycle

    # Once models are saved on the Models page, scans take their models from
    # there; the model fields here only matter to the CLI.
    return {"path": str(config_path()), "fields": out, "models_saved": models_store.saved()}


def _validate(field: dict[str, Any], value: Any) -> Any:
    group_cls = getattr(Settings.model_fields[field["group"]], "annotation", None)
    if group_cls is None:  # pragma: no cover - catalogue only lists model groups
        raise ValueError("unknown group")
    if isinstance(value, str) and len(value) > _MAX_VALUE_CHARS:
        raise ValueError("value too long")
    finfo = group_cls.model_fields[field["field"]]
    decoded = loader._decode_saved_value(finfo, value)
    try:
        group_cls(**{field["field"]: decoded})
    except ValidationError as exc:
        first = exc.errors()[0] if exc.errors() else {"msg": "invalid value"}
        raise ValueError(str(first.get("msg"))) from exc
    # Persist in the same textual form ``persist_current`` would.
    if isinstance(value, (dict, list)):
        return json.dumps(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def update(values: dict[str, Any]) -> dict[str, Any]:
    """Apply ``{KEY: value}``; ``None`` or ``""`` clears a key. Returns errors per key."""
    catalogue = {f["key"]: f for f in _field_catalogue()}
    block = _read_block()
    errors: dict[str, str] = {}
    for key, value in values.items():
        field = catalogue.get(str(key).upper())
        if field is None:
            errors[str(key)] = "unknown setting"
            continue
        if value is None or value == "":
            for alias in [a.upper() for a in _field_aliases(field)]:
                block.pop(alias, None)
            continue
        try:
            stored = _validate(field, value)
        except ValueError as exc:
            errors[field["key"]] = str(exc)
            continue
        for alias in _field_aliases(field):
            block.pop(alias, None)
        block[field["key"]] = stored
    if errors:
        return {"ok": False, "errors": errors}
    write_secret_text(config_path(), json.dumps({"env": block}, indent=2))
    # The web process itself may read settings (e.g. telemetry); drop the cache.
    loader._cached = None
    return {"ok": True, "errors": {}}


def _field_aliases(field: dict[str, Any]) -> list[str]:
    group_cls = Settings.model_fields[field["group"]].annotation
    finfo = group_cls.model_fields[field["field"]]  # type: ignore[union-attr]
    return [a.upper() for a in loader._aliases_for(finfo)]


__all__ = ["config_path", "describe", "update"]
