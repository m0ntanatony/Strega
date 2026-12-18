"""One call to a model from the web server.

The web UI's own helpers (scope parsing, goals, vendor lookups, the lab's
deployment agent) ask the model the Models page gives their job, or the
General settings' model when there is none, without tools: the reply is text
the caller parses.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import re
import time
from typing import Any


logger = logging.getLogger(__name__)


def _response_text(response: Any) -> str:
    chunks: list[str] = []
    for item in getattr(response, "output", None) or []:
        for part in getattr(item, "content", None) or []:
            text = getattr(part, "text", None)
            if isinstance(text, str):
                chunks.append(text)
    return "".join(chunks)


async def _ask_once(
    connection: dict[str, str] | None,
    system: str,
    messages: str | list[dict[str, str]],
    *,
    timeout: float = 0,
) -> str:
    """One request to ``connection`` (a Models page card), or to the General settings' model."""
    from agents.models.interface import ModelTracing  # noqa: PLC0415 - heavy SDK import

    from strix.config import load_settings  # noqa: PLC0415
    from strix.config.models import (  # noqa: PLC0415
        StrixProvider,
        configure_sdk_model_defaults,
        connection_api_type,
    )
    from strix.core.inputs import make_model_settings  # noqa: PLC0415

    settings = load_settings()
    configure_sdk_model_defaults(settings)
    if connection:
        model_name = connection["model"]
        own = {key: value for key, value in connection.items() if key not in {"model", "thinking"}}
        model = StrixProvider(
            api_key=own.get("api_key") or None,
            base_url=own.get("api_base") or None,
            use_responses=connection_api_type(model_name, settings, own) == "responses",
        ).get_model(model_name)
        # The settings' extra headers and body belong to the settings' model.
        extra_headers = extra_body = None
    else:
        model_name = (settings.llm.model or "").strip()
        if not model_name:
            raise RuntimeError("No model configured (Settings -> Models, or STRIX_LLM).")
        model = StrixProvider().get_model(model_name)
        extra_headers, extra_body = settings.llm.extra_headers, settings.llm.extra_body
    request_settings = make_model_settings(
        None,
        model_name=model_name,
        request_timeout=settings.llm.timeout,
        prompt_cache=False,
        extra_headers=extra_headers,
        extra_body=extra_body,
        has_tools=False,
        max_output_tokens=settings.llm.max_output_tokens,
        thinking=(connection or {}).get("thinking"),
    )
    response = await asyncio.wait_for(
        model.get_response(
            system_instructions=system,
            input=messages,  # type: ignore[arg-type]  # easy-input messages
            model_settings=request_settings,
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        ),
        timeout=timeout or max(settings.llm.timeout, 60),
    )
    return _response_text(response)


async def ask(
    system: str,
    messages: str | list[dict[str, str]],
    *,
    timeout: float = 0,
    role: str = "hunting",
) -> str:
    """The reply of the model doing ``role`` (see ``models_store``) to ``messages``.

    ``messages`` is a prompt, or ``{"role", "content"}`` turns. A job whose own
    model fails is asked again on the hunting model: a small model being down
    must not stop a scope from being read.
    """
    from strix.interface.web import models_store  # noqa: PLC0415 - import cycle

    connection = models_store.connection_for(role)
    try:
        return await _ask_once(connection, system, messages, timeout=timeout)
    except asyncio.CancelledError:
        raise
    except Exception:
        fallback = models_store.connection_for("hunting")
        if role == "hunting" or connection is None or fallback == connection:
            raise
        logger.warning("the %s model failed; asking the hunting model instead", role, exc_info=True)
        return await _ask_once(fallback, system, messages, timeout=timeout)


def ask_sync(
    system: str,
    messages: str | list[dict[str, str]],
    *,
    timeout: float = 0,
    role: str = "hunting",
) -> str:
    return asyncio.run(ask(system, messages, timeout=timeout, role=role))


async def probe(connection: dict[str, str]) -> dict[str, Any]:
    """Whether a model answers, and how fast: the Models page's Test button."""
    started = time.monotonic()
    try:
        reply = await _ask_once(
            connection, "Reply with the single word OK.", "Are you there?", timeout=60
        )
    except Exception as exc:  # noqa: BLE001 - any failure is the answer
        message = " ".join(str(exc).split()) or type(exc).__name__
        key = connection.get("api_key")
        if key:
            message = message.replace(key, "<key>")
        return {"ok": False, "error": message[:400]}
    return {
        "ok": True,
        "ms": round((time.monotonic() - started) * 1000),
        "reply": " ".join(reply.split())[:80],
    }


def json_object(text: str) -> dict[str, Any]:
    """The JSON object in a reply, tolerating code fences and prose around it.

    Local models often get the JSON itself slightly wrong: a payload such as
    ``{"id":{}}`` quoted inside a string without escaping its quotes, a
    trailing comma, or a reply cut off by the output limit. Strict parsing is
    tried first; then a repair of exactly those mistakes. A reply that is
    still unreadable raises ``ValueError`` with the parser's message.
    """
    text = text.strip()
    match = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    start = text.find("{")
    if match:
        candidates = [match.group(1)]
    elif start != -1:
        end = text.rfind("}")
        whole = text[start : end + 1] if end > start else text[start:]
        # Repairing from the first brace to the end keeps a cut-off reply's
        # last part; the slice to the last brace drops prose after the object.
        candidates = [whole, text[start:]] if end > start else [whole]
    else:
        candidates = [text]
    try:
        data = json.loads(candidates[0])
    except ValueError as exc:
        data = None
        with contextlib.suppress(ValueError):  # a whole object, then more prose
            data, _ = json.JSONDecoder().raw_decode(text[max(start, 0) :])
        for candidate in [] if data is not None else reversed(candidates):
            try:
                data = json.loads(repair_json(candidate))
                break
            except ValueError:
                continue
        if data is None:
            raise exc from None
    if not isinstance(data, dict):
        raise TypeError("the model did not return a JSON object")
    return data


def repair_json(text: str) -> str:
    """Fix the JSON mistakes models make: stray quotes, trailing commas, truncation.

    A double quote inside a string is taken as the end of the string only when
    what follows could follow a string there -- ``:`` after a key; ``,``, ``}``
    or ``]`` after a value (and after ``,`` another key or value). Any other
    quote is escaped. Whatever is still open at the end is closed.
    """
    return _Repair(text).run()


class _Repair:
    def __init__(self, text: str) -> None:
        self.text = text
        self.out: list[str] = []
        self.stack: list[str] = []  # "{" or "["
        self.expect_key: list[bool] = []  # per object: is the next string a key
        self.in_string = False
        self.string_is_key = False

    def run(self) -> str:
        i = 0
        while i < len(self.text):
            i = self._in_string(i) if self.in_string else self._structure(i)
        return self._close()

    def _in_string(self, i: int) -> int:
        ch = self.text[i]
        if ch == "\\" and i + 1 < len(self.text):
            self.out.append(self.text[i : i + 2])
            return i + 2
        if ch == "\n":
            self.out.append("\\n")
        elif ch != '"':
            self.out.append(ch)
        elif _closes_string(self.text, i + 1, self.string_is_key):
            self.in_string = False
            self.out.append(ch)
        else:
            self.out.append('\\"')
        return i + 1

    def _structure(self, i: int) -> int:
        ch = self.text[i]
        in_object = bool(self.stack) and self.stack[-1] == "{"
        if ch == '"':
            self.in_string = True
            self.string_is_key = in_object and self.expect_key[-1]
        elif ch in "{[":
            self.stack.append(ch)
            self.expect_key.append(ch == "{")
        elif ch in "}]":
            while self.out and self.out[-1].isspace():
                self.out.pop()
            if self.out and self.out[-1] == ",":
                self.out.pop()  # trailing comma
            if self.stack:
                self.stack.pop()
                self.expect_key.pop()
        elif ch in ":," and in_object:
            self.expect_key[-1] = ch == ","
        self.out.append(ch)
        return i + 1

    def _close(self) -> str:
        if self.in_string:
            self.out.append('"')
        repaired = "".join(self.out).rstrip()
        # Cut off after a key or a comma: drop the dangling part.
        repaired = re.sub(r'(,\s*"[^"]*"\s*:?\s*|,\s*)$', "", repaired)
        if repaired.endswith(":"):
            repaired += " null"
        for opener in reversed(self.stack):
            repaired += "}" if opener == "{" else "]"
        return repaired


def _closes_string(text: str, j: int, is_key: bool) -> bool:
    """Whether the quote just before ``j`` can end the string it is in."""
    n = len(text)
    while j < n and text[j] in " \t\r\n":
        j += 1
    if j >= n:
        return True
    if is_key:
        return text[j] == ":"
    # A value ends where closers, a comma before the next item, or the end follow.
    while j < n and text[j] in "}]":
        j += 1
        while j < n and text[j] in " \t\r\n":
            j += 1
    if j >= n:
        return True
    if text[j] != ",":
        return False
    k = j + 1
    while k < n and text[k] in " \t\r\n":
        k += 1
    return k >= n or text[k] in '"{[}]-0123456789tfn'


def model_name(role: str = "hunting") -> str:
    """The model id a job runs on (see ``ask``)."""
    from strix.config import load_settings  # noqa: PLC0415
    from strix.interface.web import models_store  # noqa: PLC0415 - import cycle

    connection = models_store.connection_for(role)
    if connection:
        return connection["model"]
    return (load_settings().llm.model or "").strip()
