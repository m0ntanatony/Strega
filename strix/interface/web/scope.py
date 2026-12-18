"""Turn a pasted bug bounty program scope into scan targets and scope rules.

The configured Strix model reads the program text (a HackerOne / Bugcrowd /
Intigriti scope page, a policy, a list) and returns structured JSON: in-scope
assets, out-of-scope assets and program rules. When no model is configured, or
the call fails, a regex pass extracts URLs, domains, wildcards and IPs instead
so the operator still gets a starting point.

Nothing here launches anything: the result is shown to the operator, who edits
it and then starts the scan.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from typing import Any


logger = logging.getLogger(__name__)

MAX_SCOPE_CHARS = 60_000

ASSET_KINDS = ("url", "domain", "wildcard", "ip", "cidr", "repository", "api", "mobile", "other")
# Kinds Strix can start from as a ``--target``. Ranges, mobile apps and "other"
# stay in the scope the agents are told about but cannot be a starting target.
SCANNABLE_KINDS = {"url", "domain", "wildcard", "ip", "repository", "api"}

_SYSTEM_PROMPT = """You extract the scope of a security testing engagement (bug bounty program, \
pentest brief) into JSON. Read the whole text carefully, including tables, \
asset lists and policy prose.

Return ONLY a JSON object, no prose, no code fences:
{
  "program_name": string | null,
  "in_scope": [ {"asset": string, "kind": KIND, "note": string | null} ],
  "out_of_scope": [ {"asset": string, "note": string | null} ],
  "rules": [ string ],
  "focus": [ string ]
}

KIND is one of: url, domain, wildcard, ip, cidr, repository, api, mobile, other.
- "asset" is copied exactly (e.g. "*.example.com", "https://api.example.com/v2", \
"10.0.0.0/24", "https://github.com/org/repo", "com.example.app").
- wildcard = an entry containing "*". domain = a bare hostname. url = has a scheme or path.
- api = an API spec or API base URL described as such. mobile = app store ids / package names.
- out_of_scope: every excluded host, path, asset, or class of asset.
- rules: testing restrictions and conditions (rate limits, required headers or \
user-agent, test-account rules, forbidden techniques like DoS or social engineering, \
vulnerability types that are not accepted).
- focus: areas the program says it cares about most, if any.
Do not invent assets that are not in the text."""


async def _ask_model(text: str) -> dict[str, Any]:
    from strix.interface.web import llm

    reply = await llm.ask(
        _SYSTEM_PROMPT, f"Program scope text:\n\n<<<\n{text}\n>>>", role="quick"
    )
    # Repairs the small JSON mistakes local models make (see llm.json_object).
    return llm.json_object(reply)


# -- heuristic fallback ----------------------------------------------------------

_URL_RE = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_HOST_RE = re.compile(
    r"(?<![\w.@/-])(\*\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.IGNORECASE,
)
_CIDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?\b")
_OUT_HEADER_RE = re.compile(r"out[\s-]*of[\s-]*scope|excluded|not in scope|exclusions", re.I)
_IN_HEADER_RE = re.compile(r"\bin[\s-]*scope\b|\btargets?\b|\bassets?\b", re.I)
_RULE_HINT_RE = re.compile(
    r"\b(do not|don't|must not|never|prohibited|not allowed|forbidden|rate limit|"
    r"user-agent|header|dos\b|denial of service|social engineering|automated)\b",
    re.I,
)
# File-like or common non-asset tokens the host regex would otherwise catch.
_NOT_HOSTS = {"e.g", "i.e", "etc.com"}
_FILE_SUFFIXES = (".md", ".txt", ".pdf", ".png", ".jpg", ".js", ".json", ".html", ".php")


_BUNDLE_PREFIXES = {"com", "org", "net", "io", "co", "de", "uk", "fr"}


def _classify(asset: str) -> str:  # noqa: PLR0911
    if "*" in asset:
        return "wildcard"
    if re.match(r"https?://(www\.)?github\.com/|https?://gitlab\.com/", asset, re.I):
        return "repository"
    if asset.lower().startswith(("http://", "https://")):
        return "url"
    try:
        if "/" in asset:
            ipaddress.ip_network(asset, strict=False)
            return "cidr"
        ipaddress.ip_address(asset)
        return "ip"
    except ValueError:
        pass
    # Reverse-DNS app identifiers (com.acme.app) are mobile apps, not hosts.
    labels = asset.lower().split(".")
    if len(labels) >= 3 and labels[0] in _BUNDLE_PREFIXES:
        return "mobile"
    return "domain"


def heuristic_parse(text: str) -> dict[str, Any]:
    in_scope: list[dict[str, Any]] = []
    out_scope: list[dict[str, Any]] = []
    rules: list[str] = []
    seen: set[str] = set()
    section = "in"
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if _OUT_HEADER_RE.search(line) and len(line) < 80:
            section = "out"
        elif _IN_HEADER_RE.search(line) and len(line) < 60 and not _URL_RE.search(line):
            section = "in"
        found: list[str] = []
        for url in _URL_RE.findall(line):
            found.append(url.rstrip(".,;"))
        stripped = _URL_RE.sub(" ", line)
        for star, host in _HOST_RE.findall(stripped):
            candidate = f"{star}{host}".lower()
            if candidate in _NOT_HOSTS or candidate.endswith(_FILE_SUFFIXES):
                continue
            found.append(candidate)
        found.extend(_CIDR_RE.findall(stripped))
        if not found and _RULE_HINT_RE.search(line) and len(line) < 400:
            rules.append(line.lstrip("-*• ").strip())
        for asset in found:
            if asset in seen:
                continue
            seen.add(asset)
            line_says_out = bool(_OUT_HEADER_RE.search(line))
            if section == "out" or line_says_out:
                out_scope.append({"asset": asset, "note": None})
            else:
                in_scope.append({"asset": asset, "kind": _classify(asset), "note": None})
    return {
        "program_name": None,
        "in_scope": in_scope,
        "out_of_scope": out_scope,
        "rules": rules[:30],
        "focus": [],
    }


# -- normalization ---------------------------------------------------------------


def _wildcard_base(asset: str) -> str:
    return re.sub(r"^(https?://)?\*\.", "", asset.strip()).strip("/")


def _target_for(asset: str, kind: str) -> str:
    """The value passed to ``strix --target`` for an asset."""
    if kind == "wildcard":
        return _wildcard_base(asset)
    return asset.strip()


def normalize(data: dict[str, Any]) -> dict[str, Any]:
    in_scope = []
    seen: set[str] = set()
    for entry in data.get("in_scope") or []:
        if isinstance(entry, str):
            entry = {"asset": entry}
        if not isinstance(entry, dict):
            continue
        asset = str(entry.get("asset") or "").strip()
        if not asset or asset in seen or len(asset) > 2048:
            continue
        seen.add(asset)
        kind = str(entry.get("kind") or _classify(asset)).lower()
        if kind not in ASSET_KINDS:
            kind = "other"
        in_scope.append(
            {
                "asset": asset,
                "kind": kind,
                "note": (str(entry["note"]).strip() or None) if entry.get("note") else None,
                "target": _target_for(asset, kind),
                "scannable": kind in SCANNABLE_KINDS,
                "selected": kind in SCANNABLE_KINDS,
            }
        )
    out_scope = []
    for entry in data.get("out_of_scope") or []:
        if isinstance(entry, str):
            entry = {"asset": entry}
        if isinstance(entry, dict) and str(entry.get("asset") or "").strip():
            out_scope.append(
                {
                    "asset": str(entry["asset"]).strip(),
                    "note": (str(entry["note"]).strip() or None) if entry.get("note") else None,
                }
            )
    rules = [str(r).strip() for r in data.get("rules") or [] if str(r).strip()]
    focus = [str(r).strip() for r in data.get("focus") or [] if str(r).strip()]
    name = data.get("program_name")
    return {
        "program_name": str(name).strip() if isinstance(name, str) and name.strip() else None,
        "in_scope": in_scope,
        "out_of_scope": out_scope,
        "rules": rules,
        "focus": focus,
    }


def build_instructions(parsed: dict[str, Any]) -> str:
    """Scope-enforcing instructions for the scan, from a (possibly edited) parse."""
    lines: list[str] = []
    if parsed.get("program_name"):
        lines.append(f"Engagement: {parsed['program_name']} (bug bounty program).")
    lines.append(
        "STRICT SCOPE. Test only the in-scope assets below. Before touching any host, "
        "confirm it matches an in-scope entry and no out-of-scope entry. Out-of-scope "
        "always wins."
    )
    in_scope = parsed.get("in_scope") or []
    if in_scope:
        lines.append("\nIn scope:")
        for entry in in_scope:
            note = f"  ({entry['note']})" if entry.get("note") else ""
            lines.append(f"- {entry['asset']} [{entry.get('kind', 'asset')}]{note}")
        starting = [e["asset"] for e in in_scope if e.get("selected") and e.get("scannable")]
        if starting and len(starting) < len(in_scope):
            lines.append(
                "Scan targets provided as starting points: " + ", ".join(starting) + ". "
                "The other in-scope assets are still in scope if you reach them."
            )
        wildcards = [e["asset"] for e in in_scope if e.get("kind") == "wildcard"]
        if wildcards:
            lines.append(
                "Wildcard entries: enumerate subdomains of "
                + ", ".join(wildcards)
                + " (passive sources, DNS, certificate transparency) and test the live "
                "ones that are not excluded."
            )
    out = parsed.get("out_of_scope") or []
    if out:
        lines.append("\nOUT OF SCOPE (never send any request to these):")
        for entry in out:
            note = f"  ({entry['note']})" if entry.get("note") else ""
            lines.append(f"- {entry['asset']}{note}")
    rules = parsed.get("rules") or []
    if rules:
        lines.append("\nProgram rules:")
        lines.extend(f"- {rule}" for rule in rules)
    focus = parsed.get("focus") or []
    if focus:
        lines.append("\nProgram priorities:")
        lines.extend(f"- {item}" for item in focus)
    return "\n".join(lines)


def parse_scope(text: str) -> dict[str, Any]:
    """Parse ``text``; returns the normalized scope plus how it was produced."""
    text = text.strip()[:MAX_SCOPE_CHARS]
    method, warning = "llm", None
    try:
        raw = asyncio.run(_ask_model(text))
    except Exception as exc:  # noqa: BLE001 - any model failure falls back to regex
        logger.info("scope parse via model failed, using heuristics: %s", exc)
        raw = heuristic_parse(text)
        method = "heuristic"
        warning = (
            f"The model could not parse the scope ({str(exc)[:200]}). "
            "Extracted assets with pattern matching instead; review them carefully."
        )
    parsed = normalize(raw)
    parsed["method"] = method
    parsed["warning"] = warning
    parsed["instructions"] = build_instructions(parsed)
    return parsed


__all__ = ["build_instructions", "heuristic_parse", "normalize", "parse_scope"]
