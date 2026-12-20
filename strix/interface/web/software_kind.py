"""What kind of software a target is, so a hunt knows what to attack.

Every hunt the lab runs today assumes the target is a service: something that
is deployed and answers on a port. Most of the software in the CVE mirror is
not. A library is linked or imported by other code, and a local binary is run
on a host -- often setuid -- so neither can be deployed and pointed at. Those
two need a bench (both builds plus a program that really uses them) instead of
a deployment, and the hunt has to know which before it starts.

Deciding is cheap for almost every advisory: the OSV ecosystem says whether a
package is something other code imports or something a distribution installs,
and the privilege CWEs mark a local binary. Only what those leave open costs a
model question, which is asked once and answered in one word, the same shape as
the vendor lookup's fast path.

Nothing here raises and nothing here reaches the network. An advisory with no
ecosystem, no CWE and no model to ask still gets an answer, and that answer is
``service`` -- the behaviour the lab has always had -- because guessing
``library`` for a web application would send the hunt off to build a bench for
something that wants deploying.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


logger = logging.getLogger(__name__)

#: A deployable application (today's behaviour, and the default); code other
#: software links or imports; a binary run on a host.
SERVICE, LIBRARY, LOCAL = "service", "library", "local"
KINDS: tuple[str, str, str] = (SERVICE, LIBRARY, LOCAL)

#: OSV ecosystems that publish code for other code to import.
_LIBRARY_ECOSYSTEMS = frozenset(
    {"npm", "pypi", "go", "maven", "crates.io", "rubygems", "nuget", "packagist"}
)
#: OSV ecosystems that publish a distribution's own built packages. Their
#: versions carry distro patches, and what they install is binaries on a host.
_LOCAL_ECOSYSTEMS = frozenset({"debian", "ubuntu", "alpine", "red hat"})
#: Weaknesses that only exist where one program runs with more privilege than
#: its caller: unnecessary privileges, privilege management and dropping, and
#: the two search-path classes that a setuid binary is hijacked through.
_PRIVILEGE_CWES = frozenset({"CWE-250", "CWE-269", "CWE-271", "CWE-426", "CWE-427"})
#: Autotools at the top level says a C project built for linking.
_AUTOTOOLS = frozenset({"configure.ac", "makefile.am"})
#: A repository that ships a compose file deploys; whatever else it also is,
#: the lab can run it, so autotools must not outvote it.
_COMPOSE = frozenset({"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"})

_SYSTEM = (
    "You classify software for a security research lab. "
    "Answer with exactly one word and nothing else."
)
#: Enough of a repository to recognise it, without paying for a long prompt.
_FILES_SHOWN = 60


def _ecosystems(advisory: dict[str, Any] | None) -> set[str]:
    """The ecosystems of an advisory's packages, as OSV spells them.

    OSV qualifies a distribution's ecosystem with its release
    (``Alpine:v3.17``, ``Red Hat:rhel_aus:8.2``), so only the part before the
    first colon identifies it.
    """
    found: set[str] = set()
    for package in (advisory or {}).get("packages") or []:
        if not isinstance(package, dict):
            continue
        name = str(package.get("ecosystem") or "").split(":")[0].strip().lower()
        if name:
            found.add(name)
    return found


def _cwes(advisory: dict[str, Any] | None) -> set[str]:
    return {str(cwe).strip().upper() for cwe in (advisory or {}).get("cwes") or []}


def _top_level(files: Sequence[str]) -> set[str]:
    return {str(name).strip().lower() for name in files}


def guess(
    advisory: dict[str, Any] | None, files: Sequence[str] = (), *, deployed: bool = False
) -> str | None:
    """The kind from local signals alone, or ``None`` when they do not decide.

    Checked in order of how much each signal is worth: a working deployment
    settles it outright, then the ecosystem, then the weakness, then the shape
    of the repository.
    """
    if deployed:
        return SERVICE
    ecosystems = _ecosystems(advisory)
    if ecosystems & _LIBRARY_ECOSYSTEMS:
        return LIBRARY
    if ecosystems & _LOCAL_ECOSYSTEMS or _cwes(advisory) & _PRIVILEGE_CWES:
        return LOCAL
    top = _top_level(files)
    if top & _AUTOTOOLS and not top & _COMPOSE:
        return LIBRARY
    return None


def _question(advisory: dict[str, Any] | None, files: Sequence[str]) -> str:
    advisory = advisory or {}
    summary = str(advisory.get("summary") or advisory.get("details") or "").strip()[:800]
    packages = ", ".join(
        str(package.get("name") or "")
        for package in advisory.get("packages") or []
        if isinstance(package, dict) and package.get("name")
    )
    shown = [str(name) for name in list(files)[:_FILES_SHOWN]]
    return "\n".join(
        [
            "Which of these three is this software?",
            "",
            "service - a deployable application that answers on a port.",
            "library - code that other programs link or import.",
            "local - a binary run on a host, often setuid or a daemon.",
            "",
            f"Advisory: {advisory.get('id') or 'unknown'}",
            f"Summary: {summary or 'none given'}",
            f"Packages: {packages or 'none named'}",
            f"Top-level files: {', '.join(shown) or 'unknown'}",
            "",
            "Reply with one word: service, library or local.",
        ]
    )


def classify(
    advisory: dict[str, Any] | None,
    files: Sequence[str] = (),
    *,
    deployed: bool = False,
    ask: Callable[[str, str], str] | None = None,
) -> str:
    """The kind, deciding locally where possible and asking the model once if not.

    ``ask`` is the model, as the vendor lookup takes it; with none configured,
    or with an answer that is not one of :data:`KINDS`, the target is a service.
    """
    decided = guess(advisory, files, deployed=deployed)
    if decided is not None:
        return decided
    if ask is None:
        return SERVICE
    try:
        answer = ask(_SYSTEM, _question(advisory, files)).strip()
    except Exception as exc:  # noqa: BLE001 - no model, or a model that failed
        logger.info("software kind: the model could not say: %s", exc)
        return SERVICE
    if answer not in KINDS:
        logger.info("software kind: unusable answer %r, treating it as a service", answer[:40])
        return SERVICE
    return answer


def clean(raw: Any) -> str:
    """A stored or posted value as one of :data:`KINDS`; anything else is a service."""
    value = str(raw or "").strip().lower()
    return value if value in KINDS else SERVICE


__all__ = ["KINDS", "LIBRARY", "LOCAL", "SERVICE", "classify", "clean", "guess"]
