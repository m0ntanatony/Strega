"""The bench skill tells an agent how to build a bench it can actually attack."""

from __future__ import annotations

from pathlib import Path

from strix.skills import load_skills


_REPO = Path(__file__).resolve().parent.parent
BENCH = (_REPO / "strix/skills/research/bench.md").read_text(encoding="utf-8")


def test_the_skill_is_loadable_and_named_bench() -> None:
    assert BENCH.startswith("---\nname: bench\n")
    assert "description:" in BENCH.split("---")[1]
    assert "bench" in load_skills(["research/bench"])


def test_the_bench_is_a_script_not_sandbox_state() -> None:
    assert "bench/build.sh" in BENCH
    assert "idempotent" in BENCH.lower()
    assert "/opt/bench/vuln" in BENCH
    assert "/opt/bench/fixed" in BENCH


def test_rebuilding_twice_is_required_to_work() -> None:  # Review Focus 3
    assert "from nothing" in BENCH.lower() or "from scratch" in BENCH.lower()


def test_the_privilege_proof_is_sound() -> None:
    assert "victim" in BENCH
    assert "passwordless sudo" in BENCH, "it must say why your own shell proves nothing"
    assert "strix-proof-" in BENCH
    for required_phrase in ("never from your own shell",):
        assert required_phrase in BENCH


def test_the_consumer_app_uses_the_public_api() -> None:
    assert "public API" in BENCH
    assert "two ports" in BENCH


def test_hardening_is_not_turned_off() -> None:
    assert "ASLR" in BENCH


def test_a_crash_is_partial_not_finished() -> None:
    assert "partial" in BENCH
    assert "does not close the goal" in BENCH


def test_the_chroot_limit_is_stated() -> None:
    assert "no /proc" in BENCH or "has no `/proc`" in BENCH
