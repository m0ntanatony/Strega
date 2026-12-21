"""Steering a headless scan must redirect it, never end it.

A human attached through the web control channel steers by messaging an agent.
That message interrupts the agent's turn so it lands now rather than after the
current work, which leaves the turn cancelled and its result empty. An empty
result from the root is also what a text-only turn looks like, so the driver
has to be told the difference: ``take_user_redirect`` is how it learns that the
turn was cut short by a human and the agent should be run again.

The root is usually parked in ``wait_for_agents`` when the operator types, and
that tool consumes whatever arrives and marks itself running again. So by the
time the cancelled turn unwinds, the message that justified the interrupt can
already be gone from the mailbox.
"""

from __future__ import annotations

from typing import Any

import pytest

from strix.core.agents import AgentCoordinator


class _Stream:
    """Just enough of a run stream to record a cancel."""

    def __init__(self) -> None:
        self.cancels: list[str] = []

    async def stream_events(self) -> Any:
        return
        yield

    def cancel(self, mode: str = "immediate") -> None:
        self.cancels.append(mode)


async def _steerable_root() -> tuple[AgentCoordinator, _Stream]:
    """A headless scan with a human attached, root parked on its sub-agents."""
    coordinator = AgentCoordinator()
    coordinator.steerable = True
    await coordinator.register("root", "strix", parent_id=None)
    await coordinator.register("child", "recon", parent_id="root")
    stream = _Stream()
    await coordinator.attach_runtime(
        "root", session=None, interrupt_on_message=False, resumable=False
    )
    runtime = coordinator.runtimes["root"]
    runtime.stream = stream
    await coordinator.set_status("root", "waiting")
    return coordinator, stream


@pytest.mark.asyncio
async def test_a_steer_interrupts_the_turn() -> None:
    coordinator, stream = await _steerable_root()
    await coordinator.send("root", {"from": "user", "content": "chase the captcha lead"})
    assert stream.cancels == ["immediate"]


@pytest.mark.asyncio
async def test_a_steer_survives_the_tool_that_eats_it() -> None:
    """The regression: wait_for_agents drains the mailbox before the driver looks.

    Without this, the cancelled turn reaches the runner as an ordinary empty
    result, the scan is declared finished without ``finish_scan``, the sandbox
    is torn down, and the web layer resumes it half a minute later -- round
    after round, losing everything the agents had in /workspace each time.
    """
    coordinator, _ = await _steerable_root()
    await coordinator.send("root", {"from": "user", "content": "chase the captcha lead"})

    # Exactly what strix/tools/agents_graph/tools.py does the instant a message
    # arrives while the root is parked.
    pending, _items = await coordinator.consume_pending("root", include_items=True)
    assert pending == 1
    await coordinator.mark_running("root")

    assert await coordinator.take_user_redirect("root") is True


@pytest.mark.asyncio
async def test_one_steer_is_one_redirect() -> None:
    """The driver loops while this holds, so it must not hold forever."""
    coordinator, _ = await _steerable_root()
    await coordinator.send("root", {"from": "user", "content": "chase the captcha lead"})
    await coordinator.consume_pending("root", include_items=True)
    await coordinator.mark_running("root")

    assert await coordinator.take_user_redirect("root") is True
    assert await coordinator.take_user_redirect("root") is False


@pytest.mark.asyncio
async def test_an_unread_steer_still_counts() -> None:
    """The mailbox route still works when no tool got there first."""
    coordinator, _ = await _steerable_root()
    await coordinator.send("root", {"from": "user", "content": "chase the captcha lead"})
    assert await coordinator.take_user_redirect("root") is True


@pytest.mark.asyncio
async def test_an_agent_nobody_steered_is_not_redirected() -> None:
    """A sub-agent reporting back must not look like a human steering."""
    coordinator, _ = await _steerable_root()
    await coordinator.send("root", {"from": "child", "content": "found an admin host"})
    await coordinator.consume_pending("root", include_items=True)
    await coordinator.mark_running("root")

    assert await coordinator.take_user_redirect("root") is False
