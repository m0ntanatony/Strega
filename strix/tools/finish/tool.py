"""``finish_scan`` — root-agent termination + executive report persistence."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core import finish_gate
from strix.core.agents import coordinator_from_context


logger = logging.getLogger(__name__)


def _do_finish(
    *,
    parent_id: str | None,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
    unresolved_justification: str | None = None,
) -> dict[str, Any]:
    if parent_id is not None:
        return {
            "success": False,
            "error": (
                "This tool can only be used by the root/main agent. "
                "If you are a subagent, use agent_finish instead"
            ),
        }

    errors: list[str] = []
    if not executive_summary.strip():
        errors.append("Executive summary cannot be empty")
    if not methodology.strip():
        errors.append("Methodology cannot be empty")
    if not technical_analysis.strip():
        errors.append("Technical analysis cannot be empty")
    if not recommendations.strip():
        errors.append("Recommendations cannot be empty")
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; scan results not persisted")
            return {
                "success": True,
                "scan_completed": True,
                "message": "Scan completed (not persisted)",
                "warning": "Results could not be persisted - report state unavailable",
            }
        report_state.update_scan_final_fields(
            executive_summary=executive_summary.strip(),
            methodology=methodology.strip(),
            technical_analysis=technical_analysis.strip(),
            recommendations=recommendations.strip(),
            unresolved_justification=unresolved_justification,
        )
        vuln_count = len(report_state.vulnerability_reports)
        coverage_summary = _coverage_summary(agent_graph)
    except (ImportError, AttributeError) as e:
        logger.exception("finish_scan persistence failed")
        return {"success": False, "error": f"Failed to complete scan: {e!s}"}
    else:
        logger.info(
            "finish_scan: completed scan with %d vulnerability report(s)",
            vuln_count,
        )
        result: dict[str, Any] = {
            "success": True,
            "scan_completed": True,
            "message": "Scan completed successfully",
            "vulnerabilities_found": vuln_count,
        }
        result.update(coverage_summary)
        return result


def _open_work(agent_graph: dict[str, Any]) -> dict[str, Any]:
    """Work the ledger still calls open, as a refusal payload (empty when there is none).

    These are the two things the runtime can see the root agent leaving behind:
    surfaces an agent parked as ``needs_follow_up``, and risk classes an agent
    was equipped for but no row ever mentions. Both mean the report would
    publish unexamined ground as if it were clean.
    """
    from strix.report.coverage import agents_from_graph, skill_coverage_gaps
    from strix.tools.coverage import frontier
    from strix.tools.coverage.tools import get_coverage_entries

    entries = get_coverage_entries()
    unresolved = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    gaps = skill_coverage_gaps(entries, agents_from_graph(agent_graph))
    # The frontier is the part the agent does not author: cells seeded from the
    # scan's own targets and accounts. A scan that tested nothing as a given
    # identity has those cells sitting untested however tidy its ledger is.
    # Only seeded cells count here -- a cell that exists because an agent
    # recorded unpredicted ground is that agent's own row, and the ledger
    # rules above already speak for it.
    owed = frontier.open_cells(origin=frontier.SEEDED)
    if not unresolved and not gaps and not owed:
        return {}
    open_work: dict[str, Any] = {}
    if owed:
        open_work["untested_cells"] = [
            {
                "cell_id": c.get("cell_id", ""),
                "surface": c.get("surface", ""),
                "risk_area": c.get("risk_area", ""),
                "actor": c.get("actor", ""),
                "state": c.get("state", ""),
            }
            for c in owed[:40]
        ]
        open_work["untested_total"] = len(owed)
        never_touched = frontier.untested_actors()
        if never_touched:
            open_work["actors_never_tested"] = never_touched
    if unresolved:
        open_work["unresolved_surfaces"] = [
            {
                # The id update_coverage takes, so the row can be closed.
                "entry_id": e.get("entry_id", ""),
                "surface": e.get("surface", ""),
                "risk_area": e.get("risk_area", ""),
                "evidence": str(e.get("evidence", ""))[:300],
            }
            for e in unresolved
        ]
    if gaps:
        open_work["unexamined_risk_classes"] = [gap["detail"] for gap in gaps]
    return open_work


def _refuse_open_work(open_work: dict[str, Any]) -> dict[str, Any]:
    counts = []
    if open_work.get("untested_cells"):
        counts.append(f"{open_work.get('untested_total', 0)} frontier cell(s) still untested")
    if open_work.get("unresolved_surfaces"):
        counts.append(f"{len(open_work['unresolved_surfaces'])} surface(s) left needs_follow_up")
    if open_work.get("unexamined_risk_classes"):
        classes = len(open_work["unexamined_risk_classes"])
        counts.append(f"{classes} risk class(es) with no coverage row")
    return {
        "success": False,
        "scan_completed": False,
        "error": (
            "Not finished: " + ", ".join(counts) + ". This scan has open work on record, so "
            "finishing now would publish it as examined. Do ONE of these, then call "
            "finish_scan again:\n"
            "  (a) Dispatch a subagent for each item (create_agent) and let it close the row "
            "with update_coverage. This is the right move when the work is merely unfinished "
            "- an inventory you enumerated but never worked through (repositories, subdomains, "
            "buckets, endpoints, accounts) is unfinished work, not a blocker.\n"
            "  (b) If an item is genuinely blocked or out of scope, move it to its real "
            "outcome with update_coverage and say why in its evidence.\n"
            "  (c) If every remaining item is blocked and you have said so in its row, call "
            "finish_scan again with unresolved_justification set to the reason. The report "
            "will carry these as areas needing further review.\n\n"
            "Untested frontier cells are different, and unresolved_justification does NOT "
            "clear them. Each one is a (surface, risk area, actor) the scan was set up to "
            "cover: test it and record_coverage with that actor, or waive_coverage_cell "
            "with a reason, which is published. One paragraph cannot stand in for forty "
            "decisions. If whole actors appear under actors_never_tested, nothing was "
            "tested while holding those credentials at all -- that is usually the largest "
            "part of the attack surface, not a detail."
        ),
        **open_work,
    }


def _coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]:
    """Coverage counts, unresolved surfaces, and gaps the runtime can see.

    The gap list is derived from the agent graph rather than from the ledger,
    so it catches the failure the ledger cannot: a risk class an agent was
    equipped for and never accounted for. Surfacing it here — in the response
    to the call that ends the scan — is the last point at which the root agent
    can still dispatch work or record the class as unresolved instead of
    letting the report imply it was clean.
    """
    from strix.report.coverage import agents_from_graph, skill_coverage_gaps
    from strix.tools.coverage.tools import get_coverage_entries, outcome_counts

    entries = get_coverage_entries()
    if not entries:
        return {
            "coverage_recorded": 0,
            "coverage_warning": (
                "No coverage was recorded for this scan. The report cannot show which "
                "surfaces were reviewed and cleared — only what was found. Use "
                "record_coverage during testing so future scans can report negative space."
            ),
        }

    counts = outcome_counts()
    summary: dict[str, Any] = {
        "coverage_recorded": len(entries),
        "coverage_outcomes": counts,
    }
    unresolved = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    if unresolved:
        summary["coverage_warning"] = (
            f"{len(unresolved)} surface(s) closed as 'needs_follow_up' and remain "
            "unresolved. These should be represented in the report as areas requiring "
            "further review rather than omitted."
        )
        summary["unresolved_surfaces"] = [
            {"surface": e.get("surface", ""), "risk_area": e.get("risk_area", "")}
            for e in unresolved
        ]

    gaps = skill_coverage_gaps(entries, agents_from_graph(agent_graph))
    if gaps:
        summary["coverage_gaps"] = [gap["detail"] for gap in gaps]
        summary["coverage_gap_warning"] = (
            f"{len(gaps)} risk class(es) assigned to agents have no coverage entry and "
            "will be published as unexamined. Record them (or a needs_follow_up row) "
            "before the report goes out."
        )
    return summary


async def _held_by_goals() -> str | None:
    """The goal check's answer when the web server holds this run (see finish_gate)."""
    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            return None
        run_dir = report_state.get_run_dir()
    except (ImportError, OSError, AttributeError):  # no run to hold: finish as always
        logger.debug("finish gate: no run directory", exc_info=True)
        return None
    return await finish_gate.ask(run_dir)


# The goal check may hold this call (finish_gate.MAX_WAIT at most).
@function_tool(timeout=60 + finish_gate.MAX_WAIT)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    unresolved_justification: str | None = None,
) -> str:
    """Finalize the scan — persist the customer-facing report.

    **Root-agent only.** Subagents must call ``agent_finish`` from the
    multi-agent graph tools instead. Calling this finalizes everything:

    1. Verifies you are the root agent.
    2. Writes the four narrative sections to the scan record.
    3. Marks the scan completed and stops execution.

    **This is a terminal action, not a status probe.** Whatever you pass
    is persisted VERBATIM as the final, customer-facing report and then
    execution stops. There is no draft mode and no second chance: never
    submit placeholder, provisional, or "checking if done" text in any
    field, and never call ``finish_scan`` to poll whether subagents are
    done (use ``view_agent_graph`` / ``wait_for_agents`` for that).
    Call it exactly ONCE, only when every field holds genuine, finished
    assessment prose.

    **Pre-flight checklist (mandatory — do not skip):**

    1. **Call ``view_agent_graph`` first.** Inspect every entry in the
       summary. If ANY agent is in ``running`` / ``waiting`` state,
       you MUST NOT call ``finish_scan`` yet —
       wrap them up first via ``send_message_to_agent`` (ask them to
       finish), ``wait_for_agents`` (block until their report
       arrives), or ``stop_agent`` (graceful cancel). Only ``completed``
       / ``crashed`` / ``stopped`` agents are safe to leave behind.
       Calling ``finish_scan`` while children are alive orphans their
       work and produces an incomplete report.
    2. It's a good idea to call ``list_reports`` before finishing to
       review every finding filed in this scan (use ``get_report`` for
       full detail on any of them) so your ``executive_summary`` /
       ``technical_analysis`` are grounded in what was actually reported
       — don't invent or omit findings. All vulnerabilities you found are
       filed via ``create_vulnerability_report`` — or, for known-CVE
       dependency findings, ``create_dependency_report`` (un-reported
       findings are not tracked and not credited). A dependency CVE
       already filed via ``create_dependency_report`` counts as reported;
       it does NOT need re-filing here and does NOT block finishing.
    3. Don't double-report — one report per distinct vulnerability.
    4. **Attack-chaining gate.** Do NOT finish until you have genuinely
       considered chaining the confirmed findings into higher-impact,
       end-to-end attack paths and tested every plausibly-related
       combination. You may rule out combinations you can confidently
       call unrelated — note why instead of padding chains. Any
       validated chain must already be filed via
       ``create_vulnerability_report`` — a demonstrated end-to-end chain
       is a PoC-backed vulnerability, so it uses that tool even when one
       link is a dependency CVE (the standalone CVE stays in its own
       ``create_dependency_report``) — and surfaced prominently in
       ``executive_summary`` / ``technical_analysis``. Finding no real
       chain after a serious attempt is acceptable; skipping the
       chaining reasoning, or ignoring a plausibly-related combination,
       is not.
    5. **Coverage reconciliation — this call is REFUSED while work is
       open.** Call ``list_coverage(outcome="needs_follow_up")`` and
       check what was actually assessed against the surfaces you
       enumerated during reconnaissance. Every surface you dispatched
       work on should have an entry; anything still open should be a
       ``needs_follow_up`` row, not a silent omission. This tool refuses
       to finish while any such row stands, or while a risk class an
       agent carried a skill for has no row at all — so close them
       first, by dispatching a subagent to do the outstanding work
       (``create_agent``) and letting it move the row with
       ``update_coverage``. An inventory you enumerated but never worked
       through — public repositories, subdomains, buckets, endpoints,
       accounts — is unfinished work: dispatch it, do not justify it.
       ``unresolved_justification`` exists only for items that are
       genuinely blocked, and the reason is published with the report.

    **Final step before this call (mandatory): review the threat
    model.** Call ``get_threat_model`` for every target of the scan and
    read the body together with its amendments against what the scan
    actually established. People read the saved body after the scan and
    never see the amendments, so it must be the final, corrected
    account. If any amendment exists, or anything in the body is now
    wrong, incomplete, or still marked as inferred after it was
    confirmed or disproved, rewrite it and call ``save_threat_model``
    with the full corrected document, diagrams included. If the body is
    already accurate, leave it. Do this last, after every agent has
    stopped, so no later amendment is lost, and only then call
    ``finish_scan``.

    **Calling this multiple times overwrites the previous report.**
    Make the single call comprehensive.

    **Report output rules** (this content may be rendered into generated
    reports):

    - Never mention internal infrastructure: no local/absolute paths
      (``/workspace/...``), no agent names, no sandbox/orchestrator/
      tooling references, no system prompts, no model-internal errors.
      Never leak internal identifiers (proxy request IDs, internal
      vulnerability report IDs, or any system-generated IDs) into any
      field.
    - Tone: formal, third-person, objective, concise. This is a
      consultant deliverable, not an engineering log.
    - Each section has a specific role:

        - ``executive_summary`` — for non-technical leadership. Risk
          posture, business impact (data exposure / compliance /
          reputation), notable criticals, overarching remediation
          theme.
        - ``methodology`` — frameworks followed (OWASP WSTG, PTES,
          OSSTMM, NIST), engagement type (black/gray/white box), scope
          and constraints, categories of testing performed. **No**
          internal execution detail.
        - ``technical_analysis`` — consolidated findings overview with
          severity model and systemic root causes. Reference individual
          vuln reports for repro steps; don't duplicate raw evidence.
        - ``recommendations`` — prioritized actions grouped by urgency
          (Immediate / Short-term / Medium-term), each with concrete
          remediation steps. End with retest/validation guidance.

    - **Formatting — use markdown in every field.** These fields may be
      rendered into generated reports, so structure them clearly: use
      ``**bold**`` for labels/emphasis, ``inline code`` for
      identifiers/paths/parameters, bullet or numbered lists for
      enumerations, and fenced code blocks (```` ```language ````) for
      any code/payload excerpts. Never emit one flat wall of prose or
      leave code unformatted.
    - **Each field is a section body, not a document.** The report adds
      the section title ("Executive Summary", "Methodology", ...) itself,
      so do NOT start a field with a heading such as ``# Executive
      Summary`` — it would print twice. Sub-headings (``##``) inside a
      field are fine.
    - If **zero** vulnerabilities were found, say so plainly and
      characterize the posture positively; ``technical_analysis`` should
      summarize the areas tested and confirm no issues, and
      ``recommendations`` should focus on general hardening.

    Example (abbreviated — mirror this structure, not the wording)::

        executive_summary:
            An external assessment of the **Acme Customer Portal**
            identified multiple weaknesses that could lead to
            unauthorized access to customer data.

            **Overall risk posture:** Elevated.

            **Key findings**
            - Confirmed SSRF in a URL-preview feature reaching internal
              network ranges.
            - Broken tenant isolation enabling cross-tenant data access.

            **Business impact**
            - Potential exposure of customer records across tenants.

        methodology:
            Conducted per the **OWASP WSTG**.

            **Engagement type:** Gray-box external test.
            **Scope:** `https://app.acme.example`, `.../api/v1/`.

            **Activities:** recon, authn/session review, authorization
            and tenant-isolation testing, input/SSRF testing.

        technical_analysis:
            **Severity model** reflects exploitability x impact.

            1. **SSRF in URL preview** (Critical) — insufficient
               destination validation; reaches link-local addresses.
            2. **Broken tenant isolation** (High) — object identifiers
               accepted without ownership checks.

            **Systemic themes:** authorization enforced inconsistently;
            no deny-by-default egress policy.

        recommendations:
            **Immediate**
            1. Remediate SSRF: enforce a destination allowlist,
               deny-by-default, re-validate on every redirect hop.

            **Short-term**
            2. Centralize authorization with deny-by-default middleware.

            **Retest & validation:** re-test immediate items to confirm
            SSRF and tenant-isolation controls hold.

    Args:
        executive_summary: Business-level summary for leadership.
        methodology: Frameworks, scope, and approach.
        technical_analysis: Consolidated findings + systemic themes.
        recommendations: Prioritized, actionable remediation.
        unresolved_justification: Only when this call was refused for open
            work and every remaining item is genuinely blocked: why none of
            them can be closed. Leave it out otherwise - it is not a way to
            skip work you simply have not done yet.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    if coordinator is not None and parent_id is None and me is not None:
        active_agents = await coordinator.active_agents_except(me)
        if active_agents and coordinator.reserve_stopped:
            active_agents = []
    else:
        active_agents = []

    if active_agents:
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": (
                    "Cannot finish scan while child agents are still active. "
                    "Wait for completion, send them finish instructions, or stop them first"
                ),
                "active_agents": active_agents,
            },
            ensure_ascii=False,
            default=str,
        )

    graph = await coordinator.snapshot() if coordinator is not None else {}
    open_work = await asyncio.to_thread(_open_work, graph)
    justified = bool(str(unresolved_justification or "").strip())
    # A justification can speak for the agent's own ledger: those rows are its
    # account of its own work, and a blocked item is a judgement. It cannot
    # speak for the frontier. Those cells were seeded from the scan's targets
    # and accounts, each is one concrete (surface, risk area, actor), and
    # waiving one is a decision with a reason attached. Letting a paragraph
    # clear forty of them is how a scan ends up reporting ground it never
    # reached as clean.
    if open_work and (open_work.get("untested_cells") or not justified):
        if justified:
            open_work = {k: v for k, v in open_work.items() if k.startswith(("untested", "actors"))}
        logger.info("finish_scan refused: open work on record (%s)", sorted(open_work))
        return json.dumps(_refuse_open_work(open_work), ensure_ascii=False, default=str)

    if parent_id is None:
        # The operator's goals are checked before anything is written: with one
        # still open the scan carries on, in this process, with what is missing.
        not_yet = await _held_by_goals()
        if not_yet:
            logger.info("finish_scan held: the operator's goals are still open")
            return json.dumps(
                {"success": False, "scan_completed": False, "error": not_yet},
                ensure_ascii=False,
            )

    result = await asyncio.to_thread(
        _do_finish,
        parent_id=parent_id,
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
        agent_graph=graph,
        unresolved_justification=unresolved_justification,
    )
    if (
        result.get("success")
        and result.get("scan_completed")
        and coordinator is not None
        and isinstance(me, str)
    ):
        await coordinator.set_status(me, "completed")
    return json.dumps(result, ensure_ascii=False, default=str)
