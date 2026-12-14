---
name: zero_day
description: 0-day research on an open-source project in a lab - attack-surface map from source, sink-first review, static triage, and proof on a private running instance
---

# 0-Day Research on Open-Source Software

You have the project's source at a known commit and, usually, a private running
instance of that exact version. Unknown vulnerabilities in mature projects are
rarely in the obvious places, so be systematic: map, rank, review from the
sinks back, prove on the instance.

Nothing outside the lab is in scope: test only the lab URLs and the checkout.

## 1. Map the attack surface from the source

Build a short inventory in your notes before testing:

- **Entry points**: HTTP routes and their auth requirements (find the router
  and middleware registration), API versions, GraphQL schema, websocket
  handlers, file upload endpoints, webhook receivers, import/export, CLI or
  background jobs fed by user data, plugin/extension loading.
- **Unauthenticated surface first**: login, registration, password reset,
  OAuth/SSO callbacks, public share links, health/debug endpoints, static file
  serving.
- **Trust boundaries**: tenant/org separation, roles, object ownership checks,
  what admins can do that users cannot.
- **Dangerous sinks**: shell/exec, template rendering, deserializers (pickle,
  YAML, Java/PHP/.NET serialization), XML parsers, archive extraction, file
  path joins, outbound HTTP fetchers (SSRF), raw SQL/ORM raw fragments,
  regexes on user input (ReDoS), `eval`-like dynamic code, redirects.

## 2. Static triage

- The lab usually ran the static pass for you before the run started:
  `.strix-lab/static-baseline.json` in the checkout holds the opengrep and
  gitleaks output, and the instruction lists the rules that fired. Read that
  instead of running those tools again. If it is missing, run the
  source-aware SAST baseline yourself and keep the outputs.
- Treat every rule hit as a lead, not a finding.
- For dependencies, a known CVE only matters if the vulnerable function is
  reachable from this project's code with attacker input; check before you
  spend time on it.

## 3. Review backwards from each sink

For each dangerous sink:

1. Find every caller (`rg`, `sg`, language server-style tracing by hand).
2. Follow the data back to an entry point. Note each transformation and check
   on the way.
3. Ask: can an attacker control the value, at which privilege level, and is
   every path checked? Missing checks on *one* of several paths are the
   classic 0-day.

Also review authorization logic directly: object lookups by ID without an
ownership check (IDOR), role checks done in the UI only, mass assignment of
privileged fields, state machines that can be driven out of order.

## 4. Prove it on the instance

- Create the accounts you need (an attacker and a victim, different roles or
  tenants) through the app itself -- unless the instruction lists test
  accounts the operator already set up, in which case use those. Record any
  account you create in the report, so the next run can reuse it.
- Reproduce each candidate end to end against the lab URL. Keep exact
  requests and responses.
- **Blind bugs**: the lab runs an out-of-band listener on the same network,
  named in your instruction (`oob.<project>.lab`). Point the payload at
  `http://oob.<project>.lab/<your-token>` and read your own callbacks back
  from `http://oob.<project>.lab:9001/`. Nothing else on this network reaches
  the internet, so a hit with your token in it can only have come from the
  target: quote the line. DNS callbacks are recorded too when the operator
  has pointed the app's resolver there.
- If the instance cannot exercise the path (feature disabled by default),
  enable it through the app's own configuration and say so in the report.

## 5. Avoid known issues

Your instruction lists the advisories this project has already published, and
what earlier hunts in this lab already reviewed and reported. Read both before
you write anything up: re-reporting a fixed CVE, or a finding this lab has
already filed, makes the run worthless. Beyond that list, check SECURITY.md,
the changelog and recent commits for the same bug.
A bug that is already fixed upstream after this commit is a 1-day, not a
0-day: say so.

## Reporting

- Root cause with file and function, affected entry point, required privileges,
  exact PoC requests, evidence, and impact.
- Ship the exploit, not just the requests: one script per finding, taking the
  target as an argument, with a real command line, timeouts, documented exit
  codes and nothing of the lab left in it, plus the versions it covers and the
  conditions it needs. It is meant to be run on an engagement by someone who
  was not here. A marker payload, never damage.
- Version tested (the commit in the lab), and whether the default
  configuration is affected.
- A minimal fix at the right enforcement point.
- No theoretical findings: an unproven lead goes in your notes -- and in a
  coverage entry with outcome `needs_follow_up`, which is how the next hunt in
  this lab knows to pick it up.
- Record coverage as you go, for every surface you assess, including the ones
  where you find nothing. That ledger is what tells the operator (and the next
  run) what was actually looked at; a run with findings and no coverage cannot
  be told from a lucky one.

## Another run may be checking your work

When a hunt reports findings, the lab starts a separate run that re-runs each
exploit against the same instance before it is torn down. Write the exploit so
that this works: exact command, no state left behind from your session, no
hard-coded token that only exists in your context. An exploit that only ran
once, in your hands, does not survive that check.
