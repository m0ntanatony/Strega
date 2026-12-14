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

- Run the source-aware SAST baseline (opengrep, ast-grep, secrets, dependency
  scan) and keep the outputs. Treat results as leads, not findings.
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
  tenants) through the app itself.
- Reproduce each candidate end to end against the lab URL. Keep exact
  requests and responses. For blind bugs, use a listener inside your sandbox.
- If the instance cannot exercise the path (feature disabled by default),
  enable it through the app's own configuration and say so in the report.

## 5. Avoid known issues

Before reporting, check the project's published advisories (GitHub Security
Advisories, OSV), SECURITY.md, changelog and recent commits for the same bug.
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
- No theoretical findings: an unproven lead goes in your notes.
