---
name: one_day
description: 1-day research from a security fix - root cause from the patch, reproduce on the vulnerable version, attack the fix, and hunt variants of the same root cause
---

# 1-Day Research: From a Fix to New Bugs

A security fix is a map. It shows where the developers believed the bug was and
what they believed the bug was. Both beliefs are often incomplete. Your job is
to reproduce the known bug, then find where the fix and the developers' model
of it fall short: a **bypass** of the fix or a **variant** of the root cause.
Those are new vulnerabilities in the patched version.

You are working in a lab. The project's versions run privately for you; the
instruction lists each version's source checkout and URL. Nothing else is in
scope.

## 1. Read the patch before anything else

- List every hunk and classify it: the actual fix, a refactor that came with
  it, tests, docs. Tests added with the fix often encode the exact exploit
  input; read them first.
- Write down, in one sentence each:
  - **Root cause**: which input reaches which sink, and through what missing or
    wrong check.
  - **Invariant**: the property the fix restores ("paths are resolved and
    checked to stay under the upload root before opening").
  - **Enforcement point**: where the fix enforces it (one function, one
    middleware, one parser) and which callers that covers.
- Note what the fix does *not* touch: sibling handlers, other HTTP methods,
  alternate routes to the same function, older API versions, CLI or job entry
  points, import/export paths.

## 2. Reproduce on the vulnerable version

- Derive the exploit from the root cause and the added tests, not from
  guesswork. Start from the smallest request that reaches the sink.
- Confirm impact with evidence you can show: a file read, a callback to a
  listener you control inside the sandbox, a changed record seen from another
  account, a command's output. Keep the exact request(s): this is your PoC.
- If setup is needed (accounts, tokens, seed data), script it so it can be
  replayed against the patched instance unchanged.

## 3. Replay against the patched version

- Run the identical PoC. Expected: blocked. Record the response that shows how
  it is blocked (error, sanitized output, 403). The *shape* of the rejection
  tells you which check fired.
- If it still works, the fix is ineffective in this deployment: that is a
  finding. Confirm it twice and capture both responses.

## 4. Attack the fix

Work through the gap list from step 1. For each idea, write the hypothesis,
send the request, keep the evidence.

- **Encoding and parsing differentials**: double/overlong URL encoding, mixed
  case, Unicode normalization (NFC/NFKC, fullwidth), backslashes vs slashes,
  null bytes, trailing dots/spaces, alternate JSON/XML/multipart encodings,
  parameter pollution, the check and the sink parsing the value differently.
- **Coverage gaps**: other routes or methods that reach the same sink, batch
  or bulk endpoints, GraphQL/RPC variants, websocket handlers, background jobs,
  importers, webhooks, admin or legacy API versions.
- **Order of operations**: check-then-use races (TOCTOU), validation before a
  later decode or normalization, checks on one field while the sink reads
  another.
- **Incomplete deny lists**: the fix blocks specific characters, schemes,
  hosts or functions; find the ones it forgot (e.g. `file:` blocked but not
  `jar:` or `netdoc:`; `127.0.0.1` blocked but not `[::]`, `0`, decimal IPs,
  DNS rebinding).
- **Configuration-dependent paths**: optional features, non-default settings
  or plugins that route around the new check. Only claim what you can enable
  in the lab instance and state the setting.

## 5. Variant analysis

- Turn the root cause into a search: the sink function, the dangerous call
  pattern, the missing-check shape. Use `rg`, `sg` (ast-grep) and opengrep on
  the **patched** checkout.
- Triage every hit: is attacker input reachable, is there an equivalent check?
  Rank by reachability without authentication, then by impact.
- Prove the strongest candidates on the patched instance with the same rigor
  as step 2.

## Reporting

- One finding per distinct bypass or variant. For each, state clearly:
  **works on PATCHED** (new vulnerability) or **only on VULNERABLE** (the
  known bug reproduced).
- Include the exact requests, the evidence, the commit you tested and the
  root cause in the code (file and function).
- Ship the exploit, not just the requests: one script per finding, taking the
  target as an argument, with a real command line, timeouts, documented exit
  codes and nothing of the lab left in it, plus the versions it covers and the
  conditions it needs. It is meant to be run on an engagement by someone who
  was not here. A marker payload, never damage.
- Suggest the smallest fix that restores the invariant at the right
  enforcement point, not a patch for your one payload.
- Do not report the original 1-day as a new finding. Do not report theoretical
  bypasses: an untested idea goes in your notes, not in a report.
