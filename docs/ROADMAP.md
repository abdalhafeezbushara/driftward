# Driftward roadmap: basic → advanced

A structured plan to move Driftward from a solid egress-firewall + signed-logger
(v0.1) to an advanced behavioral-security platform for AI agents. Each phase
lists its goal, deliverables, how it is tested, and known constraints.

**Status: the v0.2 security core is shipped and covered by a comprehensive test suite.** Phases
1, 3, and the macOS portion of 4 are implemented; phases 2, 5, 6, and 7 have
useful shipped slices plus the explicitly listed work below. See
[FEATURES.md](FEATURES.md) for the prioritized backlog.

## Guiding constraints (honesty first)

- **Standard library only** in the core. Optional observability helpers may
  degrade clearly; a missing enforcement backend fails closed unless the user
  explicitly requests record-only fallback.
- **Never claim more than is tested.** A feature that can't be live-tested in a
  given environment ships behind an explicit flag and says so.
- **Two hard external prerequisites** discovered during build, documented so we
  don't pretend around them:
  - *Comprehensive filesystem/process recording* on macOS needs either
    `eslogger` (which requires the **terminal to have Full Disk Access** granted
    in System Settings — a one-time manual GUI step, not grantable from code) or
    a code-signed helper with the `com.apple.developer.endpoint-security.client`
    entitlement (Apple-gated). The recorder is built and unit-tested against
    captured/synthetic event data; the live capture path is thin and documented.
  - *Linux enforcement* uses `bubblewrap` (unprivileged user namespaces); where
    those are disabled by a hardened distro, enforced runs refuse to start.

## Phase 1 — Behavioral integrity  ✅ shipped

**Goal:** make Driftward *understand* behavior, not just record it.
- Versioned behavior manifests normalize network, process, filesystem, IPC,
  and credential capabilities into portable, deterministic evidence.
- Explicit Ed25519-signed approved baselines, scoped by subject + workspace.
  Observed history never becomes approval automatically.
- Explainable drift with severity, runtime/policy identity changes, baseline
  signature verification, and anti-poisoning replacement via explicit `--force`.
- Egress reputation: classify each host (known-provider / developer-infra /
  unrecognized / suspicious-pattern) and score a session's risk.
**Tested:** pure logic, unit tests over synthetic sessions.

## Phase 2 — Enforcement depth  ◐ partially shipped

**Goal:** tighter, more expressive policies.
- Strict filesystem mode: allow-listed writes (deny-all-writes then re-allow the
  project tree) instead of only denying secrets.
- Per-agent process and credential scoping is shipped.
- Per-MCP-server sub-policies are shipped for local stdio servers: an
  authenticated parent broker launches each exact pre-registered definition as
  a strict, signed principal. Remote (`url`) servers are shipped too — a
  sandboxed stdio↔HTTP bridge, egress-locked to the declared host, for both
  Streamable HTTP and legacy SSE transports.
**Tested:** live `sandbox-exec` runs assert denied/allowed outcomes.

## Phase 3 — Live approvals (human-in-the-loop)  ✅ logic testable now

**Goal:** interactive containment.
- Decision engine: on unlisted egress, decide allow-once / allow-always / deny,
  via a pluggable "decider" (TTY prompt, or auto-policy).
- Policy learning: an approved host is appended to the effective allow-list.
**Tested:** decider is injectable; unit tests drive it without a TTY.

## Phase 4 — Comprehensive recorder (eslogger)  ⚙ build + synthetic test

**Goal:** record every file open, process exec, and socket — the true flight
recorder. Correlate ES events to the sandboxed child by pid subtree.
- `driftward run --deep` streams `sudo eslogger --format json exec fork open ...`,
  filters to the child's process subtree, and records into the same signed log.
**Tested:** event parser + pid-correlation unit-tested against captured/synthetic
eslogger JSONL. **Live path requires Full Disk Access on the terminal** (doc'd).

## Phase 5 — Linux backend  ◐ filesystem shipped; hard egress pending

**Goal:** cross-platform enforcement via `bubblewrap`. Filesystem/read
confinement is generated and CI-tested; proxy environment wiring is shipped.
**Pending:** network-namespace pinning so non-proxy-aware Linux clients cannot
bypass recording. Missing bwrap fails closed by default.

## Phase 6 — Security console  ◐ behavior workspace shipped

**Goal:** surface the new depth.
- Shipped: runtime posture, capability detection, searchable/filterable
  sessions, risk/status/backend signals, file/process/network evidence, signed
  timeline, approved-drift inbox, baseline coverage/signature view, per-session
  behavior diffs, and JSON export.
- **Pending:** interactive approval with CSRF-safe local mutations, side-by-side
  raw session diff, and SSE streaming (the current UI polls locally).
**Tested:** session summary/API contracts plus live browser validation.

## Phase 7 — Distribution & trust  ◐ partially shipped

**Goal:** make it a platform.
- Shipped: GitHub Action and risk/blocked-egress/behavior-drift CI gate,
  portable signed behavior baseline JSON, and the **signed community registry**
  (`driftward registry`) — publish/trust/verify/install of reviewed, Ed25519-signed
  baselines and policies, deny-by-default trust.
- **Pending:** a curated public registry (independently-published maintainer key
  + version-pinned entries), signed export command, and team policy
  inheritance/composition.

## Continuous

Hardening (raw-IP egress, proxy edge cases, large logs), adversarial review by a
security agent after each phase, tests, and docs kept in lockstep with claims.

## 0.3 hook surface  ✅ shipped in 0.3.0a1 (first PyPI release)

**Goal:** let a separate authority layer decide *which* MCP requests a confined
server may make, without teaching Driftward anything about tokens or policy.
Driftward owns the bytes and the processes; the hook owns the decision.
- `driftward/mcp_stdio.py`: every JSON-RPC line between agent and wrapped server
  is parsed in the trusted parent, recorded by hash (never argument values),
  offered to one `rpc_hook(RpcContext) -> RpcVerdict`
  (`forward | rewrite | reply | drop | terminate`) and only then forwarded. A
  hook that raises fails closed (`-32012`, `EVALUATION_ERROR`); unparseable
  bytes are dropped, never relayed. The hook's record lands in the sealed log
  as `authz.decision`.
- `driftward/mcp_broker.py`: a `launch_hook` gates every wrapped-server launch,
  and `hook_spec` in the grant tells `_serve` which rpc hook to install, with
  the launch verdict's `binding` and the presented `chain_sha256` alongside.
- `Policy.extensions` (hashed into `policy_sha256`) gives extension owners a
  signed home in the project policy; `policy.compiled.profile_sha256` measures
  the sandbox profile actually applied.
- The broker's `delegate` op starts a registered agent (`AgentDefinition`, `runner.run(agent_defs=)`) as its own session under the caller's configured policy, with MCP registrations carried by value (`mcp_snapshot`); a `delegate_hook` decides before anything is spawned, and `driftward/api.py` is the pinned import surface.
- A session with a hook also protects the trusted parent itself: the code the
  parent and its `_serve` children load is write-denied to the sandbox and the
  names leading to it and to `$DRIFTWARD_HOME` are pinned
  (`driftward/codepath.py`), `_serve` refuses a hook from anywhere else, and
  the process-isolation block is measured before the child starts
  (`seatbelt.task_port_problem`). What remains outside that (shared
  libraries, start-up files; hence `strict_fs`) is LIMITATIONS item 14.
- With no hook configured, runner, broker, grants and logs are byte-for-byte
  unchanged; runtime stays stdlib-only.
**Consumer:** Signetward (separate package, `dependencies = ["driftward>=0.3.0a1,<0.4"]`)
builds the delegated-authority layer on this surface. Driftward's own backlog
on it: pinning paginated `tools/list` results (today only the first page is
hashed; LIMITATIONS item 16), a per-server allow for server-originated
requests, and SHA-pinned actions in the publish workflow.
**Next hook contract (`HOOK_VERSION` 3, for the authority layer's approvals
milestone):** a `hold` verdict. The pump keeps the *received line* of a
request the hook routed to a human, keyed by the verdict's `decision_id`,
writes nothing toward the server, and later, on the trusted parent's say-so
(the approvals mailbox, never the hook and never the agent), either writes
exactly those bytes (release) or the hook's denial (expiry, refusal). That
keeps the bytes invariant for an approved call: what goes to the server is
what was decided on, never a re-serialisation. The hook is not handed the
raw bytes, because it cannot write them, a batch element has none of its
own, and a hold that lives in the hook would outlive the context. Decided
now, so that the authority layer's frozen-call digest can be designed
against it; built with its consumer, because a verdict nobody issues is a
pump path nobody tests. Until then `HOOK_VERSION` stays 2 and every shape of
`RpcContext`, `RpcSession` and `RpcVerdict` is unchanged.
**Tested:** byte-exact framing, batch and oversize-line handling, fail-closed
hook paths, broker hook wiring, and an end-to-end pump run over a scriptable
stdlib fake MCP server.
