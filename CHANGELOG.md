# Changelog

All notable changes to Driftward are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); Driftward uses semantic versioning.

## [0.3.0a1] — 2026-10-03 — first PyPI release

The first release published to PyPI (`pip install driftward`), and the release
that turns Driftward's MCP firewall into a **hook surface**: a trusted decision
point that a separate authority layer (Signetward, `signetward` on PyPI) plugs
into. Driftward itself still knows nothing about delegation tokens or
authorization policy; it owns the bytes and the processes, the hook owns the
decision. With no hook installed, the runner, broker, grants, logs and
`policy_sha256` are byte-for-byte unchanged; the compiled sandbox profile is
not (Security: every deny is rename-proof now, and trusted code is
write-protected in every enforced session). Runtime stays standard-library
only (`dependencies = []`), Python >= 3.11.

### Packaging (first PyPI release)
- Published from a tag through `.github/workflows/publish.yml` with PyPI
  **trusted publishing** (OIDC; no API token exists to leak) behind a GitHub
  `pypi` environment, plus a manual TestPyPI rehearsal. The tag must equal
  `v<version>` and `pyproject.toml` must agree with `driftward.__version__`.
- `scripts/check_wheel.py` builds sdist + wheel into a scratch directory and
  fails the release if any `driftward/*.py` module (including the new
  `mcp_stdio.py`) or any `driftward/dashboard/*` asset is missing from the
  wheel, if anything outside the package (`tests/`, `research/`, ...) rides
  along, or if the metadata drifts from the stdlib-only, MIT, `>=3.11` promise.

### Security
- **crypto: strict RFC 8032 decoding and verification.** `verify` now rejects
  signatures with S >= L (RFC 8032 §5.1.7), so S + L is no longer a second valid
  signature; point decoding rejects non-canonical encodings (y >= p, and x = 0
  with the sign bit set; §5.1.3), so every key and R has exactly one accepted
  byte form; `verify` and `registry.trust_key` reject small-order public keys
  (the identity point and the other seven torsion points), which would
  otherwise verify attacker-chosen signatures for any message. New
  `crypto.is_small_order(pk)` and `crypto.canonical_json(obj) -> bytes`
  (RFC 8785/JCS-compatible for dict/list/str/int/bool/None; refuses floats and
  non-str keys). Existing `_canon` helpers and all previously signed baselines,
  receipts and logs are unaffected: honest signatures produced by Driftward were
  already canonical. `driftward registry trust` of a small-order key now fails
  with a clear error.

### Added — MCP JSON-RPC decision pump (`driftward/mcp_stdio.py`)
- A wrapped stdio MCP server now runs behind a newline-delimited JSON-RPC pump
  in the trusted parent (`driftward mcp _serve`), between the agent's shim
  socket and the server's pipes. Every line is parsed, recorded as a
  hash-chained event (**hashes only, never argument values**: requests by
  method, name and `params_sha256 = sha256(canonical_json(params))`, responses
  by id, paired method, `is_error` and the result hash), offered to one
  `rpc_hook` in both directions, and only then written to the other side.
  Both request and response events record the message when it is *observed*,
  before the hook runs and whether or not it is then forwarded; the hook's
  `authz.decision` says what became of it, and pump-synthesised replies are
  never recorded as responses. The field is named `params_sha256` because it
  digests the whole `params` object; a decision record's `args_sha256` (over
  `params.arguments`) is a different digest by design.
- The `name` the pump records (`mcp.rpc.request`) and hands the hook
  (`RpcContext.name`) is a bounded coordinate, `mcp_stdio.safe_name`: a
  resource URI loses its userinfo, query and fragment
  (`https://user:token@host/x?token=…` is recorded as `https://host/x`),
  non-printable characters become U+FFFD and the value is cut at 256
  characters with a trailing `…`. The frame is untouched (a `forward` still
  writes the received bytes) and `params_sha256` still digests the exact
  `params`; a hook that must match the exact name reads `message["params"]`.
  Before this, a credential in a `resources/read` URI was written into the
  sealed log and into every record a hook copied `name` into, and a client
  could grow the log by the length of a name on every call. `HOOK_VERSION`
  stays 2: the context has the same fields and types, and every printable
  name of at most 256 characters without those URI parts is unchanged.
- Hook contract (`HOOK_VERSION = 2`, stamped into `mcp.pump.installed`):
  `rpc_hook(RpcContext) -> RpcVerdict`. `RpcContext` carries the parsed
  message, direction (`c2s`/`s2c`), subject, session, `policy_sha256`, the
  broker's `binding`, an opaque `config` dict (both come from the grant) and
  `tools_hash`, the pinned `tools/list` digest as of that message (already the
  new hash on the `tools/list` response itself, so a hook can refuse a
  catalogue before the client sees it). A hook object may also define
  `on_session(RpcSession)` and `on_close()`: the pump calls them once per
  server session, before the first line is read and after the last; an
  `on_session` failure terminates the server before any message crosses
  (`child.killed {reason: "hook"}`). Plain callables keep working unchanged.
  `RpcVerdict.action` is one of `forward | rewrite | reply | drop | terminate`,
  with an optional `record` the pump emits as kind **`authz.decision`** before
  it acts on the verdict, so the log shows the decision even if the write that
  follows fails.
- **Fail closed.** A hook that raises or returns a malformed verdict never lets
  the message through: the requester receives JSON-RPC error `-32012`
  `"driftward: authorization unavailable"` with
  `data {"code": "EVALUATION_ERROR", "decision_id": null}`, notifications and
  responses are dropped, and `authz.hook_error` is recorded. `-32001` remains
  the transport-error code of the remote bridge and is not reused.
- Only bytes that parsed as exactly one JSON-RPC object or batch are ever
  forwarded, and `forward` writes them exactly as received. An unparseable line
  (bad UTF-8/JSON, duplicate keys, NaN/Infinity, a number outside double range
  such as `1e400`, lone surrogates, > 16 MiB, cut short by EOF, ...) is dropped
  and recorded as `mcp.rpc.unparsed`; three in one direction end the server
  (`child.killed {reason: "protocol"}`), because forwarding ambiguous bytes
  would let a differently parsed message pass the decision point unseen. A
  hook message carrying inf/NaN is a malformed verdict (fail closed), never
  `Infinity` on the wire.
- `tools/list` results are pinned by hash (`mcp.tools.pinned`); a later change
  is recorded as `mcp.tools.changed` and the pin moves.
- New event kinds: `mcp.pump.installed`, `mcp.rpc.request`, `mcp.rpc.response`,
  `mcp.rpc.unparsed`, `mcp.tools.pinned`, `mcp.tools.changed`, `child.killed`,
  `authz.hook_error`, `authz.decision`. Pump-synthesised replies (denials,
  `-32012`) deliberately emit no `mcp.rpc.response`: only responses that
  actually crossed the pump do.
- `runner.run(..., rpc_hook=, rpc_binding=, rpc_config=)` installs the pump;
  the pump replaces `proc.wait()` and a watchdog keeps the `timeout` semantics
  (`child.timeout` recorded, then terminate). A hook is accepted for subjects
  of kind `mcp` only: for any other subject `run` raises `ValueError` before a
  session exists, so a caller can never get a normal-looking session with no
  decision point. Without a hook the child inherits stdio exactly as before.
- `driftward mcp _serve` reads the optional grant keys
  `hooks {rpc: "module:attr", config}` and `binding`, imports the hook with
  `importlib`, and exits 2 with nothing recorded if the import fails. The
  server session's policy carries the grant's hook block as
  `extensions.hooks`, so that session's `policy_sha256` (and the one a hook
  copies into its decision records) is bound to the allow-list the decisions
  were made under; without a hook the policy and its digest are untouched.
- **`_serve` is isolated from the working directory.** The broker launches it
  as `python -P -m driftward mcp _serve` with Driftward's own package root on
  `PYTHONPATH`, and the hook import strips every spelling of the cwd from
  `sys.path`. The cwd is the project, which the agent and the wrapped server
  can write to; a `./signetward/` or `./driftward/` planted there would
  otherwise have been imported by the next launch in the trusted,
  unsandboxed parent. `serve_env` also drops every spelling of the working
  directory from the inherited `PYTHONPATH` (empty and relative entries, and
  absolute entries that are the cwd): `-P` removes only the implicit entry, and
  a `PYTHONPATH=.` in the user's shell would have put the project back on the
  trusted child's module path. `-P` and the cwd are only part of this boundary;
  see "Trusted code is write-protected in hooked sessions" below.

### Added — broker launch hooks (`driftward/mcp_broker.py`)
- The handshake gained `op` (`"mcp"`, default; `"delegate"` starts a delegated
  agent session, next section, and is refused with "delegation is not available
  in this Driftward version" by a broker that was given no agent definitions),
  `chain_sha256` and an opaque `chain` list. A
  `launch_hook(LaunchContext) -> LaunchVerdict` is
  consulted after the authenticated registration lookup and before the grant is
  written; it fails closed on an exception, a non-dict verdict, a non-bool `ok`
  or a malformed `binding`.
- `hook_spec` (`{"rpc": "module:attr", "config": dict|null}`; `rpc` required)
  is written into every grant as `hooks`, together with `binding` and
  `chain_sha256`, so the `_serve` child installs the same rpc hook. Grants are
  **byte-identical to 0.2** unless a `launch_hook` or `hook_spec` is configured.
- `runner.run(..., broker_hooks={"launch", "delegate", "hook_spec"})` validates
  the map (`split_hooks`) before any session log exists and refuses unknown
  keys, so a typo cannot silently remove the gate. `start_for_configs` gained
  `hooks`, `launch_hook` and `session`; `McpBroker.kill(name=None)` terminates
  one or all wrapped servers without closing the broker; `run_shim` forwards
  `SIGNETWARD_CHAIN_SHA256` as `chain_sha256` when set.
- **`hook_spec` tightening.** The members `launch` and `delegate` of `hook_spec`
  are now meaningful (a delegated session imports them, next section). When
  present, each must be a `module:attr` hook reference; anything else is a
  `ValueError` before the agent starts. Earlier builds of this unreleased
  version kept them verbatim whatever their value. Every other unknown member
  is still kept verbatim, and `rpc` is still required. `HOOK_VERSION` stays 2:
  no existing context or verdict shape changed.
- `mcp.broker.launch` now carries `chain_digest` and `binding`;
  `mcp.broker.denied` carries `reason`, `op` (null when the handshake failed
  before the op was parsed, e.g. a bad token) and `chain_digest`. Consumers that
  read only `name`/`reason` are unaffected.

### Added — delegated agent sessions (the broker's `delegate` op)
- A sandboxed agent can ask the trusted parent to start **another registered
  agent as its own Driftward session**: own recorder, sandbox, proxy, broker
  and broker token. Driftward still knows nothing about tokens; whether a
  delegation is allowed, and with what authority, is decided by a
  `delegate_hook(DelegateContext) -> DelegateVerdict` in the trusted parent,
  consulted **before anything is written or spawned**.
- **Not a process-launch primitive.** `driftward/agentdef.py` adds
  `AgentDefinition(name, argv, allow_extra_args=False)` with
  `definition_sha256 = sha256(canonical_json({name, argv, allow_extra_args}))`.
  Definitions are registered through `runner.run(..., agent_defs=[...])` before
  the agent starts; a request can only name one. There is no shell, no
  environment and no policy in a request: the request is the closed set
  `{token, op, to, request, extra_args, chain_sha256}` (an unknown member is
  refused, not ignored), `request` is passed to the hook unread, and
  `extra_args` is refused unless the definition says `allow_extra_args: true`.
- **A delegation does not choose its sandbox.** A definition carries no policy
  and no environment names. The child session runs under the delegating
  session's configured policy (the `Policy` exactly as it was passed to
  `runner.run`, captured by value before the agent started), the same agent
  key and the same environment allow-list, applied to the trusted parent's
  environment. Nothing from the calling agent's environment reaches the
  child: it gets its own `DRIFTWARD_SESSION`, its own broker address and
  token, and the child's chain digest from the hook's verdict. So a delegated
  session reaches no host, no writable path and no environment variable its
  caller could not. **One exception, for reads:** to that configured policy
  `runner.run` adds what it adds for every session, and under `strict_read`
  that includes read rules for the executable being run (its file, its
  directory and, for a Node-installed tool, its `node_modules` tree). For a
  delegate that is the delegate's own executable, so a delegated session can
  read its executable's directory tree even when its caller cannot.
  `runner.run` now prints one line per affected delegate before the agent
  starts (`driftward: delegate 'NAME' will be able to read ...`); the rule
  itself is one function (`runner._executable_reads`) for both kinds of
  session. See `docs/LIMITATIONS.md` item 13.
- **A delegated session reads no MCP configuration file.** Config files live in
  the project directory, which every sandbox of the session may write.
  `McpBroker.snapshot()` returns the registrations and declared remote hosts
  (names and hosts, never URLs) by value; `runner.run(..., mcp_snapshot=)` and
  `start_for_configs(None, ..., snapshot=)` build the child's broker from that
  snapshot under the same registration keys, without calling `mcp.configured`
  or `mcp.remote_endpoints`. `mcp_snapshot` cannot be combined with
  `mcp_configs`; both new keywords are refused for MCP subjects and validated
  before any session exists, and are passed downstream only when set.
- Order of a `delegate` handshake after the token check: no definitions
  registered (the unchanged refusal above, recorded as `mcp.broker.denied`);
  no delegate hook or no `hook_spec.launch`/`hook_spec.delegate` (a child must
  install the same gates as its parent); unknown member, malformed
  `to`/`request`/`extra_args`, unregistered `to`, extra arguments the
  definition does not accept; the shared limit of 16 live children; a fresh
  child session stamp (refused if a log with that name exists); the hook. The
  hook fails closed like the launch hook: an exception, a non-dict, a non-bool
  `ok` or any wrongly typed member (including a `hop` or `condition` that is
  not an integer, and a malformed `cleanup`) is a refusal.
- On `ok: true` the broker writes an agent grant
  (`$DRIFTWARD_HOME/agent-grants/grant-*.json`, directory 0700, file 0600,
  exclusive create), replies `{ok, child_session, chain_digest}` and spawns
  `python -P -m driftward agent _serve --grant PATH` with the same
  working-directory isolation as `mcp _serve`. `agent _serve` re-checks the
  grant (path, mode, owner, exact member set, definition digest, policy digest,
  session stamp, extra arguments), imports the `launch` and `delegate` hooks
  named in the grant and calls `runner.run` with the grant's snapshot and
  definitions, never with a config path or the record-only fallback. A SIGTERM
  from the delegating broker unwinds it like an interrupt, so the child session
  is sealed and its own children are stopped.
- `DelegateVerdict.cleanup` (at most 8 paths) names files the broker removes
  when the child session is over, whether the child ran, failed to start or was
  never spawned. Each must be a regular, non-symlink file inside
  `$DRIFTWARD_HOME` (or absent) and may not be Driftward's signing key or a
  session log; anything else makes the verdict malformed.
- New events in the delegating session's log:
  `agent.launch {name, definition_sha256, parent_session, child_session,
  chain_digest, hop, binding}` and `agent.denied {reason, name, parent_session,
  chain_digest, code, hop, condition}`. `mcp.broker.started` carries
  `agents: <count>` when definitions were given.
- Live children are registered as `(kind, name)`:
  `McpBroker.kill(name=None, *, kind="mcp")`. `kill("x")` still reaches only
  the MCP server `x`, `kill("x", kind="agent")` only the delegated agent `x`,
  `kill()` everything.
- `run_delegate(to, request=None, extra_args=None)` is the in-sandbox client
  (it signs nothing and decides nothing; `DelegateRefused` carries the broker's
  text), exposed as `driftward agent delegate --to NAME [--request JSON]
  [-- ARGS]` (exit 3 on a refusal, 2 when no broker is in the environment).
- `driftward/api.py`: one module of re-exports, pinned by
  `tests/test_api_surface.py`, for layers built on this surface
  (`run`, `Policy`, `AgentDefinition`, `run_delegate`, `enforcement_backend`,
  the Rpc types, the crypto and log helpers, ...).
- **Process isolation for hooked sessions (opt-in by construction).**
  Driftward's Seatbelt profile is allow-default with file, exec and network
  rules; it did not stop a sandboxed process from signalling or inspecting a
  process outside the sandbox. With a hook installed the unsandboxed parent
  holds the root of authority, so `runner.run` now asks the enforcement
  backend for process isolation (`backends.wrap(..., isolate_processes=True)`)
  exactly when a hook is installed (`broker_hooks` or `rpc_hook`), and does not
  pass the keyword otherwise. `seatbelt.compile_profile(...,
  isolate_processes=True)` appends `seatbelt.PROCESS_ISOLATION_BLOCK` after the
  network rules: deny `mach-priv-task-port`, `process-info*` and `signal`, then
  re-allow each for the process itself and for processes in the same sandbox.
  With the flag off (the default, and every unhooked session) the compiled
  profile and its recorded `profile_sha256` are byte-identical to before
  (pinned by a known answer in `tests/test_process_isolation.py`). A flag that
  is not a bool is a `ValueError`. Measured on macOS 26 with harmless probes: a
  sandboxed child can no longer send a signal to, or `proc_pidpath`, its
  unsandboxed parent, nor signal a process in another sandbox (a wrapped
  server, a delegated agent), and can still do both to itself and its own
  children.
  **The task-port rule is measured, on every hooked session, and a session
  that fails the measurement does not start.** A rule that only compiles
  proves nothing about a macOS version that accepts it and does not enforce
  it, and the parent it guards holds the signing seed while it signs. Before
  a hooked Seatbelt session starts its child, `seatbelt.task_port_problem()`
  runs a sandboxed probe under the block that asks for every flavour of its
  unsandboxed parent's task port (`task_for_pid`, `task_read_for_pid`,
  `task_inspect_for_pid`, `task_name_for_pid`) and must be refused all four;
  a granted port is released at once and never used, and nothing is
  suspended or read. If one is granted, or the probe cannot run, the session
  is refused like a missing sandbox (`backends.IsolationUnverified`,
  `enforce.unavailable` with the reason, exit 125). Measured on macOS 26.6.2:
  without the block a sandboxed child is given its parent's name port; with
  it, all four flavours are refused. The control and read ports are refused
  to an unentitled caller even without a sandbox, so the name port is the
  observable difference, and `tests/test_process_isolation.py` asserts it.
  `driftward doctor` reports the same measurement. On Linux the bubblewrap
  sandbox already has its own process namespace (`--unshare-pid`), so the
  flag changes nothing there. See `docs/LIMITATIONS.md` item 12.
- **Every deny is rename-proof now: an ancestor of a denied path cannot be
  renamed (fixes a bypass present in 0.2.0-alpha.2).** What a 0.2.0-alpha.2
  user is exposed to: a `filesystem.deny` on a NESTED path was compiled as one
  Seatbelt rule on that path and nothing on the way to it. Seatbelt matches
  the path as it is at the time of the access, so under the default write
  posture (writes allowed except the deny list) a sandboxed process could
  `mv ~/.config ~/.c` and then read `~/.c/gcloud/...`: the files had moved out
  from under their rule. Measured on macOS 26 and 27 with a canary: the direct
  read was denied, renaming the denied directory itself was denied, hard
  links and symbolic links into it were denied, and renaming its PARENT was
  allowed, after which the canary was readable under the new name. Affected:
  the defaults `~/.config/gcloud/**` (rename `~/.config`) and
  `~/.docker/config.json` (rename `~/.docker`), every user deny below a
  directory the agent may write, and the `$DRIFTWARD_HOME/**` deny of a home
  under an agent-writable directory. Not affected: the top-level defaults
  (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.netrc`, ...), whose only
  ancestor is `~`, which the user cannot rename; the `**/.env` and `**/.env.*`
  rules, which follow the name wherever it is; and a `strict_fs` session
  whose write list does not cover the parent. Under `strict_fs` WITH the
  parent in the write list (a deny inside the project) the bypass was there
  too. `--strict-read` did NOT help, and an earlier draft of this entry was
  wrong to list it as unaffected: writes stay allow-by-default under
  `strict_read` and the project is read-allowed, so `mv ~/.config $PROJECT/c`
  followed by `cat $PROJECT/c/gcloud/...` read the nested defaults (measured
  on the 0.2.0-alpha.2 tree on macOS 27 with a scratch `$HOME`;
  `tests/test_rename_pinning.py` keeps that control). Hooked sessions
  pinned the names leading to their trusted code and home since the first
  0.3.0a1 drafts
  (`tests/test_code_protection.py`); nothing pinned the deny list itself, in
  any session.
  The fix: every profile now ends with a pinned-names block,
  `(deny file-write* (literal P))` for every ancestor directory and every
  symbolic link on the way to every rooted deny of the policy (as written and
  as resolved; `codepath.rule_pins`, `seatbelt._pinned_lines`), after every
  file rule, so no write allow-list and no `strict_fs` re-allow reopens a
  name. In every enforced session, hooked or not, with no opt-out. A literal
  rule on the node denies renaming, removing, exchanging (`renamex_np`) and
  re-pointing it, and nothing else: creating, editing and removing entries
  INSIDE a pinned directory stays allowed (`~/.config/newtool/x` can still be
  created; measured). Names that do not exist yet are pinned too, because
  creating one as a symbolic link would re-point the rule. Measured live
  (`tests/test_rename_pinning.py`): the parent and grandparent renames and an
  exchange are denied, the canary stays unreadable under both names, and the
  same profile minus the block reproduces the bug. The compiled profile of
  every session with a rooted deny changes, so `profile_sha256` changes
  (`policy_sha256` does not); the pinned known answer in
  `tests/test_process_isolation.py` was updated deliberately.
  What this does not cover: a rule's own coverage (a deny on a file says
  nothing about a copy the agent made before the session), and, under
  `strict_read` without `strict_fs`, directories OUTSIDE the deny list: the
  same path-at-access-time semantics let an agent `mv` a readable-by-default
  directory under its home into the project's read tree and read it there
  (measured on macOS 27 with the pins in place: `mv ~/Documents $PROJECT/d`
  and the read under `$PROJECT/d` both succeed; the same test holds the
  measurement, so the docs change if it ever stops). `strict_fs` closes it,
  because the home is then not writable (the `(deny file-write*)` default
  the `strict_fs` tests measure; the move itself was not run under
  `strict_fs`, since a scratch home under temp is re-allowed there). The
  `.env` suffix rules need no pins and get none.
- **Trusted code is write-protected in EVERY enforced session (was: hooked
  sessions only), with `protect_trusted_code: false` as the opt-out.** Denying
  a sandbox read access to `$DRIFTWARD_HOME` protects the signing key only
  while the sandbox cannot write the code that reads it, and `-P` removes only
  the working directory from a `_serve` child's module path. The package root
  that `serve_env` puts on `PYTHONPATH`, site-packages, an editable checkout, a
  virtual environment inside the project and every `__pycache__` were
  writable under an allow-default policy, and under `strict_fs` whenever the
  write list covered them: a sandboxed agent could plant `signetward/hooks.py`
  (or a `.pyc`) there and have the next `_serve`, or the next `driftward run`,
  run it unsandboxed. Now, in every enforced session:
  - `driftward/codepath.py` works out, in the trusted parent and before the
    agent exists, every place the parent and its `_serve` children load code
    from: `sys.path` and `PYTHONPATH` entries, the user site directory, the
    interpreter and its prefixes, and the directories of loaded packages that
    are not on the path (an editable install through a path finder).
  - `backends.wrap(..., protect=)` write-denies those trees. On Seatbelt the
    rules come after every file rule of the policy, so not even a `strict_fs`
    allow-list that names the same directory reopens them; reading the code
    stays allowed (the in-sandbox shim imports it). On bubblewrap the trees
    that lie inside a writable tree are bound read-only
    (`linux.readonly_targets`; unit-tested argument vector, not run on Linux
    here).
  - The broker tells each `_serve` which trees those are
    (`DRIFTWARD_TRUSTED_CODE`, a control variable that never reaches a
    sandboxed child), and the hook import locates and checks every module on
    the way **before running it**: a module that resolves outside the trees
    is refused, exit 2, nothing recorded. `McpBroker` and `start_for_configs`
    gained `trusted_code=`; `serve_env(trusted_code=None)` removes an
    inherited value rather than passing it on.
  - The new `Policy.protect_trusted_code` (default `true`) is the opt-out for
    an UNHOOKED session: `false` drops the trusted-code mapping and `runner.run`
    prints one stderr line saying the sandbox may write the Python environment
    that runs Driftward. A session with a hook ignores the opt-out (the layer
    that installed the hook relies on the protection) and says so. The pinned
    names of the deny list above have no opt-out. Like `extensions`, the
    field is omitted from `to_dict()` when it has its default, so every
    existing `policy_sha256` is byte-identical (known-answer test); the
    opt-out is digested, since it changes what is enforced. `loads` accepts
    exactly `true` or `false` (a bool, or that word in any case) and refuses
    anything else with a `PolicyError`: a `1`, `yes`, `on` or a typo that
    loaded as `false` would have started the session with its trusted code
    writable and one stderr line to show for it (found in review; the
    dataclass path was already exact-False-only). `strict_fs` and
    `strict_read` keep their older coercion, a separate change. `to_yaml`
    writes it only when it is `false`.
  - The one known cost: the agent cannot `pip install` into (or otherwise
    change) the environment that holds Driftward, including the directory of
    the `driftward` launcher, which the interpreter puts on its module path
    (`/opt/homebrew/bin` for a Homebrew install: `npm install -g` symlinks
    land there too). Install Driftward in its own virtual environment or with
    `pipx`, and give the agent its own. A parent started with the project on
    its module path (`PYTHONPATH=.`, a script inside the project) makes the
    project trusted code (read-only for the agent); `runner.run` says so on
    stderr. `python -m driftward` from the project did too until the
    module-entry change below. The broker call is unchanged for an unhooked session
    (`start_for_configs` receives `trusted_code=` for a hooked one, as
    before); `backends.wrap` now receives `protect=` for every enforced
    session that did not opt out.
- **`strict_fs` re-allows the temp trees, not only their directory nodes
  (fixes `mktemp` under `strict_fs`).** The re-allowed temp roots were listed
  without `/**`, so the profile said `(allow file-write* (literal
  "/private/tmp"))`: the node, not what is in it. `touch /private/tmp/x`,
  `mktemp` and `mkdtemp` failed with EPERM under `strict_fs` unless the policy
  named temp in its own write list, while the comment promised that temp kept
  working. Every Signetward chain-mode session runs under `strict_fs`. Now
  `/private/tmp/**` and `/private/var/folders/**` are re-allowed as subtrees
  (`seatbelt.STRICT_FS_REALLOW`; `/tmp` is dropped as the duplicate that
  `canonical()` already maps to `/private/tmp`), the three device nodes stay
  literal, and the deny list, the pinned names and the trusted code are all
  re-asserted AFTER the re-allows, so a `$DRIFTWARD_HOME` or a trusted tree
  under temp stays protected (measured live). A write outside the project
  and outside temp is still denied (`/var/tmp` in the updated test).
- **`driftward doctor` measures both.** Next to the live enforcement test:
  "Rename-proof denials" creates `top/mid/secret/k.txt` under a deny on
  `secret/**` inside a writable temp tree, renames `mid` from inside the
  sandbox and reports PASS only if the canary stays unreadable under both
  names (on bubblewrap the rename may succeed while the mask moves with the
  directory); "strict_fs temp writes" runs `mktemp` and `mktemp -d` under a
  `strict_fs` policy whose write list names only the project. Both prove the
  sandbox ran with a canary write, like the existing test.
- **Linux (bubblewrap): analysed, not measured.** A deny there is a mount
  (`--tmpfs` over a directory, `/dev/null` over a file), and a mount is
  attached to the directory entry, not to the name: renaming an ancestor
  carries the mask along, the denied node is itself a mount point and cannot
  be renamed, removed or exchanged (EBUSY), and the sandbox cannot unmount
  (every capability is dropped; inherited mounts are locked in a less
  privileged user namespace). So the read bypass above does not exist in
  this backend, in any write posture. What the mount model leaves open is
  the OLD NAME: inside a writable tree the agent could rename a directory
  holding a mask and create a fresh one at the old name, a substitution
  attack against a path the trusted parent keeps using by name
  (`$DRIFTWARD_HOME` or a trusted-code tree under the project). Now every
  name on the way to a rooted deny or a trusted tree that lies inside a
  writable tree is bound onto itself (`--bind D D`, `linux.mount_pins`): a
  mount point, so it cannot move, while writes inside it stay allowed, the
  exact counterpart of the Seatbelt literal rule. A name that does not
  exist yet gets an empty tmpfs; a symbolic link on the way makes the
  whole writable tree read-only (fail closed), and `runner.run` prints one
  stderr line naming the tree and the link (`linux.read_only_notes`, from
  the same plan as the vector; the real tree may lie outside the working
  directory, where `codepath.working_directory_notes` does not look, so
  without the line the session would just fail every write with EPERM; the
  same line for a write-list tree that is trusted code). The trusted trees
  are bound after the pins and before the masks (`linux.readonly_targets`
  now binds
  the tree itself; earlier drafts bound the first directory below the
  writable tree, wider than needed). Verified on a live Linux host: nothing;
  no Linux machine was available when this was written, so the argument
  vector is unit-tested and the mount semantics are reasoning from the
  kernel's `vfs_rename`/`vfs_rmdir` checks and bubblewrap's documented
  behaviour. `driftward doctor` on Linux runs the same rename probe and is
  how to turn that into a measurement.
- **`python -m driftward` drops the project from its own module path before
  it imports anything.** CPython puts the working directory first on
  `sys.path` for `-m`, so a parent started that way from a project resolved
  every later lazy import of a standard-library module (`json`, `socket`,
  `ssl`, ...) against the project first (a planted `json.py` ran unsandboxed
  in the trusted parent on `driftward policy show`; reproduced), and
  `codepath.protection()` listed the project as trusted code and made it
  read-only for the agent (the usability trap the hardening gate recorded,
  reported by `runner.run` on stderr). `driftward/__main__.py` now removes
  `''`, `.`, every relative entry (a setuptools editable install appends one)
  and every real-path spelling of the working directory from `sys.path` at
  the very top, before `cli` or any other module is imported and using only
  `sys` and the frozen `os`, mirroring what `cli._enter_serve_directory` does
  for a `_serve` child; `codepath._candidates` no longer counts a `PYTHONPATH`
  entry that spells the working directory on its own (`serve_env` never hands
  it to a child, and a working directory that is still on the parent's
  `sys.path` is listed from there). The console script (`driftward =
  driftward.cli:main`) never had the working directory on its path and is
  unchanged, as is `cli.main`. **Limit:** an import that happened before
  `__main__.py` ran cannot be undone; `-m` imports `runpy`, `importlib` and
  the `driftward` package through the unstripped path, so a complete
  `driftward/` package planted in the project is what plain `python -m
  driftward` runs from there (pinned by `tests/test_main_entry.py` as the
  documented behaviour). `python -P -m driftward` or the installed command
  remains the recommendation for a project an agent has been able to write
  (docs/LIMITATIONS.md). Tested in a fresh interpreter from a project with a
  planted `json.py` and a planted `driftward/` package: the lazy import is
  the standard library's, the parent's `sys.path` holds no spelling of the
  project, `protection()` computed in that parent excludes it, `-P` and the
  console-script path import neither plant.
- **`_serve` no longer starts in the project.** An interpreter resolves every
  relative module-path entry against its working directory while it starts,
  before any Driftward code runs, and `site` then looks for `sitecustomize`
  and `usercustomize` along the whole path. A setuptools editable install
  appends such a relative entry, so a `_serve` started in the project ran
  `<project>/<marker>/usercustomize.py` if the agent had created it
  (reproduced; `-P` does not help, the entry is not the cwd entry). The
  broker now starts both `_serve` children in `$DRIFTWARD_HOME`, which every
  sandbox of every session is denied, and passes the working directory in
  `DRIFTWARD_SERVE_CWD`; `_serve` drops its relative module-path entries and
  only then changes to that directory (`mcp_broker._spawn_serve`,
  `cli._enter_serve_directory`). This applies to every session, hooked or
  not. The argument vector of the two `_serve` commands is unchanged.
- **The names on the way to trusted code and to `$DRIFTWARD_HOME` are
  pinned.** Seatbelt matches a path as it is at the time of the access, so a
  rule on `/a/b` does not stop `mv /a /a2`. Measured: afterwards a
  write-denied `/a/b` can be replaced by the attacker's tree, and a
  read-denied `/a/b` is readable as `/a2/b`. Every enforced session therefore
  also denies renaming, removing or replacing every directory and symbolic
  link on the way to the trusted code and to the home (`(deny file-write*
  (literal ...))`; creating entries inside those directories stays allowed).
  The home's names are pinned twice over: by the trusted-code mapping and,
  whatever `protect_trusted_code` says, by the pinned-names block of the
  deny list above (the runner injects `$DRIFTWARD_HOME/**` into every
  policy). Earlier 0.3.0a1 drafts did this for hooked sessions only and
  documented the unhooked case as a limit; that limit is gone.
- **The working directory can be trusted code.** If the parent was started
  with the project on its module path (`python -m` from the project,
  `PYTHONPATH=.`), the project is one of the protected trees and the
  session's sandbox cannot write to it; a virtual environment or a
  `PYTHONPATH` directory inside the project is read-only for the same reason.
  `runner.run` names either case on stderr before the agent starts
  (`codepath.working_directory_notes`). What this breaks, and why `strict_fs`
  is still needed for a custody claim (shared libraries, shell start-up files
  and launch agents are not Python code locations), is `docs/LIMITATIONS.md`
  item 14. `scripts/check_wheel.py` requires `codepath.py` in the wheel.
- **Refused handshakes write bounded records.** A handshake is up to 64 KiB
  and comes from the sandboxed agent; `agent.denied` and `mcp.broker.denied`
  copied its `to` and `chain_sha256` into the sealed log verbatim, and a
  refusal's reason could quote a caller-chosen path, so an agent could grow
  the evidence store by 64 KiB per refused connection. Now a `chain_sha256`
  longer than 128 characters is refused (and recorded as null, like any
  malformed value); a `to` longer than 64 characters (the longest name that
  can be registered) is refused and recorded as null, never truncated to
  something that could read as a registered name; and a reason is cut to 512
  characters in the reply and in the record. The number of records is not
  limited (LIMITATIONS item 13).

### Added — policy and measurement
- `Policy.extensions`: an opaque mapping preserved verbatim by `loads`/`load`,
  included in `to_dict()` when non-empty and therefore in `policy_sha256`, and
  emitted by `to_yaml`. Extension owners (Signetward uses
  `extensions.signetward`) get a signed, hashed home inside the project
  policy. An empty block is omitted from `to_dict()`, so the digest of a
  policy without extensions is exactly its 0.2 value (pinned by a test).
- `Policy.protect_trusted_code` (default `true`): the opt-out for the
  write protection of the trusted parent's own code in an unhooked session
  (Security above). Omitted from `to_dict()` when `true`, digested when
  `false`; read by `loads` (exactly `true`/`false`, anything else is a
  `PolicyError`), written by `to_yaml` only when `false`.
- `seatbelt.STRICT_FS_REALLOW`, `seatbelt.PINNED_HEADER`,
  `codepath.rule_root`, `codepath.rule_pins`, `linux.mount_pins`,
  `linux.links_inside`, `linux.read_only_notes`; `linux.readonly_targets`
  now takes the list of trees.

### Development
- `Makefile`: every target runs `$(PYTHON)` (`PYTHON ?= python3`), and
  `make test` fails fast with a message when that interpreter is older than
  3.11, suggesting `PYTHON=/opt/homebrew/bin/python3`. The failure it
  prevents is a false red: a `PATH` with `/usr/bin` first runs Xcode's
  Python 3.9, under which the trusted-parent launcher's `python -P` is an
  unknown option and ten `_serve`/delegate/end-to-end tests time out after
  four minutes. `CONTRIBUTING.md` says so, and notes that `python -m
  driftward` from a project makes that project trusted code.
  `to_yaml` writes only what reads back identical and raises `PolicyError`
  for the rest (numbers, empty nested mappings, lists of lists or mappings,
  strings or keys with quotes or newlines, keys starting with `-`); JSON
  policies round-trip exactly and are the route for anything richer.
- `policy.compiled` now records `profile_sha256`: the sha256 of the Seatbelt
  `.sb` profile exactly as handed to `sandbox-exec`, or of the bubblewrap
  wrapper argv as compact JSON (null if unmeasurable). It is a measured
  instance fact (it embeds the proxy port), not a policy identity.

### Fixed
- The stdio relay (`driftward mcp shim`, and now `driftward agent delegate`)
  aborted at interpreter exit (SIGABRT, "could not acquire lock for
  <_io.BufferedReader name='<stdin>'>") whenever the far side closed first
  while the caller still held the relay's stdin open: a server that exited or
  was terminated, or a delegated agent that simply finished. The relay now
  reads stdin at descriptor level and exits 0.
- The shim imported the whole CLI (about sixteen modules: policy, sandbox
  compiler, proxy, recorder, reports) before it connected to the broker. It
  runs inside the agent's sandbox once per wrapped-server launch, so every
  launch paid that cold start, and on a slow or contended file system it could
  outlast the caller's startup timeout before the broker was ever reached.
  `driftward.cli` and `driftward.mcp_broker` now import what a command needs
  where it is used; the shim and the delegate client load only `driftward.cli`
  and `driftward.mcp_broker`. `cli.run` remains the name every command calls.
- The shim waited five seconds for the broker's verdict. With a launch hook
  that verifies a signature chain in pure Python, a busy machine could turn a
  slow launch into a failed one; the reply wait is now a 60 second liveness
  bound (`REPLY_TIMEOUT_S`). Connecting still fails fast.
- Test flake: `McpParentRunIntegration` gave its whole shim -> broker ->
  `_serve` -> server chain a 15 second budget inside the sandboxed agent and
  let a `TimeoutExpired` escape as exit status 1. When file opens on the
  checkout stalled (measured: 1.6 to 2.6 s per open on a cloud-synced
  directory while other processes wrote to it; CPU load alone does not
  reproduce it), the budget expired before the shim reached the broker. The
  bound is now a generous liveness bound with its own exit status; what the
  test asserts is unchanged.
- The shim resolved its config path after it had connected to the broker,
  inside the broker's five-second handshake window. On a volume where a file
  system call stalls, a slow disk became a refused launch; the path is now
  resolved before the connection is opened.
- Test suite and the real `~/.driftward`: nine test cases removed
  `DRIFTWARD_HOME` in `tearDown` instead of restoring it. The first of them
  runs early, so every later test without a home of its own wrote session
  logs into, and rewrote `signing.pub` in, the developer's real home, even
  when a scratch home had been exported. They now restore the previous value;
  `tests/_support.py` gives the suite a private scratch home when none is
  exported and is imported by every test module; `tests/test_suite_home.py`
  fails if the suite is pointed at the real home, if a module deletes the
  variable unconditionally, or if one of those cases stops restoring it.
- Test budgets: every subprocess, thread-join, socket and polling bound in
  the broker, pump, MCP and isolation tests is now the one liveness bound
  `_support.LIVENESS_S` (180 s) instead of 5 to 30 second literals. The
  `McpParentRunIntegration` flake was one instance of a class: any test that
  cold-starts an interpreter from a checkout on a cloud-synced volume can
  stall for tens of seconds (measured outliers of 13.9 s and 42.4 s against
  1.1 s typical). The bounds are liveness bounds; no assertion changed.
- `driftward mcp shim` could hang forever on an agent's first short frame:
  `BufferedReader.read(65536)` on a pipe blocks until 64 KiB or EOF, so a lone
  `initialize` request never left the shim. The upload loop now uses `read1`
  (falling back to `os.read`).
- The pump reads its stdin and the server's stdout at descriptor level so a
  reader thread still blocked at interpreter exit cannot hold a buffer lock and
  abort `_serve` with "could not acquire lock ... at interpreter shutdown".

### Compatibility
- No hook installed: runner, broker, grants and session logs are byte-for-byte
  unchanged, and `policy_sha256` is unchanged for every policy that does not
  set `protect_trusted_code: false` (known-answer tests). **The compiled
  sandbox profile is not unchanged**, and so `profile_sha256` is not: every
  enforced session's profile now carries the pinned-names block for its deny
  list (every policy has one: the runner injects `$DRIFTWARD_HOME/**`) and,
  unless the policy opts out, the trusted-code block; the isolation block
  stays hooked-only. The known answer in `tests/test_process_isolation.py`
  and the golden block in `tests/test_code_protection.py` were updated
  deliberately. Honest signatures and keys are unaffected by the crypto
  strictness; existing trust stores are not re-validated on read. Also for
  every session, hooked or not: a refused handshake's reason is cut to 512
  characters and an over-long `chain_sha256` or `to` is refused (the bounds
  above), the `_serve` child no longer inherits `PYTHONPATH` entries that
  mean "the current directory", and it is started in `$DRIFTWARD_HOME` and
  changes to the working directory itself.
- What an upgrading 0.2.0-alpha.2 user will notice: an agent can no longer
  rename `~/.config`, `~/.docker`, `~/Library` or the user's home directory
  node itself (`chmod ~` from inside the sandbox is denied too; creating
  entries inside all of them still works); `pip install` into the
  environment that runs Driftward fails with EPERM (set
  `protect_trusted_code: false` in the policy to accept that risk, or give
  Driftward its own environment); `mktemp` works under `strict_fs`.
- No agent definitions passed: the `delegate` op is refused exactly as before,
  `mcp.broker.started` is unchanged and MCP grants are byte-identical.
  `start_for_configs` receives exactly the call it received before unless a
  hook is installed (then `trusted_code=`). `backends.wrap` receives
  `protect=` for every enforced session that did not opt out, and
  `isolate_processes=True` for a hooked one (to a replacement wrapper only
  the keywords it accepts).
- `HOOK_VERSION` stays 2: no context or verdict shape changed. The agent grant
  and the MCP grant are unchanged; the trusted-code list travels in the
  `_serve` child's environment, not in a grant.
- The hook surface is consumed by Signetward M2 (`signetward` 0.1.0.dev0, the
  capability-map milestone), which relies on exactly three behaviours of this
  release and pins them downstream: `RpcContext.tools_hash` (the pinned
  `tools/list` digest, already the new hash on the `tools/list` response
  itself), `on_session` (the one callback a hook raises from to refuse a
  session before any frame crosses) and the exact-frame `forward` (the bytes
  written toward the server are the bytes the hook decided on). Each is
  pinned by a test here as well: `tests/test_mcp_stdio.py` (a forwarded
  frame with insignificant whitespace, unsorted keys, an escaped non-ASCII
  string and a float is written byte-for-byte; a `rewrite` writes
  `_serialise(message)`; an all-`forward` batch is written unchanged;
  `on_session` raising terminates the server before a line is read and
  records `authz.hook_error` then `child.killed {reason: "hook"}`;
  `tools_hash` is `None` before the first `tools/list` result, that result's
  hash on the response itself and the latest hash afterwards;
  `mcp.tools.changed {old, new}` after the fake server's `mutate`) and
  `tests/test_fake_mcp_server.py` (the catalogue hash
  `bce84aea2eb93a7dae65ad62f6301e2772106699ad075c89ba9aa848f8a89903` of
  `driftward.testing.fake_mcp_server.TOOLS`, over which Signetward's signed
  example map and its expected transcript are recorded; `mutate` toggles it
  and toggles it back). Driftward's suite runs with Signetward not
  importable, so a change to `TOOLS` is a deliberate change to that
  downstream fixture: re-sign the map when you make one.
- `driftward.testing.fake_mcp_server`: the scriptable stdlib fake MCP server
  the pump and broker tests run is shipped in the package (also runnable as
  `python -m driftward.testing.fake_mcp_server`), so layers built on the hook
  surface and their demos run the same server instead of a diverging copy.
  Nothing in `driftward.testing` is imported at runtime.
- Test suite: 480 tests (166 in 0.2.0-alpha.2). `tests/test_rename_pinning.py`
  adds, on macOS, a sandboxed process that tries to rename the parent and the
  grandparent of a nested deny, exchange the parent, link into the secret and
  read it under both names, and must still create, edit and remove entries
  inside the pinned directory (and the same profile without the block, the
  control, reads the secret); `mktemp` and a write under `/private/tmp`
  under `strict_fs` with a deny and a trusted tree under temp still held; an
  unhooked `runner.run` session that cannot plant code on the parent's
  `PYTHONPATH` or move the parent of a scratch `$DRIFTWARD_HOME`, and with
  `protect_trusted_code: false` can plant but still cannot move the home; the
  two doctor probes; a `strict_read` session with a scratch home whose
  nested default deny can no longer be moved into the project's read tree,
  the control without the pins that reads it there (the 0.2.0-alpha.2
  exposure under `--strict-read`), and a directory outside the deny list
  that still can be (the documented residual, kept as a measurement); plus
  the profile text, the policy field and digests (a `protect_trusted_code`
  that is not true/false is refused), the runner wiring (a bubblewrap
  session is told which writable tree a link made read-only) and the
  bubblewrap vector and its read-only notes. The suite also keeps an
  end-to-end run
  of the real broker, grant, `driftward mcp _serve` hook import in a fresh
  interpreter, pump and shim (record mode, so it runs on CI without a
  sandbox), a launch of `_serve` from a working directory holding decoy
  `driftward/` and hook packages, the delegate op against a real broker with
  the real `agent _serve` in a fresh interpreter (record mode), and, on macOS,
  a sandboxed agent delegating to a sandboxed child session and a sandboxed
  probe that can no longer signal or look up its unsandboxed parent, or obtain
  any flavour of its task port, under the process-isolation block; a sandboxed
  process that tries to plant, overwrite, cache-poison, swap or move trusted
  code and `$DRIFTWARD_HOME` under a hooked profile; the real `_serve`
  refusing a shadowed hook before running it and ignoring a start-up module
  planted behind a relative module-path entry; and the bounds on what a
  refused handshake can record.

## [0.2.0-alpha.2] — unreleased

Advanced capabilities on top of v0.1.

### Enforcement enhancements (turning documented limits into features)
- **Read confinement** (`--strict-read` / `strict_read`): deny the user's home
  except the read allow-list (project + agent config), keeping system paths
  readable. Verified live on Seatbelt — the agent runs but `~/Documents`, other
  repos, and browser data are blocked. Makes `filesystem.read` actually enforce.
- **Deep-recording startup race fixed:** `eslogger` now starts *before* the child
  with a readiness grace, buffering events until the child pid is known — so a
  short command's first fork/exec are captured, not lost to eslogger's ~1s
  startup.
- **Linux backend verified live** (privileged container): bubblewrap genuinely
  blocks a denied secret. `driftward doctor` had a **false-pass bug** — it couldn't
  tell "enforcement blocked the read" from "the sandbox failed to start" (bwrap
  can't create namespaces on default Docker / hardened distros); now a canary
  proves the sandbox actually ran. When user namespaces are unavailable, `driftward
  run` now fails closed with a clear, actionable message instead of silently
  running record-only. `--allow-record-fallback` is the explicit opt-in.

### Security hardening (from an independent audit)
- **Control-plane isolation:** the agent can no longer read Driftward's signing key
  or session logs, nor write into `~/.driftward` — that directory is denied in every
  policy and locked to `0700`. This restores the receipt trust boundary (a
  compromised agent previously could steal the key and forge/alter its receipts).
- **Environment scrubbing:** the child now gets only a safe env allow-list
  (system vars + the selected agent's registered provider keys +
  `policy.env_allow`). Arbitrary commands receive no provider credentials.
- **Network tightened:** egress is pinned to the recording proxy's single loopback
  port (not a blanket `localhost:*`), and Unix-domain sockets are denied — closing
  access to other local services, the SSH agent, and the Docker socket.
- **Proxy SSRF/rebinding defense:** destinations are resolved once; private,
  loopback, link-local, multicast, and reserved addresses are rejected and only
  the validated socket address is dialed. `network.allow_private` is an explicit
  escape hatch for intranet workflows.
- **`driftward profile` confined:** now runs with `strict_fs` (writes limited to the
  work/tmp trees), `strict_read`, blocked-by-default egress, and a 60s timeout.
  Batch dynamic scans use the same posture. Fully untrusted skills should use
  the container detonation harness (`detonate/`).
- **Policy serialization fixed:** `strict_read`, `env_allow`, and
  `network.allow_private` now survive YAML round-trips.
- **GitHub Action** no longer masks the command's exit code with `|| true`.
- **`driftward profile ./skill.sh`** now works (was parsed as an agent name).
- Docs corrected: honest "what it does/doesn't guarantee" section; fixed the
  inaccurate "egress still contained" record-mode wording; real repo URLs;
  reconciled test counts.

### Real-agent dogfooding (found and fixed by running the actual agents)
- **cursor-agent keychain auth:** `cursor-agent` stores its login session in the
  macOS Keychain, which Driftward denied by default — so a logged-in user still got
  "Authentication required" under `driftward run cursor` (and the failure was
  *opaque*, giving no hint Driftward was the cause). Agents can now declare
  `keychain_auth`; cursor's baseline opens *exactly* `~/Library/Keychains/**`
  (every other secret — `~/.ssh`, `~/.aws`, `.env`, … — stays denied) and works
  under `--strict-read`/`--strict-fs`. New `driftward run --deny-keychain` re-seals
  it (pair with `CURSOR_API_KEY`); `--allow-keychain` opens it for any run. The
  keychain state is now printed at launch and shown in `driftward report`, so the
  grant is never invisible. Verified live: cursor authenticates and completes a
  task under full enforcement.
- **cursor dynamic egress:** cursor fans out across dynamic shards
  (`agentn.global.api5.cursor.sh` for agent inference, observed via the flight
  recorder) that the static allow-list missed and blocked. The baseline now
  allows its own domain by wildcard (`*.cursor.sh`) — still vendor-scoped. A task
  now runs clean end-to-end; cursor's optional `http://localhost/getRepositoryInfo`
  sidecar stays blocked by the private-address guard and the agent degrades
  gracefully — least privilege held, task succeeded.

### Added
- **Approved behavioral integrity:** versioned `driftward.behavior/v1` manifests
  normalize network, process, filesystem, IPC, and credential capabilities;
  `driftward baseline approve` creates an explicit Ed25519-signed trust point;
  `driftward diff` reports explainable new/removed capabilities and identity or
  policy changes. First-run observations are never auto-learned, replacement
  requires `--force`, and tampered receipts/baselines are rejected. `driftward diff`
  also refuses to certify a *non-intact observation*: a "stable" verdict read
  from a tampered session log is flagged and fails `--exit-code`, closing the
  anti-poisoning gap symmetric to approve-time receipt checking. Network
  capabilities collapse the port-bearing and port-less form of one destination,
  so a single host is never double-counted as drift.
- **Per-MCP-server identity** (`driftward mcp`): each MCP server runs as its own
  confined principal (`mcp:<name>`) with its own least-privilege policy and its
  own signed behavioral baseline — so a rug-pull in one server is caught against
  *that server's* history instead of vanishing into the launching agent's noise.
  `driftward mcp list` discovers servers across `.mcp.json`, `~/.claude.json`,
  `~/.cursor/mcp.json`, and VS Code configs; `driftward mcp run <name>` runs one
  under its principal; `driftward mcp wrap --config <file>` rewrites a config so the
  agent launches every stdio server through an **authenticated parent broker**
  (`--write` keeps a `.bak`, `unwrap` reverts). The broker snapshots exact server
  definitions before the agent starts and accepts only those — it cannot become a
  general process-launch escape — so there is no nested Driftward inside the agent
  sandbox. A package/argument swap changes the definition digest, which both
  fails the launch closed and shows as high-severity identity drift. The
  underlying primitive is `driftward run --subject <kind:name>`, so any process can
  be given its own behavioral principal.
  **Remote (`url`) servers are confined too.** `driftward mcp run <name>` (and a
  wrapped remote server) runs a sandboxed stdio↔HTTP **bridge** as the
  `mcp:<name>` principal with egress locked to *only* the declared host — so a
  remote server's traffic is recorded under its own identity and a rug-pulled URL
  is blocked, not merely logged. The bridge speaks MCP Streamable HTTP (session
  header, JSON and SSE responses) **and** legacy two-endpoint HTTP+SSE
  (`transport: sse`). The bridge echoes the negotiated `MCP-Protocol-Version` on
  post-init requests and transparently re-initializes on an expired-session 404,
  per the transport spec. The endpoint **URL and resolved auth headers travel
  through private env vars, never argv** — so query tokens or signed URLs can't
  leak into the session log or dashboard. An un-wrapped remote endpoint the agent
  calls directly is still allow-listed and recorded so it works under default-deny
  egress.
- **Signed community registry** (`driftward registry`): share and adopt reviewed
  behavior baselines for popular MCP servers and skills as Ed25519-signed,
  offline-verifiable JSON entries — no network, no cloud. `driftward registry
  publish <baseline>` signs a reviewed baseline as a shareable entry; `driftward
  registry trust <key>` adds a publisher key to a deny-by-default trust store;
  `driftward registry verify`/`list` check signatures and trust status; `driftward
  registry install <name> --from <dir>` adopts a *trusted* entry, re-signing it
  as a local baseline (with provenance recording the original signer). A
  registry baseline is workspace-independent, so a community MCP-server profile
  drift-checks in any project. Trust is explicit: an unsigned or untrusted entry
  is never installed. Entries may also carry a reviewed least-privilege **policy**
  (`publish --policy`, `install --policy-out`). The repo ships a starter registry
  under [`registry/`](registry/) with a schema, contribution guide, trust-key
  doc, and signed seed entries.
- **Behavior-aware CI:** `driftward gate --fail-on-new` can fail on all capability
  drift or selected categories (`network,process,filesystem,ipc,credential`).
- **Behavior dashboard:** a dedicated local view shows baseline coverage, an
  approved drift inbox, unapproved subjects, signature state, and per-session
  behavior evidence. The dashboard remains read-only and loopback-only.
- **Batch scan engine** (`driftward scan`): point it at a corpus of skills / MCP
  servers and it reports what they actually do at scale — a static pass (network
  calls, credential-store access, prompt-injection patterns) combined with a
  time-boxed, blocked-egress run for semi-trusted code, aggregated into a shareable HTML/JSON
  finding. `--static-only` never executes anything (safe on large untrusted
  corpora). Static analysis is tuned for PRECISION against real-world code:
  hostnames are validated (template-literal junk rejected), credential detection
  is limited to actual credential-store paths (not generic `process.env`),
  injection detection keeps only high-precision patterns (Trojan-Source bidi
  chars, "ignore previous instructions", "do not tell the user") and skips
  test/dist/minified files — verified against 30 real npm MCP servers with zero
  false positives. Ships `scripts/driftward-launch.sh` (fetch real MCP servers →
  scan) and an example corpus under `examples/skill-corpus/`.
- **Behavioral intelligence** (`driftward risk`): host classification with real
  exfiltration-infrastructure detection (tunnels, webhook catchers, OOB domains,
  raw IPs, punycode, DGA-like subdomains), a 0-100 session risk score, and
  per-agent observed-history fingerprints / anomaly hints. Explicit trusted
  baselines are now provided by the signed behavioral-integrity layer above.
- **CI gate** (`driftward gate`) + a composite GitHub Action: fail a build on high
  risk or undisclosed egress.
- **Comprehensive recording** (`driftward run --deep`): macOS Endpoint Security
  (eslogger) capture of the agent's process subtree — file opens, process execs,
  file creates — correlated by pid. Best-effort; needs sudo + Full Disk Access.
- **Linux enforcement backend** (bubblewrap), behind a platform-agnostic backend
  abstraction; `driftward doctor` runs a live enforcement test on both platforms.
- **Strict filesystem mode** (`--strict` / `strict_fs`): deny all writes outside
  the allow-list.
- **Live approvals** (`on_violation: ask`): interactive allow-once / allow-always
  / deny for unlisted hosts, with per-session learning.
- Dashboard security-console redesign: capability/posture summary, operational
  status metrics, searchable mode/risk filters, backend and environment evidence,
  deep/network event views, signed timeline, accessible responsive UI, and JSON
  export.
- Dashboard HTTP hardening: strict CSP/security headers and exact loopback Host
  validation prevent framing and browser DNS-rebinding access to local receipts.
- Clean CLI error handling for malformed policies; bare session-id resolution for
  `report`/`verify`/`risk`/`gate`.

### Dynamic detonation harness
- `detonate/` — run untrusted MCP servers for real inside disposable Docker
  containers (unprivileged, no host mounts), capturing egress via DNS (tcpdump,
  app-agnostic so it catches Node `fetch` that ignores HTTP_PROXY) and Driftward's
  proxy, across the whole container lifetime (so `npm postinstall` beacons are
  caught). Validated to flag a simulated exfil beacon; reputable servers read
  clean. See `detonate/README.md`.
- Fixed a Python 3.11 incompatibility in `scan_report.py` (a backslash inside an
  f-string expression — valid only on 3.12+, so the module failed to import on
  the 3.11 the project claims to support; tests had only run on 3.13).

### Security fixes (from adversarial review)
- Deep recorder now keys the process subtree on `(pid, pidversion)` with exit
  pruning, so a later process that reuses a pid is never mis-attributed to the
  agent.
- macOS: `**/.env.*` deny rules now match `.env.local` / `.env.production`
  (previously readable). Linux: `**/.env` is masked in the project tree instead
  of emitting a bogus glob path bwrap ignored; glob PATH entries are skipped.
- Proxy plain-HTTP relaying fixed (wrote to a raw socket). Seatbelt temp-file fd
  leak closed. Host classification: chat-webhook exfil hosts flagged, CDN
  content-hash hosts no longer false-positived, non-dotted IP encodings detected.

## [0.1.0] — unreleased

First working release. macOS.

### Added
- `driftward run <agent|-- cmd>` — run an AI coding agent or any command under an
  OS-enforced least-privilege policy (macOS Seatbelt), with proxy-observed egress.
- `driftward record` — observe-only mode (no fs/process sandbox); records only
  proxy-honoring egress.
- `driftward profile` — detonate a skill and generate a least-privilege policy from
  its observed egress, flagging unrecognized hosts for review.
- `driftward dashboard` — read-only, loopback-only web dashboard: overview,
  sessions, per-session detail with egress verdicts and timeline, and behavioral
  drift ("rug-pull") detection.
- `driftward doctor` — live self-test that proves enforcement actually works on the
  current machine, plus a signing round-trip and environment checks.
- `driftward verify` — check a session's tamper-evident hash chain and Ed25519 seal
  signature (optionally against an expected public key).
- `driftward report` — human-readable session receipt.
- `driftward init` — scaffold a project `.driftward.yaml`; auto-discovered by `run`.
- `driftward agents` — list supported tools and which are installed.
- First-class agent baselines: claude, codex, cursor, copilot, gemini, aider, q,
  opencode, goose.
- Ed25519-signed, hash-chained session receipts (pure standard library;
  validated against RFC 8032 test vectors).
- Minimal-YAML/JSON policy format with deny-wins semantics and path
  canonicalization (resolves the macOS `/tmp`→`/private/tmp` alias trap).

### Known gaps
- Filesystem/process recording is denial-only (comprehensive capture needs the
  Endpoint Security framework). macOS only. See docs/LIMITATIONS.md.
