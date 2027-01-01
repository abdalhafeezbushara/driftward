# Limitations & roadmap

Driftward is honest about what is enforced vs. recorded, and what is not yet built.
Overselling is the fastest way to lose the trust the tool exists to create.

## What works today (macOS, tested)

- **Filesystem enforcement** — denied paths (credentials, `.env`, keychains) are
  unreadable/unwritable under `driftward run`, enforced by macOS Seatbelt, and
  rename-proof: every directory and link on the way to a denied path is pinned
  so the tree cannot be moved out from under its rule (item 14; `driftward
  doctor` measures it).
- **Process enforcement** — denied binaries (`ssh`, `aws`, …) cannot be exec'd.
- **Network recording + enforcement** — every egress host is recorded; unlisted
  hosts are blocked (default-deny). HTTPS is tunneled, not decrypted.
- **Tamper-evident + signed receipts** — SHA-256 hash chain, sealed with an
  Ed25519 signature (`driftward verify` checks both; validated against RFC 8032).
- **Skill profiling** — `driftward profile` time-boxes a semi-trusted skill with
  strict read/write confinement and blocked-by-default egress, then generates a
  least-privilege policy from observed attempts. Unknown code belongs in
  `detonate/`, the disposable container harness.
- **Approved behavioral integrity** — versioned manifests normalize network,
  process, filesystem, IPC, and credential capabilities. Explicitly approved
  baselines are Ed25519-signed; diffs and CI gates reject unexplained additions.
- **Multi-agent** — first-class baselines for claude, codex, cursor, copilot,
  gemini, aider, q, opencode, goose; project `.driftward.yaml` discovery.
- **Per-MCP-server principals** — `driftward mcp run <name>` runs each MCP server as
  its own confined identity (`mcp:<name>`) with its own signed baseline and
  drift; `driftward mcp wrap` routes an agent's whole MCP config through an
  authenticated parent broker. The broker snapshots exact definitions before
  the agent starts, so it cannot become a general sandbox escape. Configured env
  values are preserved without being logged, package/argument changes alter the
  behavioral identity, and MCP filesystem reads/writes are strict by default.
  Stdio servers are fully confined. A **remote (`url`) server is confined too**:
  a wrapped remote server (or `driftward mcp run <name>`) runs a sandboxed stdio↔HTTP
  bridge as the `mcp:<name>` principal with **egress locked to only its declared
  host**, so its traffic is recorded under its own identity and a rug-pulled URL
  is *blocked*, not merely logged. The bridge speaks both MCP remote transports —
  Streamable HTTP (default) and legacy two-endpoint HTTP+SSE (`transport: sse` in
  the config). An *un*wrapped remote endpoint the agent calls
  directly is still allow-listed and recorded (not bridged), so it works under
  default-deny egress without silently reaching out.
- **Signed community registry** — `driftward registry` shares and adopts reviewed
  behavior baselines for popular MCP servers/skills as Ed25519-signed, offline-
  verifiable JSON entries. Trust is deny-by-default: an entry is adopted only
  after its signer is in your trust store (`driftward registry trust <key>`), and
  adopting re-signs a local baseline (with provenance) so drift and CI gates run
  against the community profile — across any workspace. No network, no cloud.
- **Self-test** — `driftward doctor` performs a live enforcement test on the
  machine, so you can confirm the guarantees hold here.
- **Credential scoping** — named agents inherit only their registered provider
  variables; arbitrary commands get no provider credentials unless `env_allow`
  opts in.
- **Keychain-authenticated agents** — the macOS Keychain is denied by default
  (it holds every app's saved secrets). An agent that keeps its *own* login
  session there (`cursor-agent`) declares `keychain_auth`, and its baseline opens
  exactly `~/Library/Keychains/**` and nothing else — `~/.ssh`, `~/.aws`,
  `.env`, `.git-credentials`, etc. stay denied, egress stays allow-listed, and
  the env stays scrubbed, so the agent is still far below its unsandboxed
  privilege. The grant is printed at launch and shown in `driftward report`. To keep
  the keychain sealed, authenticate with an API key (`CURSOR_API_KEY`) and pass
  `driftward run --deny-keychain`.

## Known gaps (honest list)

0. **Filesystem reads are allow-by-default *unless* you pass `--strict-read`.**
   By default, reads are allowed except the credential deny-list and Driftward's
   home (agent-compatibility default). Pass `--strict-read` (or `strict_read:
   true`) to confine reads to the `read` allow-list — the project, the agent's
   config/cache dirs, and system paths — denying the user's other data
   (`~/Documents`, other repos, browser profiles). Verified live on Seatbelt: the
   agent still runs, but private home data is blocked. **This is an advanced,
   opt-in mode that needs per-agent read tuning** — real agents installed under
   `$HOME` (npm global, node scripts) and their config/cache paths must be in the
   `read` list or the agent won't launch. The runner auto-allows the agent's own
   binary + package tree; a complex agent may still stat other paths. Dogfood the
   specific agent under `--strict-read` and add what it needs. The default
   (non-strict) mode is the recommended posture for real-agent use.
   **`strict_read` without `strict_fs` confines what is at a path, not what
   can be moved to it:** Seatbelt matches the path at the time of the access,
   so an agent that may write a directory under the home (everything but the
   deny list, under the default write posture) can `mv` it into the project's
   read tree and read it there. Measured on macOS 27 with a scratch `$HOME`
   (`tests/test_rename_pinning.py`): `cat ~/Documents/diary.txt` is denied,
   `mv ~/Documents $PROJECT/d` succeeds, and the file is readable under
   `$PROJECT/d`. In 0.2.0-alpha.2 the same move reached the nested DEFAULT
   denies: `mv ~/.config $PROJECT/c` put `~/.config/gcloud` into the read
   tree, so `--strict-read` was no protection against the rename of item 14
   (measured on that tree). The pins of item 14 stop that, and only that.
   Pair `strict_read` with `strict_fs` when the point is to keep the rest of
   the home out of reach: the home is then not writable, so nothing under it
   can be moved; the denied paths themselves are pinned either way (item 14).

1. **Deep recording needs Full Disk Access (and sudo).** `driftward run --deep`
   captures comprehensive file/process activity via macOS `eslogger`, which
   requires the **terminal to have Full Disk Access** (a one-time System Settings
   grant — TCC will not let code grant it) and `sudo`. When those aren't present,
   `--deep` degrades to no deep events with a clear message; normal egress
   recording and enforcement are unaffected. The parser and pid-correlation are
   unit-tested against the real ES schema; the live capture path is thin.
2. **eslogger has no network events.** Endpoint Security exposes only UNIX-socket
   connects, not IP/DNS — so network recording is (and must be) the egress
   proxy's job. The two are complementary by design.
3. **Egress recording assumes proxy-honoring clients.** On macOS, Seatbelt pins
   egress to loopback so direct sockets fail closed. On Linux, v0.2 uses
   `HTTP_PROXY` (proxy reachable); a hard netns+socat pin is the documented next
   step. A client that neither honors the proxy nor errors could be
   under-recorded on Linux until then.
4. **Linux enforcement needs bubblewrap + user namespaces.** Where a hardened
   distro disables unprivileged userns (e.g. Ubuntu's AppArmor restriction),
   bwrap fails. `driftward run` now refuses to start the child; use
   `--allow-record-fallback` only when an explicit proxy-only fallback is
   acceptable.
5. **No TLS interior.** Driftward records *which host*, not payloads — a deliberate
   no-MITM choice. Content DLP is out of scope for the OSS core.
6. **Signing key is per-machine and local.** Good for local integrity and
   single-owner attribution; a shared-team trust root is future work.
7. **Deep recording is optional observability, not enforcement.** Capture now
   starts before the child and buffers until its pid is attached, closing the
   earlier startup race. It still depends on `eslogger`/TCC availability and can
   produce high-volume logs when every file open is requested.
8. **Linux binary-deny is best-effort.** Denied binaries are masked at their PATH
   locations; a copy dropped into the project tree or reached by an absolute path
   outside PATH is not masked (the macOS Seatbelt backend denies by basename
   regardless of location). Egress from any such binary is still proxy-recorded,
   and strict-fs limits where it can be written.
9. **Private destinations are denied by default.** The proxy resolves a host
   once, rejects non-public addresses, and dials only a validated address. Tools
   that intentionally call an intranet or local service must opt in with
   `network.allow_private: true`; doing so expands the SSRF/local-service risk.
10. **Behavior coverage depends on available telemetry.** Network attempts are
    hard-pinned to the proxy on macOS but best-effort on the current Linux
    backend. Filesystem/process drift requires `--deep`; without it, the
    manifest marks deep coverage false rather than claiming that no such
    activity occurred. Baselines are scoped to subject + workspace to avoid one
    repository teaching capabilities to another.
11. **The MCP broker must know custom config paths before launch.** Project and
    standard Claude/Cursor/VS Code/Windsurf locations are discovered
    automatically. For any other wrapped config, pass repeatable
    `driftward run --mcp-config path/to/mcp.json ...`; an unregistered definition
    fails closed. MCP config backups retain the source file's permissions.
12. **Process isolation is on only for hooked sessions.** It is measured on
    every hooked session, on the machine it runs on. The Seatbelt profile is
    allow-default with file, exec and
    network rules. By itself it does not stop a sandboxed process from
    signalling or inspecting processes outside the sandbox, or from asking for
    another process's task port. A plain `driftward run` (no hook) compiles
    that profile without the isolation block (it does get the pinned names
    and the trusted-code block of item 14). When a hook is installed
    (`runner.run(broker_hooks=...)` or `rpc_hook=...`, which is how an
    authority layer such as Signetward runs a session) the unsandboxed parent
    holds the root of authority, and the profile ends with this block:

    ```
    ;; --- process isolation (hooked sessions) ---
    (deny mach-priv-task-port)
    (allow mach-priv-task-port (target same-sandbox))
    (deny process-info*)
    (allow process-info* (target self))
    (allow process-info* (target same-sandbox))
    (deny signal)
    (allow signal (target self))
    (allow signal (target same-sandbox))
    ```

    - *Measured* (macOS 26.6, `sandbox-exec`, harmless probes only, repeated by
      `tests/test_process_isolation.py`): a sandboxed child cannot send a signal
      to its unsandboxed parent and cannot query it with `proc_pidpath`; it can
      still do both to itself and to its own children. A process in another
      sandbox, even one compiled from the identical profile (a wrapped MCP
      server, a delegated agent), cannot be signalled either: "same-sandbox"
      is the caller's own sandbox instance. The form
      `(deny signal (target others))` was also measured and does **not** deny a
      signal to the parent, which is why the block is "deny, then allow self
      and same-sandbox".
    - *The task-port rule is measured at run time, and a hooked session that
      fails the measurement does not start.* Before a hooked session starts
      its child, a sandboxed probe (`seatbelt.probe_task_ports`) asks for
      every flavour of the unsandboxed parent's task port (`task_for_pid`,
      `task_read_for_pid`, `task_inspect_for_pid`, `task_name_for_pid`) under
      the block and must be refused all four. If one is granted, or the probe
      cannot run, the session is refused exactly like a missing sandbox
      (`enforce.unavailable` with the reason, exit 125): a rule that compiles
      on some macOS version but is not enforced there cannot leave the
      seed-holding parent readable. The probe targets only its own parent,
      releases a granted port at once and does nothing with it; nothing is
      suspended, read or written. `driftward doctor` makes the same
      measurement.
    - *What the measurement shows on macOS 26.6.2:* without the block a
      sandboxed child is given its parent's **name** port and refused the
      control, read and inspect ports (the system refuses those to an
      unentitled caller with or without a sandbox). With the block all four
      are refused; the name port going from granted to refused is the
      evidence that the rule is enforced, and
      `tests/test_process_isolation.py` asserts that difference. What it does
      not show: that the block is what refuses the control and read ports on
      a system where the baseline would grant them (a caller with debugger
      entitlements, a root session, SIP off). There the run-time probe is the
      only evidence, and it fails closed. Because every hooked session
      measures its own host, no list of supported macOS versions is kept:
      a version that rejects the block makes `sandbox-exec` fail, and a
      version that accepts but does not enforce it fails the probe.
    - *Linux:* the bubblewrap backend already gives the sandbox its own process
      namespace (`--unshare-pid`); the flag changes nothing there.
    - *What it breaks:* inside a hooked session, anything that signals or
      inspects a process that is **not** the sandboxed process or one of its
      descendants gets `EPERM` ("Operation not permitted"): `kill <pid>` /
      `pkill` / `killall` aimed at a process started outside the session, a
      dev-server "is the old pid still alive?" check against a stale pid file,
      and process listings (`pgrep`, `lsof -p`, libproc calls) show or resolve
      only the session's own processes. Debuggers cannot attach to processes
      outside the sandbox. Process management of the session's own children
      (spawn, wait, signal, terminate) is unaffected. No supported agent
      profile was dogfooded under the block: `driftward run` installs no hook,
      so those agents run unhooked exactly as before; the block was exercised
      end to end with Python agents, the MCP shim, the delegate client and the
      wrapped fake MCP server (Signetward's `m0-first-denial` and
      `m1-delegation` examples).

13. **The delegate op: what a delegated session can do that its caller
    cannot.** A delegated agent session (`runner.run(agent_defs=...)`, the
    broker's `delegate` op) runs under the delegating session's configured
    policy, agent key and environment allow-list, so it reaches no host, no
    writable path and no environment variable its caller could not. Three
    limits of that statement:
    - *Reads under `strict_read`.* `runner.run` adds, for every session under
      `strict_read`, read rules for the executable it launches: the file, the
      directory that holds it (both as found on `PATH` and resolved) and, for
      a Node-installed tool, the whole `node_modules` tree. For a delegate
      that executable is the delegate's own, so a delegated session can read
      its executable's directory tree even when the caller's sandbox cannot.
      The caller can influence what the delegate runs (extra arguments when
      the definition allows them, or a program file it can write), so treat
      that directory as readable by the caller. `runner.run` prints one line
      per affected delegate before the agent starts
      (`driftward: delegate 'NAME' will be able to read ...`). To avoid the
      difference, register delegates whose executables live outside the home
      directory or inside a tree the session's policy already lists under
      `filesystem.read`.
    - *A definition pins strings, not file content.* The registered argument
      vector is fixed before the agent starts, but the program file it names
      is whatever is on disk when the delegate starts. If the calling agent
      can write that file, it chooses what the delegate executes (inside the
      same sandbox policy, with the authority the hook granted).
    - *The log grows with what the agent does.* Every refused handshake is
      one record in the delegating session's sealed log. Each record is
      bounded (a caller-supplied chain digest longer than 128 characters is
      refused and recorded as null, a `to` longer than 64 characters is
      recorded as null, a reason is cut to 512 characters), but the number of
      records is not: an agent that loops refused handshakes grows the log
      linearly, as it does with blocked connections through the proxy.
      There is no rate limit.

14. **A path rule is only as strong as the names on the way to it, and
    custody of the signing key depends on what the sandbox cannot WRITE, not
    only on what it cannot read.** Two facts, one mechanism, both handled in
    every enforced session since 0.3.0a1.
    - *Path rules follow names.* Seatbelt matches a path as it is at the time
      of the access. Measured on macOS 26 and 27 with a canary
      (`tests/test_rename_pinning.py`): with a deny on `top/mid/secret/**`
      only, a sandboxed process was refused the direct read, refused
      `mv secret secret2`, refused a hard link and a symbolic link into it,
      and **allowed `mv top/mid top/mid2`**, after which it read the canary
      as `top/mid2/secret/key.txt`. The same under `strict_fs` whenever the
      write list covered `top`. In 0.2.0-alpha.2 that applied to every
      nested deny: the defaults `~/.config/gcloud/**` (rename `~/.config`)
      and `~/.docker/config.json` (rename `~/.docker`), every user deny with
      an ancestor the agent may write, and the `$DRIFTWARD_HOME/**` deny of a
      home under an agent-writable directory (a scratch home inside the
      project). The top-level defaults (`~/.ssh`, `~/.aws`, ...) were not
      affected: their only ancestor is `~`, which the user cannot rename; the
      `**/.env` rules follow the name and were not either. `--strict-read`
      was no protection: writes stay allow-by-default under it and the
      project is read-allowed, so `mv ~/.config $PROJECT/c` moved the nested
      defaults into the read tree, where they were readable (measured on
      the 0.2.0-alpha.2 tree; item 0).
    - *So the names are pinned, for every deny, in every enforced session.*
      Every profile ends with `(deny file-write* (literal P))` for every
      ancestor directory and every symbolic link on the way to every rooted
      deny of the policy, as written and as resolved (`codepath.rule_pins`),
      after every file rule, so no write allow-list and no `strict_fs`
      re-allow reopens a name. A literal rule on a node denies renaming,
      removing, exchanging and re-pointing it and nothing else: creating,
      editing and removing entries inside a pinned directory stays allowed
      (`~/.config/newtool/x` can still be created; measured). Names that do
      not exist yet are pinned too, because creating one as a symbolic link
      would re-point the rule. There is no opt-out: a deny that holds only
      until its parent is renamed is not a deny. `driftward doctor` repeats
      the measurement ("Rename-proof denials").
    - *What the pins cost.* The agent cannot rename, remove, `chmod` or
      `touch` a pinned node itself: `~`, `~/.config`, `~/.docker`,
      `~/Library` and the ancestors of a custom `DRIFTWARD_HOME` under the
      default policy. Nothing an agent does inside those directories changes.
    - *What the pins do not cover.* The rule's own coverage: a copy the agent
      made before the session, or a file the user moved out of the denied
      tree, is not denied. And under `strict_read` without `strict_fs`,
      directories that are not denied at all: the same path-at-access-time
      semantics let an agent `mv` a readable-by-default directory from under
      its home into the project's read tree and read it there (measured on
      macOS 27 with the pins in place; item 0). `strict_fs` closes it,
      because the home is then not writable.
    - *Custody of the key.* The key is in `$DRIFTWARD_HOME`, which every
      sandbox is denied and whose ancestors are now pinned by the deny list
      itself. That is still not enough by itself: the trusted parent is
      Python code on disk, and in a session with a hook it starts further
      trusted processes on the agent's request (`mcp _serve`, `agent _serve`)
      that import that code and the hooks. An agent that can write any place
      that code is loaded from runs outside the sandbox on the next launch
      (the next `_serve`, or the user's next `driftward run`) and reads the
      key.
    - *What every enforced session does about it.* `runner.run` works out,
      before the agent starts, every place the parent and its `_serve`
      children load code from (`driftward/codepath.py`): each `sys.path` and
      `PYTHONPATH` entry (the directory of the `driftward` launcher is one),
      the user site directory, the interpreter and its prefixes, and the
      directories of already-loaded packages that are not on the path (an
      editable install). The sandbox is denied writes to all of them, after
      every write rule of the policy, so a virtual environment inside the
      project or a checkout that is the project stays read-only even though
      the project is writable; that also covers `__pycache__`, where a planted
      `.pyc` would be executed without the source being looked at; and the
      names on the way to those trees and to the home are pinned as above.
      In a hooked session the `_serve` children also get a `PYTHONPATH`
      without any spelling of the working directory, are told which trees
      are protected, and refuse to import a hook from anywhere else, before
      running it.
    - *The opt-out, and who may use it.* `protect_trusted_code: false` in the
      policy drops the trusted-code trees (not the pinned names of the deny
      list) for an UNHOOKED session; `runner.run` prints one line saying the
      sandbox may write the Python environment that runs Driftward. A session
      with a hook keeps the protection whatever the policy says, and says so:
      the layer that installed the hook holds keys in the parent and relies
      on it. The opt-out is part of `policy_sha256`.
    - *What it breaks, and the known cost.* The agent cannot change the
      Python environment its trusted parent runs from: `pip install` into
      that environment (the documented cost: install Driftward in its own
      virtual environment or with `pipx`, and give the agent its own),
      editing an editable checkout of Driftward or of the hook package,
      writing a `PYTHONPATH` directory (`PYTHONPATH=src` makes `src/`
      read-only), or writing into the directory that holds the `driftward`
      launcher (`/opt/homebrew/bin` for a Homebrew install, where
      `npm install -g` symlinks land too) fails with "Operation not
      permitted". When such a tree lies inside the working directory,
      `runner.run` names it on stderr before the agent starts.
    - *The working directory can be trusted code.* If the parent was started
      with the project on its module path (a console script started with
      `PYTHONPATH=.`, a `python -c`, a script that lives in the project), the
      project is one of the protected trees and the agent cannot write to it;
      `runner.run` says so on stderr. `python -m driftward` is no longer such
      a start: `driftward/__main__.py` removes every spelling of the working
      directory (`''`, `.`, every relative entry, the real path of the cwd)
      from the module path before it imports anything else, so the parent's
      later lazy imports (`json`, `socket`, ...) cannot resolve against the
      project and `protection()` does not list it; a `PYTHONPATH` entry that
      spells the working directory is not counted on its own either, since
      `serve_env` never hands it to a `_serve` child. What that cannot undo
      is an import that already happened: `-m` loads `runpy`, `importlib`
      and the `driftward` package itself through the unstripped path, so a
      complete `driftward/` package planted in the project IS what `python
      -m driftward` runs from there. Start the parent through its installed
      command (or `python -P -m driftward`) from a project an agent has been
      able to write.
    - *`_serve` does not start in the project.* An interpreter resolves a
      relative module-path entry against its working directory while it
      starts, before any Driftward code runs (a setuptools editable install
      appends one, and `site` then searches the whole path for
      `sitecustomize` and `usercustomize`). The broker starts `_serve` in
      `$DRIFTWARD_HOME` and `_serve` drops its relative entries before it
      enters the working directory; this holds for every session. **It does
      not cover the top-level parent**, which the user starts: do not start
      `driftward run` (or an authority layer's command) from an editable,
      development install inside a project an agent has been able to write,
      because that interpreter's own start-up resolves the relative entry
      against the project. Install the release (`pip install driftward`) for
      real use.
    - *`strict_fs` is still required for a custody claim.* The write
      protection covers Python's code locations. It does not cover shared
      libraries outside the interpreter prefix (a Homebrew `libcrypto`),
      shell start-up files, launch agents, or anything else a process with
      the user's write access can change and the user or the parent later
      executes. Under the default allow-by-default write posture a malicious
      agent can plant code in those. Only `strict_fs: true` (writes confined
      to an allow-list) removes that surface; an authority layer that keeps
      keys in the parent should require it. Under `strict_fs` the temp trees
      (`/private/tmp/**`, `/private/var/folders/**`) stay writable as trees
      (0.2.0-alpha.2 re-allowed only their directory nodes, so `mktemp`
      failed), and the deny list, the pins and the trusted code are
      re-asserted after that re-allow, so a home or a trusted tree under temp
      is still protected; `driftward doctor` checks `mktemp` under
      `strict_fs`.
    - *Linux.* A deny there is a mount, attached to the directory entry and
      not to the name, so the read bypass above does not exist in the
      bubblewrap backend: renaming an ancestor carries the mask along, the
      denied node is a mount point and cannot be renamed (EBUSY), and the
      sandbox cannot unmount. What the mount model leaves open is the old
      name (rename a directory holding a mask, create a fresh one at the old
      name), a substitution attack against a path the trusted parent keeps
      using by name; so every name on the way to a rooted deny or a trusted
      tree inside a writable tree is bound onto itself, a mount point that
      cannot move while writes inside it stay allowed (`linux.mount_pins`),
      and the trusted trees are bound read-only (`linux.readonly_targets`).
      The argument vector is unit-tested; **nothing was executed on a Linux
      host when this was written** (no Linux machine was available). The
      mount semantics are reasoning from the kernel's rename and rmdir
      checks and bubblewrap's documented capability and namespace handling;
      `driftward doctor` on a Linux host runs the same rename probe and is
      the way to make it a measurement.

15. **Development checkouts must not live on a cloud-synced volume.** With the
    checkout in iCloud Drive (Desktop & Documents sync), source files are
    evicted to placeholders and each read is a synchronous re-download:
    measured here, single file opens of 1.6 to 2.6 s and a test suite that
    used 5.5 s of CPU in 213 s of wall time. Every test that cold-starts an
    interpreter importing Driftward from the checkout then races its own
    budget. The suite's liveness bounds are generous for that reason
    (`tests/_support.py`), but the cure is a checkout under a non-synced
    path such as `~/src`.

16. **The pump pins `tools/list` one result at a time, so a paginated
    catalogue is pinned by its first page.** `mcp.tools.pinned` carries
    `sha256(canonical_json(result.tools))` of the first `tools/list` result
    the pump sees; every later `tools/list` result is hashed the same way
    and compared with the latest pin, and a difference is recorded as
    `mcp.tools.changed {old, new}` (the pin then follows the new hash, and
    `RpcContext.tools_hash` carries it from that response on). Pages are
    not assembled: a server that answers with a `nextCursor` gets its first
    page pinned, and the second page, being a different `tools` array, is
    recorded as a change. An authority layer that denies after a change
    (Signetward's `on_tools_changed: deny`) therefore denies every call
    after the second page of such a server, and a capability map signed
    over the pump's hash can pin only the first page. The pin also moves on
    `tools/list` results alone: a `notifications/tools/list_changed` is
    recorded like any notification but changes nothing until the client
    lists the catalogue again. A running hash over every page of one
    listing is on the roadmap.

## Roadmap

- Harden Linux egress with a network-namespace proxy pin.
- Handle unsolicited server-initiated GET streams in the remote MCP bridge (both
  Streamable HTTP and legacy HTTP+SSE request/response are confined today).
- Grow the reviewed-baseline registry format into a curated public registry repo,
  and add policy entries alongside behavior baselines (the signing/trust/adopt
  machinery ships today via `driftward registry`).
- Add team policy inheritance and shared organizational trust roots.
- Add Windows enforcement and shared organizational trust roots.
