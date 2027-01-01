# Contributing to Driftward

Thanks for helping make AI agents safer to run. Driftward has two firm principles;
everything else is negotiable.

1. **Standard library only.** Driftward has zero runtime dependencies and that is a
   feature — it installs anywhere Python 3.11+ runs, and a security tool with no
   dependency supply chain is easier to trust. Do not add a third-party runtime
   dependency. (Dev-only tooling in `pip install .[dev]` is fine.)
2. **Never oversell enforcement.** If a change records something, say recorded.
   If it enforces, prove it with a test that a denied action is actually blocked.
   Honesty about limits is the product.

## Getting started

```bash
git clone <your-fork>
cd driftward
python3 -m venv .venv && .venv/bin/pip install -e .
python3 -m unittest discover -s tests -v
python3 -m driftward doctor
```

Use `python3 -m driftward ...` during development. Note that `python -m` puts
the current directory on the module path, which makes it trusted code: an
enforced session started that way from a project cannot write that project
(`runner.run` says so on stderr; `docs/LIMITATIONS.md` item 14). Start the
agent's sessions through the installed `driftward` command, or with
`python3 -P -m driftward`, from a project that is not on the module path.

**Pick a Python 3.11+ interpreter explicitly.** `make test` refuses an older
one with a message, because the failure mode is misleading otherwise: on
macOS a shell whose `PATH` lists `/usr/bin` before Homebrew runs Xcode's
Python 3.9 as `python3`, and under 3.9 the trusted-parent launcher's
`python -P` is an unknown option, so every `_serve`, delegate and end-to-end
test times out and the suite reports ten failures after four minutes (a
false red, measured). Every Makefile target takes `PYTHON=`:

```bash
make test PYTHON=/opt/homebrew/bin/python3
```

Clone to a path that is **not cloud-synced** (not iCloud Desktop/Documents,
Dropbox or OneDrive; `~/src` is fine). On a synced volume the source files are
evicted to placeholders, every open becomes a download, and the tests that
cold-start an interpreter from the checkout take minutes instead of seconds.

The suite runs against a private scratch home (`tests/_support.py`), never
your `~/.driftward`. A test case that needs its own home sets `DRIFTWARD_HOME`
in `setUp` and **restores the previous value** in `tearDown`
(`_support.use_home` / `_support.restore_home`); deleting the variable sends
every later test to the real home.

## Good first contributions

- **Agent baselines** (`driftward/agents.py`) — add or refine the egress allow-list
  for a coding agent. Ground it: run `driftward record <tool>` and read the report.
- **Skill policies** (`policies/skills/*.yaml`) — a reviewed least-privilege
  policy for a popular skill or MCP server. Include how you derived it.
- **Docs and examples.**

## Larger work

The high-value items are in [docs/FEATURES.md](docs/FEATURES.md): the Endpoint
Security recorder (complete filesystem capture), the Linux backend, and live
approvals. Open an issue to discuss before a big change.

## Tests are required for behavior

Any change to enforcement, recording, policy parsing, or signing needs a test.
The bar for an enforcement change is a test that shows the *dangerous* action
failing under the sandbox and the *safe* action still working. See
`tests/test_warden.py` for the pattern. Bounds on subprocesses, threads and
sockets are liveness bounds: use `_support.LIVENESS_S`, never a short literal.

## Style

Match the surrounding code. Type hints, small functions, comments only where the
code cannot explain itself. Run the suite before opening a PR.
