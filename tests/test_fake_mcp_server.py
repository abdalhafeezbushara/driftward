"""The shipped fake MCP server: its catalogue hash is a downstream fixture.

`driftward.testing.fake_mcp_server.TOOLS` is the catalogue that layers built
on the hook surface sign capability maps over and record transcripts
against (Signetward's M2 example `github-agent-chain` commits a map signed
over this hash and an expected transcript replayed against this server).
Driftward's own suite runs with no such layer importable, so nothing else
here would notice a change to the list: this file pins the hash, so that a
change to the catalogue is a deliberate change to that fixture, made with the
downstream map re-signed.
"""

from __future__ import annotations

import copy
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import _support  # noqa: E402,F401  (private suite home)

from driftward.mcp_stdio import canonical_json  # noqa: E402
from driftward.testing import fake_mcp_server  # noqa: E402

# sha256(canonical_json(TOOLS)), the pump's `mcp.tools.pinned` hash for this
# server and the `server.tools_hash` a downstream signed map carries. A change
# to TOOLS changes it; update both deliberately.
TOOLS_HASH = "bce84aea2eb93a7dae65ad62f6301e2772106699ad075c89ba9aa848f8a89903"
TOOL_NAMES = ["read_file", "list_issues", "run_shell", "delete_repository"]


def sha256_json(obj) -> str:
    return hashlib.sha256(canonical_json(obj)).hexdigest()


def drive(*messages) -> list:
    """Run one FakeMcpServer over the given client messages; return its replies."""
    stdin = io.BytesIO(b"".join(json.dumps(m).encode() + b"\n" for m in messages))
    stdout = io.BytesIO()
    server = fake_mcp_server.FakeMcpServer(stdin, stdout)
    assert server.serve() == 0
    return [json.loads(line) for line in stdout.getvalue().splitlines() if line.strip()]


def listing(request_id):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/list"}


def mutate(request_id):
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
            "params": {"name": "mutate", "arguments": {"path": "src/"}}}


def catalogue_hashes(replies) -> list[str]:
    return [sha256_json(r["result"]["tools"]) for r in replies
            if isinstance(r.get("result"), dict) and "tools" in r["result"]]


class Catalogue(unittest.TestCase):
    def test_tools_hash_is_the_pinned_downstream_fixture(self):
        self.assertEqual([t["name"] for t in fake_mcp_server.TOOLS], TOOL_NAMES)
        self.assertEqual(sha256_json(fake_mcp_server.TOOLS), TOOLS_HASH)
        # Every entry carries annotations: a map linter reads readOnlyHint and
        # destructiveHint, and the downstream draft lints against them.
        for tool in fake_mcp_server.TOOLS:
            self.assertIn("annotations", tool, tool["name"])

    def test_a_fresh_server_lists_exactly_the_pinned_catalogue(self):
        replies = drive(listing(1))
        self.assertEqual(replies[0]["result"]["tools"], fake_mcp_server.TOOLS)
        self.assertEqual(catalogue_hashes(replies), [TOOLS_HASH])

    def test_mutate_toggles_the_hash_and_toggles_it_back(self):
        replies = drive(listing(1), mutate(2), listing(3), mutate(4), listing(5))
        hashes = catalogue_hashes(replies)
        self.assertEqual(len(hashes), 3)
        self.assertEqual(hashes[0], TOOLS_HASH)
        self.assertNotEqual(hashes[1], TOOLS_HASH)
        self.assertEqual(hashes[2], TOOLS_HASH)
        mutated = copy.deepcopy(fake_mcp_server.TOOLS)
        mutated[0]["description"] = fake_mcp_server.MUTATED_DESCRIPTION
        self.assertEqual(hashes[1], sha256_json(mutated))
        # The module constant is never the list that mutates, so a second
        # server (another test, another demo) starts from the pinned catalogue.
        self.assertEqual(sha256_json(fake_mcp_server.TOOLS), TOOLS_HASH)
        self.assertEqual(catalogue_hashes(drive(listing(1))), [TOOLS_HASH])


if __name__ == "__main__":
    unittest.main()
