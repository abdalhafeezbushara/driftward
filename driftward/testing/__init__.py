"""Test doubles for the hook surface, shipped so downstream layers share them.

`driftward.testing.fake_mcp_server` is the one scriptable stdio MCP server
used by Driftward's own pump and broker tests, by layers built on the hook
surface (Signetward) and by their demos. Shipping it in the package, rather
than copying it into each test tree, keeps every suite and demo on the same
protocol behaviour; a change here is a change for all of them at once.

Nothing in this package is imported by Driftward at runtime, and it executes
nothing: every "destructive" tool only echoes its arguments back.
"""
