# Reading scan evidence

A zero finding count says how many findings were reported. Check coverage before
drawing conclusions about the target. Driftward uses local rules and host
classification. It makes no claim about external feed freshness or lookups.

## Per-target JSON

- `static.coverage.files` lists discovered paths relative to the target.
  Inspection is asserted by the scanner. Recording the report cannot independently
  establish which checks ran. This distinction follows the [December 31 research
  revision](https://github.com/OWASP/Agentic-Evidence/pull/86/commits/74a11beffe1af90eb5c03bcb078731b84ac8f073).
- `inspected` means the applicable patterns ran. Text receives injection checks.
  Code also receives network, credential and subprocess checks. Only inspected files
  count toward `files_scanned`.
- `excluded` gives the first matching policy reason. `unavailable` records a stat
  or read failure. Unreadable directories are listed separately because their
  contents are unknown. Missing file records leave coverage unknown.
- `runtime.state` is `unobserved` for static-only scans or a missing command,
  `unavailable` for a failed run setup or unusable session, and `observed` for
  a recorded session. An empty attempt list means no recorded host events.
  Even allowed attempts do not establish successful delivery.

## Summary and compatibility

Use `coverage`, `static_references` and `runtime_attempts`. A target can contribute
to both host summaries. Each host counts once per target. Rates use all targets
as the denominator and are null without evidence for that source. Static
undeclared references require a nonempty declaration list.

The JSON envelope and existing keys remain. Legacy `static_only` counts all targets
without confirmed detonation, including unavailable runs. Legacy `top_*` rankings
can mix sources. The numeric `pct_contacting_*` fields now count runtime attempts
only, including blocked attempts. They retain a numeric zero without coverage.
Use the source-specific rates to distinguish that case from an observed zero.
