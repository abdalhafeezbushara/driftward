"""Render a `driftward scan` result as a self-contained, shareable HTML finding."""

from __future__ import annotations

import html
import json

_CSS = """
:root{--bg:#0e1013;--panel:#16191e;--ink:#e8eaed;--muted:#9aa1ac;--line:#262b33;
--accent:#7d95ff;--ok:#35c66b;--bad:#ff6b6b;--warn:#f0a83c;--chip:#1e232b}
@media(prefers-color-scheme:light){:root{--bg:#f6f7f9;--panel:#fff;--ink:#1a1d21;
--muted:#6b7280;--line:#e5e7eb;--accent:#5d7cff;--ok:#16a34a;--bad:#dc2626;
--warn:#d97706;--chip:#eef1f5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:880px;margin:0 auto;padding:40px 22px 80px}
h1{font-size:30px;letter-spacing:-.5px;margin:.2em 0}
h2{font-size:17px;margin:34px 0 12px}.sub{color:var(--muted);margin-top:0}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin:24px 0}
@media(max-width:640px){.stats{grid-template-columns:1fr 1fr}}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px}
.stat .n{font-size:32px;font-weight:800;letter-spacing:-1px}
.stat .n.bad{color:var(--bad)}.stat .n.warn{color:var(--warn)}
.stat .l{color:var(--muted);font-size:12.5px;text-transform:uppercase;letter-spacing:.04em}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;
border-bottom:1px solid var(--line);font-size:13.5px}
th{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.04em}
td{overflow-wrap:anywhere}tr:last-child td{border-bottom:0}.mono{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700}
.pill.crit{background:var(--bad);color:#fff}.pill.high{background:rgba(255,107,107,.15);color:var(--bad)}
.pill.med{background:rgba(240,168,60,.15);color:var(--warn)}.pill.low{background:var(--chip);color:var(--muted)}
.tag{display:inline-block;background:var(--chip);color:var(--muted);border-radius:6px;
padding:1px 7px;margin:1px;font-size:11px}.tag.bad{color:var(--bad)}
.foot{color:var(--muted);font-size:12.5px;margin-top:40px;border-top:1px solid var(--line);padding-top:16px}
"""


def _stat(n, label, kind=""):
    return (f'<div class="card stat"><div class="n {kind}">{html.escape(str(n))}</div>'
            f'<div class="l">{html.escape(label)}</div></div>')


def _lvl(level):
    return {"critical": "crit", "high": "high", "medium": "med"}.get(level, "low")


def _coverage(agg: dict) -> str:
    coverage = agg.get("coverage")
    if not coverage:
        return '<p>File coverage and runtime evidence sources are unknown in this older report.</p>'
    files, runs = coverage["static"], coverage["runtime"]
    reasons = ", ".join(f"{html.escape(k)} ({n})" for k, n in sorted(coverage["reasons"].items()))
    reasons = f"<p>Skipped or unavailable paths · {reasons}</p>" if reasons else ""
    gaps = files["unreadable_directories"]
    warning = f"<p>Unreadable directories with unknown contents · {gaps}</p>" if gaps else ""
    return f"""
<div class="card"><b>Static coverage asserted by the scanner</b>
<p>{files['inspected']} inspected paths ({files['code_inspected']} with code rules),
{files['excluded']} excluded, {files['unavailable']} unavailable.</p>
{warning}
<p>Targets with no inspected files · {files['targets_without_inspection']}<br>
Targets with unknown file coverage · {files['unknown_targets']}</p>
{reasons}
<b>Runtime evidence</b>
<p>{runs['observed']} observed, {runs['unobserved']} unobserved,
{runs['unavailable']} unavailable, {runs['unknown']} unknown.</p>
A recorded report does not independently verify the inspection. Zero findings do not establish safety.</div>"""


def render_html(agg: dict, title: str = "AI Agent Skill Behavior Scan") -> str:
    t = html.escape(title)
    files = agg.get("coverage", {}).get("static", {})

    def static_rate(key, count):
        if not agg[key] and not files.get(count):
            return "—"
        return f"{agg[key]}%"

    stats = "".join([
        _stat(agg["total"], "targets"),
        _stat(static_rate("pct_credential_refs", "code_inspected"), "static credential path references"),
        _stat(static_rate("pct_injection_patterns", "inspected"), "static injection patterns"),
    ])

    def host_table(label, data):
        # Each ranking is capped independently. Do not turn a missing rank
        # into a claim that a host had zero flags.
        columns = [dict(data.get("top_" + k, [])) for k in ("hosts", "undisclosed", "suspicious")]
        hosts = dict.fromkeys(h for column in columns for h in column)
        rows = []
        for host in hosts:
            cells = "".join(f"<td>{html.escape(str(column.get(host, '—')))}</td>"
                            for column in columns)
            rows.append(f'<tr><td class="mono">{html.escape(host)}</td>{cells}</tr>')
        subtitle = ""
        if "pct_hosts" in data:
            if data["pct_hosts"] is None:
                return f"<h2>{label}</h2><p>No coverage recorded for this source.</p>"
            subtitle = (f"<p>{data['pct_hosts']}% of targets with hosts · "
                        f"{data['pct_undisclosed']}% with undeclared hosts · "
                        f"{data['pct_suspicious']}% with suspicious hosts</p>")
        body = "".join(rows) or '<tr><td colspan="4">No entries reported</td></tr>'
        return (f'<h2>{label}</h2>{subtitle}<div class="card"><table><thead><tr>'
                '<th>Host</th><th>Targets</th><th>Undeclared</th><th>Suspicious</th>'
                f'</tr></thead><tbody>{body}</tbody></table></div>')

    if "static_references" in agg and "runtime_attempts" in agg:
        hosts = host_table("Static URL references", agg["static_references"])
        hosts += host_table("Recorded runtime attempts", agg["runtime_attempts"])
    else:
        hosts = host_table("Host signals — source unknown", agg)

    def _tags(items, cls):
        if not items:
            return '<span class="muted">—</span>'
        return "".join('<span class="' + cls + '">' + html.escape(x) + '</span>' for x in items)

    def _offender_row(o):
        return (
            "<tr><td>" + html.escape(o["name"]) + "</td>"
            + '<td><span class="pill ' + _lvl(o["level"]) + '">'
            + html.escape(str(o["risk"])) + " " + html.escape(o["level"]) + "</span></td>"
            + "<td>" + html.escape(o.get("host_basis", "unknown") or "—") + "</td>"
            + "<td>" + _tags(o["undisclosed"][:5], "tag") + "</td>"
            + "<td>" + _tags((o["suspicious"] + o["injection"])[:4], "tag bad") + "</td></tr>")

    offenders = "".join(_offender_row(o) for o in agg["worst_offenders"]) \
        or '<tr><td class="muted" colspan="5">No entries reported</td></tr>'

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>{t}</title>
<style>{_CSS}</style></head><body><div class="wrap">
<h1>{t}</h1>
<p class="sub">Percentages count targets with reported signals across the whole corpus.
Static URL references come from code. Only targets with a declared list can have
undisclosed static references. Runtime attempts include allowed, warned and
blocked events. None of these establishes a successful connection.</p>
<div class="stats">{stats}</div>
{_coverage(agg)}
{hosts}
<p class="sub">Each host column counts distinct targets and lists its top 15 hosts.
A dash means no entry in that ranking.</p>
<h2>Highest-risk skills</h2>
<div class="card"><table><thead><tr><th>Skill</th><th>Risk</th><th>Host source</th>
<th>Undeclared hosts</th><th>Flags</th></tr></thead>
<tbody>{offenders}</tbody></table></div>

<div class="foot">Generated by <b>Driftward</b> · {agg['detonated']} of {agg['total']}
targets reported as detonated. See JSON for per-target evidence where recorded.</div>
</div></body></html>"""


def render_json(agg: dict, results: list[dict]) -> str:
    return json.dumps({"summary": agg, "results": results}, indent=2)
