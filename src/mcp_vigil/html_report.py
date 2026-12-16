"""A single self-contained HTML report: no scripts, no external assets, safe to attach to a ticket."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from html import escape

from . import __version__
from .models import Finding, Inventory, Severity
from .rules import RULES

CSS = """
:root{--ink:#16181d;--muted:#5b616e;--ground:#fbfaf7;--panel:#f0eee8;
--crit:#9b1c1c;--high:#c2410c;--med:#a16207;--low:#1d4ed8;--info:#4b5563}
*{box-sizing:border-box}body{margin:0;background:var(--ground);color:var(--ink);
font:16px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:48px 24px 96px}
h1{font-size:40px;line-height:1.05;letter-spacing:-.02em;margin:0 0 8px}
h2{font-size:24px;margin:56px 0 16px}p.lede{color:var(--muted);margin:0 0 32px}
.totals{display:flex;flex-wrap:wrap;gap:12px;margin:0 0 8px}
.total{background:var(--panel);padding:16px 20px;min-width:120px}
.total b{display:block;font-size:32px;line-height:1}
.sev{display:inline-block;padding:2px 10px;color:#fff;font-size:14px;font-weight:600}
.critical{background:var(--crit)}.high{background:var(--high)}.medium{background:var(--med)}
.low{background:var(--low)}.info{background:var(--info)}
table{border-collapse:collapse;width:100%}td,th{text-align:left;vertical-align:top;padding:10px 12px}
tbody tr:nth-child(odd){background:var(--panel)}th{font-size:14px;color:var(--muted)}
code{font:14px ui-monospace,monospace;word-break:break-word}
.evidence{display:block;margin-top:6px;color:var(--muted)}
.clean{background:#e6f2ea;padding:20px}
footer{margin-top:64px;color:var(--muted);font-size:14px}
"""


def _sev(s: Severity) -> str:
    return f'<span class="sev {s.label}">{s.label}</span>'


def render_html(findings: list[Finding], inventories: list[Inventory], server_count: int) -> str:
    counts = Counter(f.severity for f in findings)
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        "<title>mcp-vigil report</title><style>" + CSS + "</style></head><body><main>",
        "<h1>MCP security report</h1>",
        f"<p class='lede'>{server_count} server(s) checked, {len(findings)} finding(s). "
        f"Generated {now} by mcp-vigil {escape(__version__)}.</p>",
        "<div class='totals'>",
    ]
    for sev in sorted(Severity, reverse=True):
        out.append(f"<div class='total'><b>{counts.get(sev, 0)}</b>{_sev(sev)}</div>")
    out.append("</div>")

    if inventories:
        out.append(
            "<h2>Servers</h2><table><thead><tr><th>Server</th><th>Reported as</th>"
            "<th>Tools</th><th>Prompts</th><th>Status</th></tr></thead><tbody>"
        )
        for inv in inventories:
            status = escape(inv.error) if inv.error else "connected"
            out.append(
                f"<tr><td>{escape(inv.spec.name)}</td><td>{escape(inv.server_name or '')} "
                f"{escape(inv.server_version or '')}</td><td>{len(inv.tools)}</td>"
                f"<td>{len(inv.prompts)}</td><td>{status}</td></tr>"
            )
        out.append("</tbody></table>")

    out.append("<h2>Findings</h2>")
    if not findings:
        out.append("<p class='clean'>Nothing found at the selected severity.</p>")
    else:
        out.append(
            "<table><thead><tr><th>Severity</th><th>Rule</th><th>Server</th><th>Where and what</th></tr></thead><tbody>"
        )
        for f in sorted(findings, key=lambda f: (-f.severity, f.server, f.rule_id, f.location)):
            evidence = f"<code class='evidence'>{escape(f.evidence)}</code>" if f.evidence else ""
            out.append(
                f"<tr><td>{_sev(f.severity)}</td><td><b>{escape(f.rule_id)}</b><br>{escape(f.title)}</td>"
                f"<td>{escape(f.server)}</td><td><code>{escape(f.location)}</code><br>"
                f"{escape(f.message)}{evidence}</td></tr>"
            )
        out.append("</tbody></table>")

    used = sorted({f.rule_id for f in findings})
    if used:
        out.append("<h2>Rules in this report</h2><table><tbody>")
        for rid in used:
            out.append(
                f"<tr><td><b>{escape(rid)}</b></td><td>{escape(RULES.get(rid, ''))}</td>"
                f"<td><a href='https://github.com/ozgurcanyildiz/mcp-vigil#{rid.lower()}'>details</a></td></tr>"
            )
        out.append("</tbody></table>")
    out.append(
        "<footer>Evidence is shown escaped and with hidden characters made visible; "
        "secrets are masked.</footer></main></body></html>"
    )
    return "\n".join(out)
