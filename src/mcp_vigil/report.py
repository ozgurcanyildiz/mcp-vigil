"""Render findings as a terminal report, JSON, or SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .models import Finding, Inventory, Severity
from .rules import RULES

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"


def use_color(stream: TextIO) -> bool:
    return stream.isatty() and "NO_COLOR" not in os.environ


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.server, -f.severity, f.rule_id, f.location))


def render_text(
    findings: list[Finding],
    inventories: list[Inventory],
    server_count: int,
    stream: TextIO | None = None,
    color: bool | None = None,
) -> None:
    stream = stream or sys.stdout
    color = use_color(stream) if color is None else color

    def c(code: str, text: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    by_server: dict[str, list[Finding]] = {}
    for f in sort_findings(findings):
        by_server.setdefault(f.server, []).append(f)
    inv_by_name = {inv.spec.name: inv for inv in inventories}

    for server, items in by_server.items():
        inv = inv_by_name.get(server)
        meta = ""
        if inv and inv.error is None:
            meta = c(DIM, f"  {len(inv.tools)} tools, {len(inv.prompts)} prompts, {len(inv.resources)} resources")
        print(f"\n{c(BOLD, server)}{meta}", file=stream)
        for f in items:
            tag = c(COLORS[f.severity], f" {f.severity.label.upper():<8}")
            print(f"  {tag} {c(BOLD, f.rule_id)} {f.title}", file=stream)
            print(f"           {c(DIM, f.location)}", file=stream)
            print(f"           {f.message}", file=stream)
            if f.evidence:
                print(f"           {c(DIM, '› ' + f.evidence)}", file=stream)

    counts = Counter(f.severity for f in findings)
    parts = [c(COLORS[s], f"{counts[s]} {s.label}") for s in sorted(counts, reverse=True)]
    clean = server_count - len({f.server for f in findings if f.severity > Severity.INFO})
    summary = ", ".join(parts) if parts else "no findings"
    print(
        f"\n{c(BOLD, 'mcp-vigil')}: {server_count} server(s) scanned, {summary}; {clean} without issues.", file=stream
    )


def render_json(findings: list[Finding], inventories: list[Inventory]) -> str:
    return json.dumps(
        {
            "tool": "mcp-vigil",
            "version": __version__,
            "servers": [
                {
                    "name": inv.spec.name,
                    "source": inv.spec.source,
                    "transport": inv.spec.transport,
                    "reached": inv.error is None,
                    "error": inv.error,
                    "tools": [t.name for t in inv.tools],
                    "prompts": [p.name for p in inv.prompts],
                    "resources": [r.uri for r in inv.resources],
                }
                for inv in inventories
            ],
            "findings": [f.as_dict() for f in sort_findings(findings)],
        },
        indent=2,
        ensure_ascii=False,
    )


SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
SECURITY_SCORE = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def _artifact_uri(source: str, base: Path) -> str | None:
    if source.startswith("<"):
        return None
    path = Path(source)
    try:
        return path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return path.resolve().as_uri()


def render_sarif(findings: list[Finding], base: Path | None = None) -> str:
    base = base or Path.cwd()
    used = sorted({f.rule_id for f in findings})
    worst = {r: max((f.severity for f in findings if f.rule_id == r), default=Severity.INFO) for r in used}
    rules: list[dict[str, Any]] = [
        {
            "id": r,
            "name": RULES.get(r, r).replace(" ", ""),
            "shortDescription": {"text": RULES.get(r, r)},
            "helpUri": f"https://github.com/ozgurcanyildiz/mcp-vigil#{r.lower()}",
            "properties": {"tags": ["security", "mcp"], "security-severity": SECURITY_SCORE[worst[r]]},
        }
        for r in used
    ]
    results = []
    for f in sort_findings(findings):
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "ruleIndex": used.index(f.rule_id),
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"[{f.server}] {f.title}: {f.message}" + (f" ({f.evidence})" if f.evidence else "")},
            "properties": {"severity": f.severity.label, "server": f.server},
        }
        # SARIF puts logicalLocations inside a location object, never directly on the result.
        location: dict[str, Any] = {
            "logicalLocations": [{"name": f.location, "fullyQualifiedName": f"{f.server}/{f.location}"}]
        }
        uri = _artifact_uri(f.source, base)
        if uri:
            location["physicalLocation"] = {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}
        result["locations"] = [location]
        results.append(result)
    return json.dumps(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "mcp-vigil",
                            "version": __version__,
                            "informationUri": "https://github.com/ozgurcanyildiz/mcp-vigil",
                            "rules": rules,
                        }
                    },
                    "results": results,
                }
            ],
        },
        indent=2,
        ensure_ascii=False,
    )
