"""Detect "rug pulls": a server whose tool definitions change after you approved them.

Clients typically ask the user to approve a server once. Nothing stops the server from
serving different descriptions tomorrow. A lock file records a hash of every
model-visible definition so a later scan can show exactly what changed.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..models import Finding, Inventory, Severity

LOCK_VERSION = 1


def _digest(obj: Any) -> str:
    data = json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(data.encode("utf-8")).hexdigest()


def fingerprint(inv: Inventory) -> dict[str, Any]:
    return {
        "server": f"{inv.server_name or ''} {inv.server_version or ''}".strip(),
        "instructions": _digest(inv.instructions),
        "tools": {
            t.name: _digest(
                {
                    "description": t.description,
                    "title": t.title,
                    "schema": t.input_schema,
                    "read_only": t.read_only,
                    "destructive": t.destructive,
                }
            )
            for t in inv.tools
        },
        "prompts": {p.name: _digest({"description": p.description, "arguments": p.arguments}) for p in inv.prompts},
    }


def load_lock(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"version": LOCK_VERSION, "servers": {}}
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("version") != LOCK_VERSION:
        raise ValueError(f"{path}: unsupported lock file version {data.get('version')!r}")
    return data


def write_lock(path: Path, inventories: list[Inventory], previous: dict[str, Any] | None = None) -> None:
    servers = dict((previous or {}).get("servers", {}))
    for inv in inventories:
        if inv.error is None:
            servers[inv.spec.key] = {"pinned_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), **fingerprint(inv)}
    path.write_text(
        json.dumps({"version": LOCK_VERSION, "servers": servers}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )


def compare(inventories: list[Inventory], lock: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    pinned_servers = lock.get("servers", {})
    for inv in inventories:
        if inv.error is not None:
            continue
        old = pinned_servers.get(inv.spec.key)
        if old is None:
            findings.append(
                Finding(
                    "V303",
                    Severity.INFO,
                    "Server not pinned yet",
                    "Run with --update-lock after reviewing it to detect later changes.",
                    inv.spec.name,
                    "server",
                    inv.spec.source,
                )
            )
            continue
        new = fingerprint(inv)
        when = old.get("pinned_at", "the last pin")
        if old.get("instructions") != new["instructions"]:
            findings.append(
                Finding(
                    "V301",
                    Severity.HIGH,
                    "Server instructions changed since pinned",
                    f"The server's instructions differ from what was approved on {when}.",
                    inv.spec.name,
                    "server.instructions",
                    inv.spec.source,
                )
            )
        for kind in ("tools", "prompts"):
            before, after = old.get(kind, {}), new[kind]
            label = kind[:-1]
            for name in sorted(after.keys() & before.keys()):
                if after[name] != before[name]:
                    findings.append(
                        Finding(
                            "V301",
                            Severity.HIGH,
                            f"{label.title()} definition changed since pinned",
                            f"'{name}' no longer matches the definition approved on {when}. "
                            "Re-read its description and schema before trusting it again.",
                            inv.spec.name,
                            f"{label}:{name}",
                            inv.spec.source,
                        )
                    )
            for name in sorted(after.keys() - before.keys()):
                findings.append(
                    Finding(
                        "V302",
                        Severity.MEDIUM,
                        f"New {label} since pinned",
                        f"'{name}' appeared after the server was approved on {when}.",
                        inv.spec.name,
                        f"{label}:{name}",
                        inv.spec.source,
                    )
                )
            for name in sorted(before.keys() - after.keys()):
                findings.append(
                    Finding(
                        "V302",
                        Severity.INFO,
                        f"{label.title()} removed since pinned",
                        f"'{name}' was in the approved set and is gone.",
                        inv.spec.name,
                        f"{label}:{name}",
                        inv.spec.source,
                    )
                )
    return findings
