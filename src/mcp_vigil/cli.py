"""Command line interface."""

from __future__ import annotations

import argparse
import shlex
import sys
from pathlib import Path

import anyio

from . import __version__
from .config import ConfigError, candidate_paths, discover, parse_config, spec_from_command, spec_from_url
from .models import Finding, Inventory, ServerSpec, Severity
from .report import render_json, render_sarif, render_text
from .rules import RULES, compare_lock, run_config_rules, run_tool_rules
from .rules.pinning import load_lock, write_lock
from .scanner import inspect_all

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
DEFAULT_LOCK = "mcp-vigil.lock.json"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="mcp-vigil",
        description="Security scanner for Model Context Protocol (MCP) servers and client configs.",
    )
    p.add_argument("--version", action="version", version=f"mcp-vigil {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="scan MCP client configs and (optionally) the servers they start")
    s.add_argument(
        "configs",
        nargs="*",
        type=Path,
        help="config files to scan (default: every known client config found on this machine)",
    )
    s.add_argument(
        "--connect",
        action="store_true",
        help="start/reach each server and inspect its tools. This RUNS the configured commands.",
    )
    s.add_argument(
        "--stdio",
        metavar="CMD",
        action="append",
        default=[],
        help='inspect one stdio server, e.g. --stdio "python server.py" (implies --connect)',
    )
    s.add_argument("--url", action="append", default=[], help="inspect one Streamable HTTP server (implies --connect)")
    s.add_argument("--server", action="append", default=[], metavar="NAME", help="only scan servers with this name")
    s.add_argument("-f", "--format", choices=("text", "json", "sarif", "html"), default="text")
    s.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    s.add_argument("--min-severity", default="low", help="hide findings below this level (default: low)")
    s.add_argument(
        "--fail-on",
        default="high",
        help="exit with status 1 if any finding is at or above this level (default: high; 'none' to never fail)",
    )
    s.add_argument("--lock", type=Path, help=f"compare tool definitions against a lock file (e.g. {DEFAULT_LOCK})")
    s.add_argument("--update-lock", action="store_true", help="write the current definitions to the lock file")
    s.add_argument("--timeout", type=float, default=20.0, help="seconds to wait for each server (default: 20)")
    s.add_argument("--no-color", action="store_true")

    sub.add_parser("discover", help="list the MCP client config files this machine has")
    sub.add_parser("rules", help="list the rules mcp-vigil checks")
    return p


def collect_specs(args: argparse.Namespace) -> list[ServerSpec]:
    specs: list[ServerSpec] = []
    explicit_targets = bool(args.stdio or args.url)
    paths = list(args.configs) or ([] if explicit_targets else discover())
    for path in paths:
        specs.extend(parse_config(path))
    specs += [spec_from_command(shlex.split(cmd)) for cmd in args.stdio]
    specs += [spec_from_url(url) for url in args.url]
    specs = _unique_names(specs)
    if args.server:
        wanted = set(args.server)
        specs = [s for s in specs if s.name in wanted or s.name.split(":")[-1] in wanted]
    return specs


def _unique_names(specs: list[ServerSpec]) -> list[ServerSpec]:
    """Two servers with the same name would merge in reports and lock files: suffix the later ones."""
    from dataclasses import replace

    seen: dict[str, int] = {}
    out = []
    for spec in specs:
        n = seen.get(spec.name, 0) + 1
        seen[spec.name] = n
        out.append(spec if n == 1 else replace(spec, name=f"{spec.name}#{n}"))
    return out


def run_scan(args: argparse.Namespace) -> int:
    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
        specs = collect_specs(args)
    except (ConfigError, ValueError) as exc:
        print(f"mcp-vigil: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if not specs:
        print("mcp-vigil: no MCP servers found. Pass a config file, --stdio or --url.", file=sys.stderr)
        return EXIT_ERROR

    findings: list[Finding] = []
    for spec in specs:
        findings += run_config_rules(spec)

    inventories: list[Inventory] = []
    connect = args.connect or bool(args.stdio or args.url)
    if connect:
        inventories = anyio.run(inspect_all, specs, args.timeout)
        for inv in inventories:
            if inv.error:
                findings.append(
                    Finding(
                        "V900",
                        Severity.LOW,
                        "Server could not be inspected",
                        f"Static checks ran, but the server's tools were not reached: {inv.error}",
                        inv.spec.name,
                        "server",
                        inv.spec.source,
                    )
                )
        findings += run_tool_rules(inventories)
        lock_path = args.lock or (Path(DEFAULT_LOCK) if args.update_lock else None)
        if lock_path:
            try:
                lock = load_lock(lock_path)
            except (ValueError, OSError) as exc:
                print(f"mcp-vigil: {exc}", file=sys.stderr)
                return EXIT_ERROR
            if args.update_lock:
                write_lock(lock_path, inventories, lock)
                print(
                    f"mcp-vigil: pinned {sum(i.error is None for i in inventories)} server(s) in {lock_path}",
                    file=sys.stderr,
                )
            else:
                findings += compare_lock(inventories, lock)
    elif args.lock or args.update_lock:
        print("mcp-vigil: --lock/--update-lock need --connect", file=sys.stderr)
        return EXIT_ERROR

    shown = [f for f in findings if f.severity >= min_sev]
    if args.format == "json":
        text = render_json(shown, inventories)
    elif args.format == "sarif":
        text = render_sarif(shown)
    elif args.format == "html":
        from .html_report import render_html

        text = render_html(shown, inventories, len(specs))
    else:
        text = None

    if text is not None:
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        else:
            print(text)
    elif args.output:
        with args.output.open("w", encoding="utf-8") as fh:
            render_text(shown, inventories, len(specs), fh, color=False)
    else:
        render_text(shown, inventories, len(specs), color=False if args.no_color else None)
        if not connect:
            print(
                "Static checks only. Add --connect to inspect the tools each server exposes "
                "(this starts the configured server commands).",
                file=sys.stderr,
            )

    if fail_on is not None and any(f.severity >= fail_on for f in findings):
        return EXIT_FINDINGS
    return EXIT_OK


def run_discover() -> int:
    found = set(discover())
    for path in candidate_paths():
        mark = "found  " if path in found else "missing"
        detail = ""
        if path in found:
            try:
                detail = f"  ({len(parse_config(path))} servers)"
            except ConfigError as exc:
                detail = f"  (unreadable: {exc})"
        print(f"{mark}  {path}{detail}")
    return EXIT_OK


def run_rules() -> int:
    for rule_id, title in RULES.items():
        print(f"{rule_id}  {title}")
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "scan":
        return run_scan(args)
    if args.command == "discover":
        return run_discover()
    return run_rules()


if __name__ == "__main__":
    sys.exit(main())
