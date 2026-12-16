"""Find and parse the MCP client config files that declare servers.

Supported layouts (all JSON):

* Claude Desktop      ``{"mcpServers": {name: entry}}``
* Claude Code         ``~/.claude.json`` (top-level and per-project ``mcpServers``) and ``.mcp.json``
* Cursor / Windsurf   ``{"mcpServers": {...}}``
* VS Code             ``.vscode/mcp.json`` with ``{"servers": {...}}``

An entry is either a stdio server (``command``/``args``/``env``/``cwd``) or a remote
server (``url`` or ``serverUrl``, optional ``headers``).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from .models import ServerSpec


class ConfigError(Exception):
    pass


def candidate_paths(cwd: Path | None = None, home: Path | None = None) -> list[Path]:
    """Well-known config locations for the current platform, user-level then project-level."""
    home = home or Path.home()
    cwd = cwd or Path.cwd()
    paths = [
        home / ".claude.json",
        home / ".cursor" / "mcp.json",
        home / ".codeium" / "windsurf" / "mcp_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]
    if sys.platform == "darwin":
        paths.append(home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
    appdata = os.environ.get("APPDATA")
    if appdata:
        paths.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
    paths += [cwd / ".mcp.json", cwd / ".cursor" / "mcp.json", cwd / ".vscode" / "mcp.json"]
    # Keep order, drop duplicates (cwd may be home).
    seen: set[Path] = set()
    unique = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def discover(cwd: Path | None = None, home: Path | None = None) -> list[Path]:
    return [p for p in candidate_paths(cwd, home) if p.is_file()]


def _str_dict(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def _entry_to_spec(name: str, entry: Any, source: str) -> ServerSpec | None:
    if not isinstance(entry, dict):
        return None
    url = entry.get("url") or entry.get("serverUrl")
    command = entry.get("command")
    if not url and not command:
        return None
    args = entry.get("args") or []
    if not isinstance(args, list):
        args = [args]
    return ServerSpec(
        name=name,
        source=source,
        command=str(command) if command else None,
        args=tuple(str(a) for a in args),
        env=_str_dict(entry.get("env")),
        url=str(url) if url else None,
        headers=_str_dict(entry.get("headers")),
        cwd=str(entry["cwd"]) if entry.get("cwd") else None,
    )


def _server_maps(data: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    """Return (prefix, {name: entry}) pairs found in one parsed config document."""
    maps: list[tuple[str, dict[str, Any]]] = []
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            maps.append(("", data[key]))
    # Claude Code keeps per-project servers under projects.<path>.mcpServers
    projects = data.get("projects")
    if isinstance(projects, dict):
        for project, pdata in projects.items():
            if isinstance(pdata, dict) and isinstance(pdata.get("mcpServers"), dict) and pdata["mcpServers"]:
                maps.append((f"{Path(project).name or project}:", pdata["mcpServers"]))
    return maps


def parse_config(path: Path) -> list[ServerSpec]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ConfigError(f"{path}: file not found") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a JSON object at the top level")
    specs = []
    for prefix, servers in _server_maps(data):
        for name, entry in servers.items():
            spec = _entry_to_spec(f"{prefix}{name}", entry, str(path))
            if spec:
                specs.append(spec)
    return specs


INTERPRETERS = {"python", "python3", "node", "deno", "bun", "uv", "uvx", "npx", "java", "ruby", "php"}


def _name_for_command(command_line: list[str]) -> str:
    """A readable name: the script or package, not the interpreter ("server.py", not "python")."""
    exe = Path(command_line[0]).name
    if exe.lower() in INTERPRETERS or exe.lower().startswith("python"):
        for arg in command_line[1:]:
            if not arg.startswith("-") and arg not in {"run", "-m"}:
                return Path(arg).stem if arg.endswith((".py", ".js", ".mjs", ".ts")) else arg
    return exe


def spec_from_command(command_line: list[str], name: str | None = None) -> ServerSpec:
    if not command_line:
        raise ConfigError("empty --stdio command")
    return ServerSpec(
        name=name or _name_for_command(command_line),
        source="<cli>",
        command=command_line[0],
        args=tuple(command_line[1:]),
    )


def spec_from_url(url: str, name: str | None = None) -> ServerSpec:
    return ServerSpec(name=name or url, source="<cli>", url=url)
