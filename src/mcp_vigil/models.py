"""Core data types shared by the config parser, the scanner and the rules."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {names})") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class ServerSpec:
    """One MCP server entry, as declared in a client config file (or on the command line)."""

    name: str
    source: str  # path of the config file it came from, or "<cli>"
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None

    @property
    def transport(self) -> str:
        return "http" if self.url else "stdio"

    @property
    def key(self) -> str:
        """Stable identifier used in lock files: the server name is what users see."""
        return self.name


@dataclass
class ToolInfo:
    name: str
    description: str
    input_schema: dict[str, Any]
    title: str | None = None
    read_only: bool | None = None
    destructive: bool | None = None
    open_world: bool | None = None


@dataclass
class PromptInfo:
    name: str
    description: str
    arguments: list[tuple[str, str]]  # (name, description)


@dataclass
class ResourceInfo:
    name: str
    uri: str
    description: str


@dataclass
class Inventory:
    """What a live server exposes: everything an LLM will read about it."""

    spec: ServerSpec
    server_name: str | None = None
    server_version: str | None = None
    instructions: str = ""
    tools: list[ToolInfo] = field(default_factory=list)
    prompts: list[PromptInfo] = field(default_factory=list)
    resources: list[ResourceInfo] = field(default_factory=list)
    error: str | None = None


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    title: str
    message: str
    server: str
    location: str  # e.g. "config:env.GITHUB_TOKEN" or "tool:add.description"
    source: str  # config file path, or "<cli>"
    evidence: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.label,
            "title": self.title,
            "message": self.message,
            "server": self.server,
            "location": self.location,
            "source": self.source,
            "evidence": self.evidence,
        }
