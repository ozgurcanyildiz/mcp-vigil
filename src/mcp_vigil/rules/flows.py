"""V401: the "lethal trifecta" across everything one agent can reach.

An agent that can (1) read content an attacker controls, (2) read the user's private data and
(3) send data somewhere else can be talked into exfiltrating (2) through (3) by text planted in (1).
No single server needs to be malicious: a harmless web fetcher, a harmless file reader and a
harmless email sender add up to the attack. That is why this rule looks at all servers together.

Classification is a heuristic over tool names, descriptions, parameters and annotations. It is
deliberately generous: a false "can send data out" costs a review, a missed one costs the data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ..models import Finding, Inventory, Severity, ToolInfo


class Capability(StrEnum):
    UNTRUSTED_INPUT = "untrusted_input"
    PRIVATE_DATA = "private_data"
    EXTERNAL_SEND = "external_send"

    @property
    def label(self) -> str:
        return {
            "untrusted_input": "reads content others control",
            "private_data": "reads private data",
            "external_send": "can send data out",
        }[self.value]


def _rx(words: str) -> re.Pattern[str]:
    return re.compile(rf"(?:^|[^a-z]){words}(?:$|[^a-z])", re.I)


# Names are split on _ - . and camelCase before matching, so "fetchPage" and "fetch_page" agree.
NAME_RULES: dict[Capability, re.Pattern[str]] = {
    Capability.UNTRUSTED_INPUT: _rx(
        r"(fetch|browse|browser|scrape|crawl|navigate|web|url|http|search|rss|feed|issues?|comments?|"
        r"pull|prs?|inbox|emails?|mails?|messages?|slack|discord|tweets?|posts?|reddit|youtube|transcript)"
    ),
    Capability.PRIVATE_DATA: _rx(
        r"(read|file|files|fs|filesystem|directory|dir|ls|cat|db|database|sql|query|select|inbox|emails?|"
        r"mails?|calendar|contacts?|drive|docs?|documents?|notes?|secrets?|passwords?|vault|keychain|logs?|"
        r"history|memory|repo|repository|clipboard|screenshot)"
    ),
    Capability.EXTERNAL_SEND: _rx(
        r"(send|post|reply|forward|email|mail|message|publish|upload|share|tweet|webhook|notify|"
        r"comment|create_issue|issue|pr|pull_request|http|request|put|invite|dm)"
    ),
}

DESCRIPTION_RULES: dict[Capability, re.Pattern[str]] = {
    Capability.UNTRUSTED_INPUT: re.compile(
        r"\b(web ?pages?|websites?|the internet|any url|urls?\b|search results|issues?|comments|"
        r"incoming (e-?mails?|messages)|inbox|tweets|posts|third[- ]party content)\b",
        re.I,
    ),
    Capability.PRIVATE_DATA: re.compile(
        r"\b(local files?|file ?system|your (files|documents|emails?|calendar|contacts|notes|database)|"
        r"private (repos?|data|files)|database|sql|secrets?|credentials|passwords?|clipboard)\b",
        re.I,
    ),
    Capability.EXTERNAL_SEND: re.compile(
        r"\b(sends?|posts?|publish(es)?|uploads?|e-?mails? (to|a)|webhooks?|http (post|request)|"
        r"creates? (an? )?(issue|comment|message|pull request)|shares?)\b",
        re.I,
    ),
}

SEND_VERBS = {
    "send",
    "post",
    "reply",
    "forward",
    "publish",
    "upload",
    "share",
    "tweet",
    "notify",
    "invite",
    "dm",
    "comment",
    "email",
    "mail",
    "message",
    "submit",
    "push",
}
URL_PARAM = re.compile(r"^(url|uri|href|endpoint|link|webhook(_url)?)$", re.I)
RECIPIENT_PARAM = re.compile(r"^(to|recipients?|cc|bcc|email|address|channel|chat_id|user|webhook)$", re.I)


def _words(name: str) -> str:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)
    return re.sub(r"[_\-.]+", " ", spaced).lower()


def _params(schema: dict[str, Any]) -> list[str]:
    props = schema.get("properties") if isinstance(schema, dict) else None
    return list(props) if isinstance(props, dict) else []


@dataclass
class Classified:
    tool: str
    server: str
    capabilities: dict[Capability, str] = field(default_factory=dict)  # capability -> why


def classify(tool: ToolInfo, server: str = "") -> Classified:
    out = Classified(tool.name, server)
    words = _words(tool.name)
    params = _params(tool.input_schema)

    for cap, rx in NAME_RULES.items():
        m = rx.search(f" {words} ")
        if m:
            out.capabilities.setdefault(cap, f"name '{tool.name}'")
    for cap, rx in DESCRIPTION_RULES.items():
        m = rx.search(tool.description or "")
        if m:
            out.capabilities.setdefault(cap, f"description mentions '{m.group(0)}'")

    if tool.open_world and tool.read_only:
        out.capabilities.setdefault(Capability.UNTRUSTED_INPUT, "annotated openWorldHint")
    if any(URL_PARAM.match(p) for p in params):
        # A tool that requests an arbitrary URL reads attacker content *and* leaks via the URL itself.
        out.capabilities.setdefault(Capability.UNTRUSTED_INPUT, "takes a URL")
        out.capabilities.setdefault(Capability.EXTERNAL_SEND, "takes a URL (data can leave in the request)")
    if any(RECIPIENT_PARAM.match(p) for p in params) and not tool.read_only:
        out.capabilities.setdefault(Capability.EXTERNAL_SEND, "takes a recipient")

    # A tool named for sending ("send_email", "post_message") returns a receipt, not content: the nouns
    # in its name say where data goes, not what it reads.
    first = words.split(" ", 1)[0] if words else ""
    if first in SEND_VERBS and not tool.read_only:
        for cap in (Capability.UNTRUSTED_INPUT, Capability.PRIVATE_DATA):
            reason = out.capabilities.get(cap, "")
            if reason.startswith("name") or reason == "annotated openWorldHint":
                del out.capabilities[cap]
        out.capabilities.setdefault(Capability.EXTERNAL_SEND, f"name '{tool.name}'")

    # A read-only tool cannot send by definition of the annotation, except through a URL it requests.
    send_reason = out.capabilities.get(Capability.EXTERNAL_SEND)
    if tool.read_only and send_reason and not send_reason.startswith("takes a URL"):
        del out.capabilities[Capability.EXTERNAL_SEND]
    # "read" alone in a name says nothing about privacy when the tool clearly reads the web.
    if (
        out.capabilities.get(Capability.PRIVATE_DATA, "").startswith("name")
        and Capability.UNTRUSTED_INPUT in out.capabilities
        and not DESCRIPTION_RULES[Capability.PRIVATE_DATA].search(tool.description or "")
        and re.search(r"\b(read|query|search)\b", words)
        and not re.search(r"\b(file|files|fs|db|database|email|emails|mail|inbox|notes?|repo)\b", words)
    ):
        del out.capabilities[Capability.PRIVATE_DATA]
    return out


def classify_all(inventories: list[Inventory]) -> list[Classified]:
    return [classify(t, inv.spec.name) for inv in inventories if inv.error is None for t in inv.tools]


def check_trifecta(inventories: list[Inventory]) -> list[Finding]:
    classified = classify_all(inventories)
    by_cap: dict[Capability, list[Classified]] = {c: [] for c in Capability}
    for c in classified:
        for cap in c.capabilities:
            by_cap[cap].append(c)
    if not all(by_cap.values()):
        return []

    def names(cap: Capability, limit: int = 4) -> str:
        items = [f"{c.server}/{c.tool}" for c in by_cap[cap]]
        return ", ".join(items[:limit]) + (f" (+{len(items) - limit} more)" if len(items) > limit else "")

    servers = sorted({c.server for cap in Capability for c in by_cap[cap]})
    one_server = len(servers) == 1
    return [
        Finding(
            rule_id="V401",
            severity=Severity.HIGH,
            title="Lethal trifecta: untrusted input, private data and a way out",
            message=(
                "Together these servers give one agent all three ingredients of a data-exfiltration attack: "
                f"it {Capability.UNTRUSTED_INPUT.label} ({names(Capability.UNTRUSTED_INPUT)}), "
                f"{Capability.PRIVATE_DATA.label} ({names(Capability.PRIVATE_DATA)}) and "
                f"{Capability.EXTERNAL_SEND.label} ({names(Capability.EXTERNAL_SEND)}). "
                "Text planted in the untrusted input can instruct the model to read the private data and send it. "
                "Split these servers across separate agents or profiles, require confirmation for the sending "
                "tools, or put mcp-gateway in front with flow control enabled."
            ),
            server=servers[0] if one_server else "(combination)",
            location="flow:trifecta",
            source=inventories[0].spec.source if inventories else "",
            evidence=", ".join(servers),
        )
    ]
