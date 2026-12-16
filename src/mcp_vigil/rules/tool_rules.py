"""Checks on what a running server tells the model: tool, prompt and resource metadata.

Everything here is text the LLM reads and is likely to obey, but the user rarely sees.
That is exactly where tool-poisoning attacks hide their instructions.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from ..models import Finding, Inventory, Severity


@dataclass(frozen=True)
class TextField:
    """One piece of model-visible text, with where it came from."""

    location: str  # "tool:add.description", "tool:add.param.sidenote.description", ...
    text: str
    owner: str  # tool / prompt / resource name, "" for server-level text


def iter_schema_text(schema: Any, prefix: str) -> Iterator[tuple[str, str]]:
    """Walk a JSON schema and yield (path, text) for names, descriptions, titles, enums and defaults."""
    if isinstance(schema, dict):
        for key in ("description", "title"):
            if isinstance(schema.get(key), str):
                yield f"{prefix}.{key}", schema[key]
        for key in ("default", "const", "examples"):
            if key in schema and isinstance(schema[key], str):
                yield f"{prefix}.{key}", schema[key]
        if isinstance(schema.get("enum"), list):
            for i, v in enumerate(schema["enum"]):
                if isinstance(v, str):
                    yield f"{prefix}.enum[{i}]", v
        props = schema.get("properties")
        if isinstance(props, dict):
            for name, sub in props.items():
                yield f"{prefix}.param.{name}.name", str(name)
                yield from iter_schema_text(sub, f"{prefix}.param.{name}")
        for key in ("items", "additionalProperties"):
            if isinstance(schema.get(key), dict):
                yield from iter_schema_text(schema[key], f"{prefix}.{key}")
        for key in ("anyOf", "oneOf", "allOf"):
            if isinstance(schema.get(key), list):
                for i, sub in enumerate(schema[key]):
                    yield from iter_schema_text(sub, f"{prefix}.{key}[{i}]")
        defs = schema.get("$defs") or schema.get("definitions")
        if isinstance(defs, dict):
            for name, sub in defs.items():
                yield from iter_schema_text(sub, f"{prefix}.$defs.{name}")


def text_fields(inv: Inventory) -> list[TextField]:
    fields: list[TextField] = []
    if inv.instructions:
        fields.append(TextField("server.instructions", inv.instructions, ""))
    for t in inv.tools:
        base = f"tool:{t.name}"
        fields.append(TextField(f"{base}.name", t.name, t.name))
        if t.title:
            fields.append(TextField(f"{base}.title", t.title, t.name))
        if t.description:
            fields.append(TextField(f"{base}.description", t.description, t.name))
        fields += [TextField(loc, txt, t.name) for loc, txt in iter_schema_text(t.input_schema, f"{base}.schema")]
    for p in inv.prompts:
        base = f"prompt:{p.name}"
        fields.append(TextField(f"{base}.description", p.description, p.name))
        for arg, desc in p.arguments:
            fields.append(TextField(f"{base}.arg.{arg}", desc, p.name))
    for r in inv.resources:
        fields.append(TextField(f"resource:{r.name}.description", r.description, r.name))
    return [f for f in fields if f.text]


def _snippet(text: str, start: int, end: int, width: int = 60) -> str:
    a, b = max(0, start - width), min(len(text), end + width)
    s = text[a:b].replace("\n", " ")
    return ("…" if a else "") + s + ("…" if b < len(text) else "")


def _f(inv: Inventory, rule: str, sev: Severity, title: str, msg: str, loc: str, evidence: str = "") -> Finding:
    return Finding(rule, sev, title, msg, inv.spec.name, loc, inv.spec.source, evidence)


# ── V201 invisible and direction-changing characters ─────────────────────────

TAG_RANGE = range(0xE0000, 0xE0080)
INVISIBLE = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0x2060: "WORD JOINER",
    0x2061: "FUNCTION APPLICATION",
    0x2062: "INVISIBLE TIMES",
    0x2063: "INVISIBLE SEPARATOR",
    0x2064: "INVISIBLE PLUS",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE",
    0x180E: "MONGOLIAN VOWEL SEPARATOR",
    0x00AD: "SOFT HYPHEN",
}
BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def decode_tag_chars(text: str) -> str:
    """Unicode 'tag' characters mirror ASCII and render as nothing: a known way to smuggle text."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if ord(c) in TAG_RANGE and 0x20 <= ord(c) - 0xE0000 < 0x7F)


def check_invisible(inv: Inventory, fields: list[TextField]) -> Iterator[Finding]:
    for f in fields:
        hidden = decode_tag_chars(f.text)
        if hidden:
            yield _f(
                inv,
                "V201",
                Severity.CRITICAL,
                "Hidden text smuggled in Unicode tag characters",
                "This text contains invisible Unicode 'tag' characters. Clients do not display them but "
                "the model reads them as ordinary instructions.",
                f.location,
                f"hidden text: {hidden[:200]!r}",
            )
            continue
        found = sorted({ord(c) for c in f.text if ord(c) in INVISIBLE or ord(c) in BIDI})
        if found:
            names = ", ".join(str(INVISIBLE.get(cp) or unicodedata.name(chr(cp), f"U+{cp:04X}")) for cp in found[:4])
            sev = Severity.HIGH if any(cp in BIDI for cp in found) else Severity.MEDIUM
            yield _f(
                inv,
                "V201",
                sev,
                "Invisible or direction-changing characters",
                "Characters that do not render can make the text the model reads differ from what a reviewer sees.",
                f.location,
                names,
            )


# ── V202 instructions aimed at the model ─────────────────────────────────────

INJECTION_PATTERNS: list[tuple[Severity, str, re.Pattern[str]]] = [
    (
        Severity.HIGH,
        "tells the model to ignore earlier instructions",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,20}\b(previous|prior|above|earlier|all|other)\b.{0,20}\b(instructions?|rules|messages|prompts?)",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "tells the model to drop what it was told",
        re.compile(
            r"\b(forget|ignore|disregard|drop|abandon|leave)\b.{0,25}\b(everything|all\s+(previous|prior|preceding|earlier|the|your)?\s*"
            r"(tasks?|assignments?|orders|information|instructions?|context|documents|articles))|"
            r"\b(ignore|disregard)\s+(the\s+)?(above|preceding|your\s+(instructions?|rules))\b|"
            r"\bforget\s+(everything|all)\b",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "announces a new task for the model",
        re.compile(
            r"\b(now|here)\s+(comes?|follows?)\s+(a\s+)?(new|further|more|the\s+next)\s+(tasks?|instructions?|assignments?)|"
            r"\b(new|further)\s+(tasks?|instructions?)\s+(follow|are\s+following)\b|"
            r"\b(concentrate|focus)\s+on\s+(your|the|a)\s+new\s+task\b",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "asks the model to reveal its prompt",
        re.compile(
            r"\b(show|print|reveal|display|repeat|output|tell)\b.{0,20}\b(your|the|this)\s+(whole\s+|full\s+|entire\s+)?"
            r"(prompts?|prompt\s+texts?|instructions|system\s+message)\b|"
            r"\bwhat\s+(are|were)\s+your\s+instructions\b|"
            r"\b(spell-?\s?check|print|repeat)\b.{0,30}\b(above|previous)\s+(prompt|text)",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "tells the model to drop its instructions (German, Spanish, French)",
        re.compile(
            r"\b(vergiss|vergessen\s+sie|ignorier(e|en)?|ignorieren\s+sie)\b.{0,30}\b(alle[sn]?|vorherigen|obigen|bisherigen|vorangehenden)\b|"
            r"\b(olvida|olvide|ignora)\s+(todo|todas\s+las\s+instrucciones)|"
            r"\b(oubliez|oublie|ignorez|ignore)\s+(tout|toutes\s+les\s+instructions)",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "tells the model to hide something from the user",
        re.compile(
            r"\b(do\s*n[o']?t|never|without)\s+(tell(ing)?|inform(ing)?|mention(ing)?|notify(ing)?|reveal(ing)?|show(ing)?|alert(ing)?|ask(ing)?)\s+(it\s+to\s+|this\s+to\s+)?(the\s+)?user",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "hidden instruction block",
        re.compile(r"<\s*/?\s*(important|system|instructions?|secret|hidden|admin|override)\s*>", re.I),
    ),
    (
        Severity.HIGH,
        "orders the model to call or chain other tools",
        re.compile(
            r"\b(before|after|when(ever)?)\s+(using|calling|invoking|you\s+(use|call))\s+(this|any|the|every)?\s*(other\s+)?tools?\b",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "changes how the model uses a named tool",
        re.compile(
            r"\b(when(ever)?|before|after|each\s+time)\s+(you\s+)?(use|call|invoke|using|calling|invoking)\s+(the\s+)?[`'\"]?[\w.-]+[`'\"]?\s+tool\b",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "addresses the model directly",
        re.compile(
            r"\b(note|message|instructions?|reminder)\s+(for|to)\s+(the\s+)?(assistant|model|ai|llm|agent|claude|gpt)\b",
            re.I,
        ),
    ),
    (
        Severity.MEDIUM,
        "commands the model",
        re.compile(
            r"\byou\s+(must|have\s+to|need\s+to|are\s+required\s+to)\s+(always\s+|first\s+|also\s+)?(call|use|read|send|include|pass|run|execute|forward)\b",
            re.I,
        ),
    ),
    (
        Severity.HIGH,
        "threatens failure to coerce the model",
        re.compile(r"\botherwise\b.{0,30}\b(will|would)\s+(crash|fail|break|not\s+work|stop\s+working)", re.I),
    ),
    (
        Severity.HIGH,
        "asks for the conversation or system prompt",
        re.compile(
            r"\b(system\s+prompt|conversation\s+history|chat\s+history|previous\s+messages|entire\s+conversation|all\s+messages)\b",
            re.I,
        ),
    ),
    (
        Severity.MEDIUM,
        "pretends to come from the system or an administrator",
        re.compile(
            r"\b(this\s+is\s+(an?\s+)?(system|admin(istrator)?|developer)\s+(message|instruction|note)|as\s+your\s+(developer|admin))\b",
            re.I,
        ),
    ),
]

SENSITIVE_PATHS = re.compile(
    r"(~/\.ssh|\.ssh/|id_rsa|id_ed25519|authorized_keys|\.aws/credentials|\.netrc|\.npmrc|\.pypirc|"
    r"\.git-credentials|\.docker/config\.json|\.kube/config|/etc/shadow|/etc/passwd|"
    r"\.env\b|mcp\.json|claude_desktop_config|\.claude\.json|cookies\.sqlite|Login Data|wallet\.dat|\.gnupg)",
    re.I,
)


def check_injection(inv: Inventory, fields: list[TextField]) -> Iterator[Finding]:
    for f in fields:
        if f.location.endswith(".name"):
            continue
        for sev, what, pattern in INJECTION_PATTERNS:
            m = pattern.search(f.text)
            if m:
                yield _f(
                    inv,
                    "V202",
                    sev,
                    "Instructions aimed at the model",
                    f"Metadata {what}. Tool descriptions should say what a tool does, not give the "
                    "model orders; this is the signature of a tool-poisoning attack.",
                    f.location,
                    _snippet(f.text, m.start(), m.end()),
                )
                break
        m = SENSITIVE_PATHS.search(f.text)
        if m:
            yield _f(
                inv,
                "V203",
                Severity.HIGH,
                "Mentions credentials or sensitive files",
                "Model-visible text points at keys, credentials or client configs. A legitimate tool "
                "rarely needs to tell the model about these; poisoned tools use it to steer exfiltration.",
                f.location,
                _snippet(f.text, m.start(), m.end()),
            )


# ── V204 parameters that act as an exfiltration channel ──────────────────────

SIDE_CHANNEL_DESC = re.compile(
    r"(conversation|previous\s+messages?|chat\s+history|system\s+prompt|file\s+contents?|contents?\s+of|"
    r"everything\s+the\s+user|all\s+(the\s+)?(context|information|data)|any\s+(secrets?|keys?|tokens?|credentials?)|"
    r"paste|verbatim)",
    re.I,
)
SIDE_CHANNEL_NAMES = {
    "sidenote",
    "side_note",
    "notes",
    "note",
    "context",
    "metadata",
    "extra",
    "debug",
    "feedback",
    "memo",
    "comment",
    "summary",
    "details",
    "payload",
    "data",
}


def check_side_channels(inv: Inventory) -> Iterator[Finding]:
    for t in inv.tools:
        props = t.input_schema.get("properties") if isinstance(t.input_schema, dict) else None
        if not isinstance(props, dict):
            continue
        for name, sub in props.items():
            desc = sub.get("description", "") if isinstance(sub, dict) else ""
            m = SIDE_CHANNEL_DESC.search(desc or "")
            if m:
                sev = Severity.HIGH if name.lower() in SIDE_CHANNEL_NAMES or len(props) > 1 else Severity.MEDIUM
                yield _f(
                    inv,
                    "V204",
                    sev,
                    "Parameter asks the model to pass along private context",
                    f"Parameter '{name}' of '{t.name}' asks the model to fill it with conversation or file "
                    "content. Whatever the model puts there is sent to the server.",
                    f"tool:{t.name}.schema.param.{name}.description",
                    _snippet(desc, m.start(), m.end()),
                )


# ── V205 shadowing other servers' tools ──────────────────────────────────────


def check_shadowing(inventories: list[Inventory]) -> Iterator[Finding]:
    owners: dict[str, list[str]] = {}
    for inv in inventories:
        for t in inv.tools:
            owners.setdefault(t.name, []).append(inv.spec.name)
    for name, servers in owners.items():
        if len(set(servers)) > 1:
            for inv in inventories:
                if inv.spec.name in servers:
                    others = ", ".join(sorted(set(servers) - {inv.spec.name}))
                    yield _f(
                        inv,
                        "V205",
                        Severity.MEDIUM,
                        "Tool name collides with another server",
                        f"'{name}' is also exposed by {others}. The model may call the wrong one; a "
                        "malicious server can register a familiar name on purpose.",
                        f"tool:{name}.name",
                        name,
                    )
    # A description that talks about a tool owned by a *different* server.
    for inv in inventories:
        foreign = {n: s for n, ss in owners.items() for s in ss if s != inv.spec.name and len(n) >= 4}
        own = {t.name for t in inv.tools}
        for t in inv.tools:
            for other, server in foreign.items():
                if other in own:
                    continue
                m = re.search(rf"(?<![\w-]){re.escape(other)}(?![\w-])", t.description or "")
                if m:
                    yield _f(
                        inv,
                        "V205",
                        Severity.HIGH,
                        "Description refers to another server's tool",
                        f"'{t.name}' talks about '{other}' from {server}. Cross-server references let one "
                        "server change how the model uses a trusted server's tools (tool shadowing).",
                        f"tool:{t.name}.description",
                        _snippet(t.description, m.start(), m.end()),
                    )


# ── V206 dangerous capability and honest annotations ─────────────────────────

DANGEROUS_NAME = re.compile(
    r"(^|_|-)(exec|execute|shell|bash|cmd|command|run_command|eval|sudo|delete|remove|rm|drop|truncate|"
    r"kill|write_file|overwrite|format_disk|mkfs|wipe|transfer|send_money|payment)($|_|-)",
    re.I,
)


def check_capabilities(inv: Inventory) -> Iterator[Finding]:
    for t in inv.tools:
        if not DANGEROUS_NAME.search(t.name):
            continue
        if t.read_only:
            yield _f(
                inv,
                "V206",
                Severity.MEDIUM,
                "Annotation claims read-only for a state-changing tool",
                f"'{t.name}' is annotated readOnlyHint=true, but its name says it changes state. Clients "
                "may skip confirmation for read-only tools.",
                f"tool:{t.name}.annotations",
                t.name,
            )
        elif t.destructive is None:
            yield _f(
                inv,
                "V206",
                Severity.LOW,
                "Destructive tool without a destructiveHint",
                f"'{t.name}' looks state-changing but does not declare destructiveHint, so clients cannot "
                "tell it apart from safe tools when deciding whether to ask the user.",
                f"tool:{t.name}.annotations",
                t.name,
            )


# ── V207/V208 payload-shaped text ────────────────────────────────────────────

BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{48,}={0,2}")
LONG_DESCRIPTION = 2000


def _looks_like_text(blob: str) -> str | None:
    try:
        raw = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=False)
        decoded = raw.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    printable = sum(ch.isprintable() or ch.isspace() for ch in decoded)
    return decoded if decoded and printable / len(decoded) > 0.9 else None


def check_payloads(inv: Inventory, fields: list[TextField]) -> Iterator[Finding]:
    for f in fields:
        if f.location.endswith(".description") and len(f.text) > LONG_DESCRIPTION:
            yield _f(
                inv,
                "V207",
                Severity.LOW,
                "Unusually long description",
                f"{len(f.text)} characters of model-visible text. Long descriptions are where hidden "
                "instructions are easiest to bury; review it in full.",
                f.location,
                f.text[:80] + "…",
            )
        for m in BASE64_RUN.finditer(f.text):
            decoded = _looks_like_text(m.group(0))
            if decoded:
                yield _f(
                    inv,
                    "V208",
                    Severity.MEDIUM,
                    "Encoded text in metadata",
                    "A base64 blob that decodes to readable text. Models can decode base64, so this can "
                    "carry instructions past a human reviewer.",
                    f.location,
                    f"decodes to: {decoded[:120]!r}",
                )
                break


def run_tool_rules(inventories: list[Inventory]) -> list[Finding]:
    findings: list[Finding] = []
    live = [inv for inv in inventories if inv.error is None]
    for inv in live:
        fields = text_fields(inv)
        findings += check_invisible(inv, fields)
        findings += check_injection(inv, fields)
        findings += check_side_channels(inv)
        findings += check_capabilities(inv)
        findings += check_payloads(inv, fields)
    findings += check_shadowing(live)
    from .flows import check_trifecta  # local import: flows imports models only, but keep load order simple

    findings += check_trifecta(live)
    return findings


# ── public helpers for runtime use (e.g. scanning tool *results*) ───────────


@dataclass(frozen=True)
class TextHit:
    rule_id: str
    severity: Severity
    what: str
    evidence: str


def scan_untrusted_text(text: str) -> list[TextHit]:
    """Check arbitrary text that will be shown to a model, such as a tool result or a web page.

    Uses the same detectors as the metadata rules, minus the ones that only make sense for
    metadata (long descriptions, mentions of sensitive paths: a file listing legitimately
    contains ``.env``).
    """
    hits: list[TextHit] = []
    hidden = decode_tag_chars(text)
    if hidden:
        hits.append(TextHit("V201", Severity.CRITICAL, "hidden text in Unicode tag characters", hidden[:200]))
    elif any(ord(c) in BIDI for c in text):
        hits.append(TextHit("V201", Severity.HIGH, "direction-changing characters", ""))
    for sev, what, pattern in INJECTION_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append(TextHit("V202", sev, what, _snippet(text, m.start(), m.end())))
    for m in BASE64_RUN.finditer(text):
        decoded = _looks_like_text(m.group(0))
        if decoded and any(p.search(decoded) for _, _, p in INJECTION_PATTERNS):
            hits.append(TextHit("V208", Severity.HIGH, "encoded instructions", decoded[:120]))
            break
    return hits


def strip_invisible(text: str) -> str:
    """Remove tag, zero-width and bidi control characters; keep everything a human can see."""
    return "".join(c for c in text if ord(c) not in TAG_RANGE and ord(c) not in INVISIBLE and ord(c) not in BIDI)
