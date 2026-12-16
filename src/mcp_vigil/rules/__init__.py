"""Rule catalogue. Each rule id is stable and documented in the README."""

from __future__ import annotations

from .config_rules import run_config_rules
from .flows import check_trifecta
from .pinning import compare as compare_lock
from .tool_rules import run_tool_rules

RULES: dict[str, str] = {
    "V101": "Plaintext credential in config",
    "V102": "Server version is not pinned",
    "V103": "Remote server over plain HTTP",
    "V104": "Server runs with excessive host privileges",
    "V105": "Server launched through a shell script",
    "V201": "Invisible or smuggled Unicode in metadata",
    "V202": "Instructions aimed at the model (tool poisoning)",
    "V203": "Metadata mentions credentials or sensitive files",
    "V204": "Parameter used as an exfiltration channel",
    "V205": "Tool shadowing across servers",
    "V206": "Dangerous capability or dishonest annotation",
    "V207": "Unusually long description",
    "V208": "Encoded text in metadata",
    "V301": "Definition changed since pinned (rug pull)",
    "V302": "Tool added or removed since pinned",
    "V303": "Server not pinned yet",
    "V401": "Lethal trifecta across servers (exfiltration path)",
    "V900": "Server could not be inspected",
}

__all__ = ["RULES", "check_trifecta", "compare_lock", "run_config_rules", "run_tool_rules"]
