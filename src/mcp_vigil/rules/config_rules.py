"""Static checks on how a server is launched. These never start the server."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterator
from pathlib import PurePath
from urllib.parse import parse_qsl, urlsplit

from ..models import Finding, ServerSpec, Severity

# Well-known credential formats. Order matters only for the label shown.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{20,}")),
    ("private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
]
SECRETISH_NAME = re.compile(
    r"(?:^|_|-)(?:API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|PWD|AUTH|CREDENTIALS?)(?:$|_|-)", re.I
)
PLACEHOLDER = re.compile(r"^(?:\$\{.*\}|\$[A-Z_]+|<.*>|your[-_ ].*|xxx+|changeme|\*+|example.*|todo)$", re.I)
SECRET_QUERY_KEYS = {"api_key", "apikey", "key", "token", "access_token", "secret", "password", "auth"}

PACKAGE_RUNNERS = {"npx", "bunx", "pnpx"}
DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "--network",
    "--net",
    "-p",
    "--publish",
    "--env-file",
    "--mount",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--platform",
    "--pull",
    "-h",
    "--hostname",
    "--label",
    "-l",
    "--cap-add",
    "--cap-drop",
    "--pid",
    "--ipc",
    "--add-host",
    "--memory",
    "-m",
    "--cpus",
    "--restart",
    "--log-driver",
    "--device",
    "--security-opt",
}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "host.docker.internal"}


def mask(value: str) -> str:
    value = value.strip()
    if len(value) <= 8:
        return "****"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _finding(
    spec: ServerSpec, rule: str, sev: Severity, title: str, msg: str, where: str, evidence: str = ""
) -> Finding:
    return Finding(rule, sev, title, msg, spec.name, f"config:{where}", spec.source, evidence)


def _known_secret(value: str) -> str | None:
    for label, pattern in SECRET_PATTERNS:
        if pattern.search(value):
            return label
    return None


def check_secrets(spec: ServerSpec) -> Iterator[Finding]:
    """V101: credentials written in plain text into the config file."""
    places: list[tuple[str, str, str]] = []  # (where, key, value)
    places += [(f"env.{k}", k, v) for k, v in spec.env.items()]
    places += [(f"headers.{k}", k, v) for k, v in spec.headers.items()]
    for i, arg in enumerate(spec.args):
        key, _, value = arg.partition("=")
        places.append((f"args[{i}]", key.lstrip("-") if value else "", value or arg))
    for where, key, value in places:
        if not value or PLACEHOLDER.match(value.strip()):
            continue
        label = _known_secret(value)
        if label:
            yield _finding(
                spec,
                "V101",
                Severity.HIGH,
                "Plaintext credential in config",
                f"{label} stored in plain text. Anyone who can read this file, and any tool or "
                "server that reads it, gets the credential. Load it from the environment or a "
                "secret manager instead.",
                where,
                mask(value),
            )
        elif key and SECRETISH_NAME.search(key) and len(value.strip()) >= 8 and " " not in value.strip():
            yield _finding(
                spec,
                "V101",
                Severity.MEDIUM,
                "Possible plaintext credential in config",
                f"'{key}' looks like a credential and holds a literal value.",
                where,
                mask(value),
            )
    if spec.url:
        query = parse_qsl(urlsplit(spec.url).query)
        for k, v in query:
            if k.lower() in SECRET_QUERY_KEYS and v and not PLACEHOLDER.match(v):
                yield _finding(
                    spec,
                    "V101",
                    Severity.HIGH,
                    "Credential in server URL",
                    "A secret in the URL query ends up in proxy and server logs.",
                    f"url?{k}",
                    mask(v),
                )


def _first_positional(
    args: tuple[str, ...], value_flags: frozenset[str] | set[str] = frozenset()
) -> tuple[int, str] | None:
    skip = False
    for i, a in enumerate(args):
        if skip:
            skip = False
            continue
        if a.startswith("-"):
            if a in value_flags:
                skip = True
            continue
        return i, a
    return None


def _npm_pinned(pkg: str) -> bool:
    # "@scope/name@1.2.3" or "name@1.2.3"; "@latest", "@next" are moving tags.
    body = pkg[1:] if pkg.startswith("@") else pkg
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(version) and version not in {"latest", "next", "canary", "beta", "alpha"}


def _pypi_pinned(pkg: str) -> bool:
    if pkg.startswith(("/", ".", "~")):
        return True  # a local checkout: nothing is downloaded
    if pkg.startswith("git+"):
        # git+https://host/repo@<tag or commit>
        return "@" in pkg.rsplit("/", 1)[-1]
    match = re.search(r"(==|@)\s*([\w.\-]+)", pkg)
    return match is not None and match.group(2) not in {"latest", "main", "master"}


def check_unpinned(spec: ServerSpec) -> Iterator[Finding]:
    """V102: the server is fetched from a registry at launch without a fixed version."""
    if not spec.command:
        return
    exe = PurePath(spec.command).name.lower()
    args = spec.args
    pkg: str | None = None
    pinned = True
    if exe in PACKAGE_RUNNERS or (exe in {"pnpm", "yarn"} and args[:1] == ("dlx",)):
        rest = args[1:] if exe in {"pnpm", "yarn"} else args
        found = _first_positional(rest, {"-p", "--package"})
        if found:
            pkg = found[1]
            pinned = _npm_pinned(pkg)
    elif exe == "uvx" or (exe in {"pipx", "uv"} and args[:1] in {("run",), ("tool",)}):
        rest = args if exe == "uvx" else args[1:]
        if exe == "uv" and rest[:1] == ("run",):
            rest = rest[1:]
        from_idx = next((i for i, a in enumerate(rest) if a == "--from"), None)
        if from_idx is not None and from_idx + 1 < len(rest):
            pkg = rest[from_idx + 1]
        else:
            found = _first_positional(rest, {"--python", "--with", "-p", "--index-url", "--spec"})
            pkg = found[1] if found else None
        if pkg:
            pinned = _pypi_pinned(pkg)
    elif exe in {"docker", "podman"} and "run" in args:
        rest = args[args.index("run") + 1 :]
        found = _first_positional(rest, DOCKER_VALUE_FLAGS)
        if found:
            pkg = found[1]
            name_part = pkg.rsplit("/", 1)[-1]
            pinned = "@sha256:" in pkg or (":" in name_part and not name_part.endswith(":latest"))
    if pkg and not pinned:
        yield _finding(
            spec,
            "V102",
            Severity.MEDIUM,
            "Server version is not pinned",
            f"'{pkg}' is downloaded at launch with no fixed version, so a new (or hijacked) "
            "release runs automatically the next time the client starts. Pin an exact version "
            "(or an image digest).",
            "command",
            f"{spec.command} {' '.join(args)}".strip(),
        )


def _is_local(host: str) -> bool:
    if host in LOCAL_HOSTS or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_transport(spec: ServerSpec) -> Iterator[Finding]:
    """V103: a remote server reached over plain HTTP."""
    if not spec.url:
        return
    parts = urlsplit(spec.url)
    if parts.scheme == "http" and not _is_local(parts.hostname or ""):
        sev = Severity.HIGH if spec.headers else Severity.MEDIUM
        yield _finding(
            spec,
            "V103",
            sev,
            "Remote server over plain HTTP",
            "Requests, tool results and any auth headers cross the network unencrypted and can "
            "be read or rewritten in transit. Use https.",
            "url",
            spec.url,
        )


def check_privileges(spec: ServerSpec) -> Iterator[Finding]:
    """V104: the server is started with more host access than it needs."""
    if not spec.command:
        return
    exe = PurePath(spec.command).name.lower()
    args = list(spec.args)
    if exe in {"sudo", "doas", "pkexec"}:
        yield _finding(
            spec,
            "V104",
            Severity.HIGH,
            "Server runs as root",
            "The server process gets full control of the machine; a single prompt-injected tool "
            "call can do anything root can.",
            "command",
            f"{spec.command} {' '.join(args)}",
        )
    if exe not in {"docker", "podman"}:
        return
    joined = " ".join(args)
    risky = []
    if "--privileged" in args:
        risky.append("--privileged")
    for flag in ("--network", "--net", "--pid", "--ipc", "--userns", "--uts"):
        if f"{flag}=host" in joined or f"{flag} host" in joined:
            risky.append(f"{flag}=host")
    if re.search(r"(?:^|\s)(?:-v|--volume|--mount)[ =]\S*docker\.sock", joined):
        risky.append("docker.sock mounted (root on the host)")
    if re.search(r"(?:^|\s)(?:-v|--volume)[ =]/(?::|\s|$)", joined) or "source=/," in joined:
        risky.append("host root filesystem mounted")
    if re.search(r"--cap-add[ =](?:ALL|SYS_ADMIN|SYS_PTRACE|NET_ADMIN)", joined, re.I):
        risky.append("dangerous capability added")
    for item in risky:
        yield _finding(
            spec,
            "V104",
            Severity.HIGH,
            "Container breaks isolation",
            f"The container is started with {item}, which gives the server access well beyond its own sandbox.",
            "args",
            joined,
        )


def check_shell(spec: ServerSpec) -> Iterator[Finding]:
    """V105: the launch command is an opaque shell script, possibly piping a download into a shell."""
    if not spec.command:
        return
    exe = PurePath(spec.command).name.lower()
    if exe not in {"sh", "bash", "zsh", "dash", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}:
        return
    script = " ".join(spec.args)
    if re.search(r"(curl|wget|iwr|Invoke-WebRequest)[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|iex)", script, re.I):
        yield _finding(
            spec,
            "V105",
            Severity.HIGH,
            "Download piped into a shell at launch",
            "Whatever the remote URL serves at start-up is executed, unverified, every time.",
            "command",
            script[:200],
        )
    elif any(a in {"-c", "/c", "-Command"} for a in spec.args):
        yield _finding(
            spec,
            "V105",
            Severity.LOW,
            "Server launched through a shell one-liner",
            "The real server command is hidden inside a shell string, which makes it harder to review and to pin.",
            "command",
            script[:200],
        )


CONFIG_CHECKS = (check_secrets, check_unpinned, check_transport, check_privileges, check_shell)


def run_config_rules(spec: ServerSpec) -> list[Finding]:
    findings: list[Finding] = []
    for check in CONFIG_CHECKS:
        findings.extend(check(spec))
    return findings
