import json

import pytest

from mcp_vigil.config import ConfigError, parse_config, spec_from_command
from mcp_vigil.models import ServerSpec, Severity
from mcp_vigil.rules.config_rules import run_config_rules


def rules_for(**kwargs) -> dict[str, Severity]:
    spec = ServerSpec(name="s", source="test.json", **kwargs)
    return {f.rule_id: f.severity for f in run_config_rules(spec)}


# ── V101 secrets ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "value",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "sk-ant-api03-" + "a" * 40,
        "ghp_" + "A1b2C3d4" * 5,
        "xoxb-1234567890-abcdefghij",
    ],
)
def test_known_secret_formats_are_high(value):
    assert rules_for(command="node", args=("s.js",), env={"WHATEVER": value})["V101"] == Severity.HIGH


def test_secret_named_variable_is_medium():
    assert rules_for(command="node", args=("s.js",), env={"DB_PASSWORD": "hunter2hunter2"})["V101"] == Severity.MEDIUM


@pytest.mark.parametrize("value", ["${GITHUB_TOKEN}", "<your-token>", "your-api-key", "", "changeme"])
def test_placeholders_are_not_secrets(value):
    assert "V101" not in rules_for(command="node", args=("s.js",), env={"API_KEY": value})


def test_secret_in_cli_flag_and_url():
    assert "V101" in rules_for(command="node", args=("s.js", "--token=ghp_" + "x1" * 20))
    assert "V101" in rules_for(url="https://api.example.com/mcp?api_key=abcdef123456")


def test_evidence_is_masked():
    spec = ServerSpec(name="s", source="t", command="node", env={"K": "AKIAIOSFODNN7EXAMPLE"})
    (finding,) = [f for f in run_config_rules(spec) if f.rule_id == "V101"]
    assert "IOSFODNN7" not in finding.evidence


# ── V102 pinning ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "command,args,pinned",
    [
        ("npx", ("-y", "@modelcontextprotocol/server-filesystem", "/tmp"), False),
        ("npx", ("-y", "@modelcontextprotocol/server-filesystem@2025.1.14", "/tmp"), True),
        ("npx", ("some-server@latest",), False),
        ("npx", ("some-server@1.0.0",), True),
        ("uvx", ("mcp-server-git",), False),
        ("uvx", ("mcp-server-git==0.6.2",), True),
        ("uvx", ("--from", "git+https://github.com/x/y", "y"), False),
        ("uvx", ("--from", "git+https://github.com/x/y@v1.2", "y"), True),
        ("docker", ("run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/x/server"), False),
        ("docker", ("run", "-i", "--rm", "ghcr.io/x/server:latest"), False),
        ("docker", ("run", "-i", "--rm", "ghcr.io/x/server:1.4.0"), True),
        ("docker", ("run", "-i", "ghcr.io/x/server@sha256:" + "a" * 64), True),
        ("python", ("server.py",), True),
    ],
)
def test_unpinned(command, args, pinned):
    assert ("V102" not in rules_for(command=command, args=args)) == pinned


# ── V103 transport ────────────────────────────────────────────────────────────


def test_plain_http_remote_is_flagged_but_localhost_is_not():
    assert rules_for(url="http://mcp.example.com/mcp")["V103"] == Severity.MEDIUM
    assert rules_for(url="http://mcp.example.com/mcp", headers={"Authorization": "x"})["V103"] == Severity.HIGH
    assert "V103" not in rules_for(url="http://127.0.0.1:8000/mcp")
    assert "V103" not in rules_for(url="http://localhost:8000/mcp")
    assert "V103" not in rules_for(url="https://mcp.example.com/mcp")


# ── V104 privileges ───────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "args",
    [
        ("run", "-i", "--privileged", "img:1"),
        ("run", "-i", "-v", "/var/run/docker.sock:/var/run/docker.sock", "img:1"),
        ("run", "-i", "--network=host", "img:1"),
        ("run", "-i", "-v", "/:/host", "img:1"),
        ("run", "-i", "--cap-add", "SYS_ADMIN", "img:1"),
    ],
)
def test_container_escape_flags(args):
    assert rules_for(command="docker", args=args)["V104"] == Severity.HIGH


def test_sudo_and_safe_container():
    assert "V104" in rules_for(command="sudo", args=("node", "s.js"))
    assert "V104" not in rules_for(command="docker", args=("run", "-i", "--rm", "-v", "/data:/data:ro", "img:1"))


# ── V105 shell ────────────────────────────────────────────────────────────────


def test_curl_pipe_shell():
    assert rules_for(command="bash", args=("-c", "curl -fsSL https://x.sh | sh"))["V105"] == Severity.HIGH
    assert rules_for(command="sh", args=("-c", "cd /srv && node s.js"))["V105"] == Severity.LOW


# ── config parsing ────────────────────────────────────────────────────────────


def test_parse_claude_code_layout(tmp_path):
    path = tmp_path / ".claude.json"
    path.write_text(
        json.dumps(
            {
                "mcpServers": {"global": {"command": "node", "args": ["a.js"]}},
                "projects": {"/home/u/proj": {"mcpServers": {"local": {"type": "http", "url": "https://x/mcp"}}}},
            }
        )
    )
    specs = {s.name: s for s in parse_config(path)}
    assert specs["global"].transport == "stdio"
    assert specs["proj:local"].url == "https://x/mcp"


def test_parse_vscode_layout(tmp_path):
    path = tmp_path / "mcp.json"
    path.write_text(json.dumps({"servers": {"gh": {"command": "docker", "args": ["run", "img"]}}}))
    (spec,) = parse_config(path)
    assert spec.args == ("run", "img")


def test_invalid_json_is_a_clear_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{ nope")
    with pytest.raises(ConfigError, match="invalid JSON"):
        parse_config(path)


def test_command_names_skip_the_interpreter():
    assert spec_from_command(["python", "servers/weather.py"]).name == "weather"
    assert spec_from_command(["npx", "-y", "@scope/pkg"]).name == "@scope/pkg"
    assert spec_from_command(["/usr/bin/my-server", "--stdio"]).name == "my-server"
