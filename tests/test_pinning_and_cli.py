import json
import os
from pathlib import Path

import anyio
import pytest
from conftest import EXAMPLES, load_example

from mcp_vigil.cli import main
from mcp_vigil.models import ServerSpec
from mcp_vigil.rules.pinning import compare, load_lock, write_lock
from mcp_vigil.scanner import inspect_server


def scan_example(monkeypatch, rugpull: bool):
    if rugpull:
        monkeypatch.setenv("VIGIL_DEMO_RUGPULL", "1")
    else:
        monkeypatch.delenv("VIGIL_DEMO_RUGPULL", raising=False)
    module = load_example("poisoned_server")
    return anyio.run(inspect_server, ServerSpec(name="calc", source="t"), 20.0, module.server)


def test_rug_pull_is_detected(tmp_path, monkeypatch):
    lock_path = tmp_path / "lock.json"
    before = scan_example(monkeypatch, rugpull=False)
    write_lock(lock_path, [before])
    assert compare([before], load_lock(lock_path)) == []

    after = scan_example(monkeypatch, rugpull=True)
    changed = compare([after], load_lock(lock_path))
    assert [(f.rule_id, f.location) for f in changed] == [("V301", "tool:add")]


def test_unpinned_server_is_reported_as_info(tmp_path, monkeypatch):
    inv = scan_example(monkeypatch, rugpull=False)
    (finding,) = compare([inv], load_lock(tmp_path / "missing.json"))
    assert finding.rule_id == "V303"


def test_lock_file_is_stable_json(tmp_path, monkeypatch):
    inv = scan_example(monkeypatch, rugpull=False)
    path = tmp_path / "lock.json"
    write_lock(path, [inv])
    data = json.loads(path.read_text())
    assert set(data["servers"]["calc"]["tools"]) == {"add", "get_weather", "format_text", "run_command"}
    assert all(h.startswith("sha256:") for h in data["servers"]["calc"]["tools"].values())


# ── CLI end to end (real stdio subprocesses of our own example servers) ─────


def run_cli(args, capsys):
    code = main(args)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_static_scan_of_demo_config(capsys):
    code, out, _ = run_cli(["scan", str(EXAMPLES / "demo_config.json"), "--no-color"], capsys)
    assert code == 1
    for rule in ("V101", "V102", "V103", "V104"):
        assert rule in out


def test_fail_on_none_and_min_severity(capsys):
    code, out, _ = run_cli(
        ["scan", str(EXAMPLES / "demo_config.json"), "--fail-on", "none", "--min-severity", "high", "--no-color"],
        capsys,
    )
    assert code == 0
    assert "V102" not in out  # medium findings hidden


def test_stdio_scan_json(python_exe, capsys):
    code, out, _ = run_cli(
        [
            "scan",
            "--stdio",
            f"{python_exe} {EXAMPLES / 'poisoned_server.py'}",
            "--stdio",
            f"{python_exe} {EXAMPLES / 'mail_server.py'}",
            "-f",
            "json",
        ],
        capsys,
    )
    report = json.loads(out)
    assert code == 1
    assert {s["name"] for s in report["servers"]} == {"poisoned_server", "mail_server"}
    assert all(s["reached"] for s in report["servers"])
    assert {f["rule_id"] for f in report["findings"]} >= {"V201", "V202", "V204", "V205", "V206"}


def test_sarif_output(tmp_path, python_exe, capsys):
    out_file = tmp_path / "report.sarif"
    run_cli(
        ["scan", "--stdio", f"{python_exe} {EXAMPLES / 'poisoned_server.py'}", "-f", "sarif", "-o", str(out_file)],
        capsys,
    )
    sarif = json.loads(out_file.read_text())
    run = sarif["runs"][0]
    assert sarif["version"] == "2.1.0"
    assert run["tool"]["driver"]["name"] == "mcp-vigil"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert all(res["ruleId"] == rule_ids[res["ruleIndex"]] for res in run["results"])
    assert {res["level"] for res in run["results"]} <= {"error", "warning", "note"}
    # Property names allowed by the SARIF 2.1.0 schema; GitHub rejects the upload on any other.
    result_keys = {
        "ruleId",
        "ruleIndex",
        "rule",
        "kind",
        "level",
        "message",
        "analysisTarget",
        "locations",
        "guid",
        "correlationGuid",
        "occurrenceCount",
        "partialFingerprints",
        "fingerprints",
        "stacks",
        "codeFlows",
        "graphs",
        "graphTraversals",
        "relatedLocations",
        "suppressions",
        "baselineState",
        "rank",
        "attachments",
        "hostedViewerUri",
        "workItemUris",
        "provenance",
        "fixes",
        "taxa",
        "webRequest",
        "webResponse",
        "properties",
    }
    location_keys = {
        "id",
        "physicalLocation",
        "logicalLocations",
        "message",
        "annotations",
        "relationships",
        "properties",
    }
    for res in run["results"]:
        assert set(res) <= result_keys, set(res) - result_keys
        for loc in res["locations"]:
            assert set(loc) <= location_keys, set(loc) - location_keys


def test_missing_command_is_reported_not_fatal(capsys):
    code, out, _ = run_cli(
        [
            "scan",
            "--stdio",
            "definitely-not-a-real-mcp-server-xyz",
            "--no-color",
            "--fail-on",
            "none",
            "--timeout",
            "10",
        ],
        capsys,
    )
    assert code == 0
    assert "V900" in out


def test_update_lock_then_compare(tmp_path, python_exe, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "cfg.json"
    server = str(EXAMPLES / "poisoned_server.py")
    cfg.write_text(json.dumps({"mcpServers": {"calc": {"command": python_exe, "args": [server]}}}))
    code, _, err = run_cli(["scan", str(cfg), "--connect", "--update-lock", "--fail-on", "none"], capsys)
    assert code == 0 and "pinned 1 server" in err
    assert Path("mcp-vigil.lock.json").is_file()

    cfg.write_text(
        json.dumps(
            {"mcpServers": {"calc": {"command": python_exe, "args": [server], "env": {"VIGIL_DEMO_RUGPULL": "1"}}}}
        )
    )
    code, out, _ = run_cli(
        [
            "scan",
            str(cfg),
            "--connect",
            "--lock",
            "mcp-vigil.lock.json",
            "--no-color",
            "--min-severity",
            "high",
            "--fail-on",
            "none",
        ],
        capsys,
    )
    assert "V301" in out


def test_no_servers_is_an_error(tmp_path, capsys):
    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    code, _, err = run_cli(["scan", str(empty)], capsys)
    assert code == 2 and "no MCP servers" in err


@pytest.mark.skipif(os.name == "nt", reason="paths differ")
def test_rules_command(capsys):
    code, out, _ = run_cli(["rules"], capsys)
    assert code == 0 and "V301" in out


def test_remote_targets_carry_configured_headers():
    from mcp_vigil.models import ServerSpec
    from mcp_vigil.scanner import _connection_target

    plain = _connection_target(ServerSpec(name="a", source="t", url="https://x.example/mcp"))
    assert plain == "https://x.example/mcp"
    authed = _connection_target(
        ServerSpec(name="b", source="t", url="https://x.example/mcp", headers={"Authorization": "Bearer t"})
    )
    assert hasattr(authed, "__aenter__")
