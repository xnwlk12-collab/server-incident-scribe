"""Unit tests for MCP stdio server (`scribe mcp`), LocalLogToolbox, and synthetic eval harness."""

from __future__ import annotations

import io
import json
from pathlib import Path

from evals.run_evals import run_eval_suite
from server_incident_scribe.mcp_server import handle_jsonrpc_message, serve_stdio
from server_incident_scribe.redactor import Redactor
from server_incident_scribe.tools import LocalLogToolbox


def test_toolbox_re_redacts_defense_in_depth() -> None:
    redactor = Redactor()
    # Even if a raw IP were somehow present, LocalLogToolbox re-redacts outputs
    toolbox = LocalLogToolbox(
        [("01_syslog.log", "Dec 5 02:14:09 HOST_1 kernel: I/O error from 192.0.2.99")],
        redactor=redactor,
    )
    grep_out = toolbox.execute("grep_logs", {"pattern": "I/O error"})
    assert "192.0.2.99" not in grep_out
    assert "IP_1" in grep_out

    slice_out = toolbox.execute(
        "slice_time_window", {"start_time": "02:14:00", "end_time": "02:15:00"}
    )
    assert "192.0.2.99" not in slice_out
    assert "02:14:09" in slice_out

    sources_out = json.loads(toolbox.execute("list_sources", {}))
    assert sources_out["sources"][0]["source"] == "01_syslog.log"
    assert sources_out["sources"][0]["line_count"] == 1


def test_mcp_server_initialize_list_and_roundtrip(tmp_path: Path) -> None:
    map_file = tmp_path / "mcp-map.json"

    init_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "server-incident-scribe"

    list_resp = handle_jsonrpc_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert list_resp is not None
    tool_names = [t["name"] for t in list_resp["result"]["tools"]]
    assert tool_names == ["redact", "draft_report", "unredact"]

    # 1. redact
    redact_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "redact",
                "arguments": {
                    "text": "Dec  5 02:14:09 kr-db-prod-01 kernel: link down on 192.0.2.10",
                    "map_file": str(map_file),
                },
            },
        }
    )
    assert redact_resp is not None
    assert redact_resp["result"]["isError"] is False
    redact_data = json.loads(redact_resp["result"]["content"][0]["text"])
    assert "kr-db-prod-01" not in redact_data["redacted_text"]
    assert "192.0.2.10" not in redact_data["redacted_text"]
    assert "HOST_1" in redact_data["redacted_text"]
    assert map_file.is_file()

    # 2. draft_report (mock mode)
    draft_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "draft_report",
                "arguments": {
                    "logs": [
                        {
                            "name": "syslog.log",
                            "content": "Dec  5 02:14:09 kr-db-prod-01 kernel: I/O error on 192.0.2.10",
                        }
                    ],
                    "lang": "ko",
                    "mock": True,
                    "map_file": str(map_file),
                },
            },
        }
    )
    assert draft_resp is not None
    draft_data = json.loads(draft_resp["result"]["content"][0]["text"])
    assert draft_data["mode"] == "mock"
    assert "HOST_1" in draft_data["markdown"]
    assert "kr-db-prod-01" not in draft_data["markdown"]

    # 3. unredact
    unredact_resp = handle_jsonrpc_message(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "unredact",
                "arguments": {
                    "text": draft_data["markdown"],
                    "map_file": str(map_file),
                },
            },
        }
    )
    assert unredact_resp is not None
    restored_data = json.loads(unredact_resp["result"]["content"][0]["text"])
    assert "kr-db-prod-01" in restored_data["restored_text"]
    assert "HOST_1" not in restored_data["restored_text"]


def test_mcp_stdio_loop_handles_notifications_and_ping() -> None:
    stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"})
        + "\n"
    )
    stdout = io.StringIO()
    rc = serve_stdio(stdin=stdin, stdout=stdout)
    assert rc == 0
    lines = [line for line in stdout.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1
    assert json.loads(lines[0]) == {"jsonrpc": "2.0", "id": 99, "result": {}}


def test_synthetic_eval_suite_zero_leaks_and_pipeline_checks() -> None:
    result = run_eval_suite(live=False, lang="ko")
    summary = result["summary"]
    assert summary["total_cases"] == 5
    assert summary["total_leaked_tokens"] == 0
    assert summary["redaction_leak_rate"] == 0.0
    assert summary["all_pipeline_checks_passed"] is True
    assert summary["all_hypotheses_labeled"] is True
    assert summary["all_have_evidence"] is True
    assert summary["live_rca_match_rate"] is None
    assert "pending" in summary["live_rca_accuracy_status"].lower()
