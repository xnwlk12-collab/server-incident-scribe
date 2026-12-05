"""Unit tests for Markdown and JSON report formatting."""

from __future__ import annotations

import json

from server_incident_scribe.formatter import render_json, render_markdown
from server_incident_scribe.mock_provider import generate_mock_report


def test_render_markdown_korean() -> None:
    report = generate_mock_report(
        [("syslog.log", "Dec 5 02:14:09 HOST_1 kernel: I/O error on WWN_1")],
        lang="ko",
    )
    md = render_markdown(report)
    assert "## 이벤트 타임라인" in md
    assert "## 추정 원인 (가설)" in md
    assert "추정 가설" in md
    assert "## 고객 전달용 장애 보고서" in md
    assert "HOST_1" in md
    assert "WWN_1" in md


def test_render_markdown_english() -> None:
    report = generate_mock_report(
        [("syslog.log", "Dec 5 02:14:09 HOST_1 kernel: I/O error on WWN_1")],
        lang="en",
    )
    md = render_markdown(report)
    assert "## Event Timeline" in md
    assert "## Suspected Root Cause (Hypothesis)" in md
    assert "## Customer-Facing Incident Report" in md
    assert "HOST_1" in md


def test_render_json_roundtrip() -> None:
    report = generate_mock_report([("syslog.log", "HOST_1 timeout")], lang="ko")
    parsed = json.loads(render_json(report))
    assert parsed["root_cause_hypothesis"]["is_hypothesis"] is True
    assert isinstance(parsed["timeline"], list)
    assert len(parsed["root_cause_hypothesis"]["evidence_lines"]) >= 1
