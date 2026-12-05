"""Unit tests for xAI Grok Responses API client, agentic tool-call zero-leak, and vision opt-in."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from server_incident_scribe.client import (
    DEFAULT_MODEL,
    GrokAPIError,
    ImagePrivacyError,
    build_api_payload,
    generate_report_via_grok,
    resolve_model,
)
from server_incident_scribe.mock_provider import generate_mock_report
from server_incident_scribe.redactor import Redactor

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

SENSITIVE_TOKENS = [
    "kr-db-prod-01",
    "san-ctrl-a",
    "bkp-proxy01",
    "seoul-idc.example",
    "198.51.100.42",
    "192.0.2.20",
    "203.0.113.50",
    "192.0.2.45",
    "192.0.2.10",
    "2001:db8:100::20",
    "00:00:5e:00:53:a1",
    "50:06:01:60:88:60:12:34",
    "50:06:01:60:88:60:12:35",
    "naa.600601601234567890abcdef12345678",
    "SN-STG-904218A",
    "SN-SFP-774102K",
    "ST-RACK04-8821",
    "idc_ops01",
    "svc_veeam_bkp",
    "kim.minsu",
    "noc-alerts@example-idc.test",
    "customer-dba@customer-corp.example",
    "kim.minsu@example-idc.test",
]

# Minimal valid 1x1 PNG bytes for vision tests.
TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _FakeHTTPResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._buf = io.BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_no_sensitive_token_across_agentic_tool_call_round_trips() -> None:
    """Critical privacy test: assert zero original tokens leave in initial OR tool-call turns."""
    sample_files = sorted(SAMPLES_DIR.iterdir())
    docs = [
        (f"/home/kim.minsu/customer-secret/{p.name}", p.read_text(encoding="utf-8"))
        for p in sample_files
    ]
    redactor = Redactor()
    redacted_docs, _ = redactor.redact_documents(docs)

    canned = generate_mock_report(redacted_docs, lang="ko")
    turn_responses = [
        # Turn 1: Grok emits encrypted reasoning + 3 local tool calls
        {
            "output": [
                {
                    "type": "reasoning",
                    "id": "rs_01",
                    "encrypted_content": "enc_reasoning_blob_turn_1",
                },
                {
                    "type": "function_call",
                    "call_id": "call_sources",
                    "name": "list_sources",
                    "arguments": "{}",
                },
                {
                    "type": "function_call",
                    "call_id": "call_grep",
                    "name": "grep_logs",
                    "arguments": json.dumps({"pattern": "RX optical|I/O error"}),
                },
                {
                    "type": "function_call",
                    "call_id": "call_slice",
                    "name": "slice_time_window",
                    "arguments": json.dumps({"start_time": "02:14:00", "end_time": "02:16:00"}),
                },
            ]
        },
        # Turn 2: Grok returns final structured IncidentReport JSON
        {
            "output_text": json.dumps(canned.to_dict(), ensure_ascii=False),
            "output": [],
        },
    ]

    captured_requests: list[dict[str, Any]] = []

    def _fake_urlopen(req: Any, timeout: int = 120) -> _FakeHTTPResponse:
        idx = len(captured_requests)
        captured_requests.append(
            {
                "url": req.full_url,
                "headers": dict(req.header_items()),
                "body": req.data.decode("utf-8"),
            }
        )
        return _FakeHTTPResponse(turn_responses[idx])

    with patch("urllib.request.urlopen", side_effect=_fake_urlopen):
        report = generate_report_via_grok(
            redacted_docs,
            lang="ko",
            api_key="xai-test-dummy-key",
            agentic=True,
            redactor=redactor,
        )

    assert len(captured_requests) == 2

    for turn_idx, req in enumerate(captured_requests):
        assert req["url"] == "https://api.x.ai/v1/responses"
        assert req["headers"]["Authorization"] == "Bearer xai-test-dummy-key"

        sent_lower = req["body"].lower()
        for token in SENSITIVE_TOKENS:
            assert token.lower() not in sent_lower, (
                f"PRIVACY VIOLATION on turn {turn_idx + 1}: original token '{token}' leaked!"
            )
        assert "customer-secret" not in sent_lower

    # Verify Turn 1 payload adheres to docs.x.ai Responses API best practices
    turn1_body = json.loads(captured_requests[0]["body"])
    assert turn1_body["model"] == DEFAULT_MODEL
    assert turn1_body["store"] is False
    assert "reasoning.encrypted_content" in turn1_body["include"]
    assert turn1_body["text"]["format"]["type"] == "json_schema"
    assert turn1_body["text"]["format"]["strict"] is True
    assert len(turn1_body["tools"]) == 3

    # Verify Turn 2 preserved encrypted reasoning AND included all 3 function_call_output items
    turn2_body = json.loads(captured_requests[1]["body"])
    turn2_types = [item.get("type") for item in turn2_body["input"]]
    assert "reasoning" in turn2_types
    assert turn2_types.count("function_call_output") == 3
    assert report.root_cause_hypothesis.is_hypothesis is True
    assert report.language == "ko"


def test_vision_blocked_without_allow_images(tmp_path: Path) -> None:
    img = tmp_path / "alert.png"
    img.write_bytes(TINY_PNG)

    with patch("urllib.request.urlopen") as mock_urlopen:
        with pytest.raises(ImagePrivacyError, match="--allow-images"):
            generate_report_via_grok(
                [("syslog.log", "HOST_1 error")],
                api_key="xai-test-dummy-key",
                image_paths=[str(img)],
                allow_images=False,
            )
        mock_urlopen.assert_not_called()


def test_vision_allowed_builds_multimodal_input(tmp_path: Path) -> None:
    img = tmp_path / "san_alert.png"
    img.write_bytes(TINY_PNG)

    payload = build_api_payload(
        [("syslog.log", "HOST_1 error")],
        lang="en",
        image_paths=[str(img)],
        allow_images=True,
    )
    content = payload["input"][0]["content"]
    image_parts = [p for p in content if p["type"] == "input_image"]
    assert len(image_parts) == 1
    assert image_parts[0]["image_url"].startswith("data:image/png;base64,")
    assert image_parts[0]["detail"] == "high"


def test_resolve_model_precedence(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_MODEL", raising=False)
    assert resolve_model(None) == DEFAULT_MODEL

    monkeypatch.setenv("XAI_MODEL", "grok-4.6")
    assert resolve_model(None) == "grok-4.6"
    assert resolve_model("grok-4.7") == "grok-4.7"


def test_generate_report_requires_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    with pytest.raises(GrokAPIError, match="XAI_API_KEY"):
        generate_report_via_grok([("a.log", "HOST_1 error")])
