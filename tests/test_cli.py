"""End-to-end CLI tests for `scribe`."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from server_incident_scribe.cli import main

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _sample_paths() -> list[str]:
    return [str(p) for p in sorted(SAMPLES_DIR.iterdir())]


def test_cli_report_mock_korean_and_unredact(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    map_file = tmp_path / "map.json"
    out_file = tmp_path / "report.md"

    rc = main(
        [
            "report",
            *_sample_paths(),
            "--mock",
            "--map-file",
            str(map_file),
            "-o",
            str(out_file),
        ]
    )
    assert rc == 0
    assert map_file.is_file()
    report_md = out_file.read_text(encoding="utf-8")
    assert "## 이벤트 타임라인" in report_md
    assert "## 추정 원인 (가설)" in report_md
    assert "## 고객 전달용 장애 보고서" in report_md
    assert "HOST_1" in report_md
    assert "kr-db-prod-01" not in report_md

    restored_file = tmp_path / "report_restored.md"
    rc_unredact = main(
        ["unredact", str(out_file), "--map", str(map_file), "-o", str(restored_file)]
    )
    assert rc_unredact == 0
    restored = restored_file.read_text(encoding="utf-8")
    assert "kr-db-prod-01" in restored
    assert "HOST_1" not in restored


def test_cli_report_mock_inline_unredact(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = main(
        [
            "report",
            *_sample_paths(),
            "--mock",
            "--lang",
            "en",
            "--unredact",
            "--no-save-map",
        ]
    )
    assert rc == 0
    captured = capsys.readouterr()
    assert "## Event Timeline" in captured.out
    assert "kr-db-prod-01" in captured.out
    assert "HOST_1" not in captured.out


def test_cli_dry_run_makes_no_network_call_and_leaks_nothing(
    capsys: pytest.CaptureFixture[str],
) -> None:
    with patch("urllib.request.urlopen") as mock_urlopen:
        rc = main(["report", *_sample_paths(), "--dry-run"])
        assert rc == 0
        mock_urlopen.assert_not_called()

    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["dry_run"] is True
    assert data["network_call"] is False
    assert data["endpoint"] == "https://api.x.ai/v1/responses"
    assert data["agentic_tools_enabled"] is True
    assert data["redaction_summary"]["total_unique_tokens"] >= 20

    raw_json = captured.out.lower()
    for secret in [
        "kr-db-prod-01",
        "san-ctrl-a",
        "192.0.2.10",
        "2001:db8:100::20",
        "sn-stg-904218a",
        "kim.minsu",
        "50:06:01:60:88:60:12:34",
    ]:
        assert secret not in raw_json


def test_cli_image_blocked_by_default_and_warns_when_allowed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    img = tmp_path / "alert.png"
    img.write_bytes(TINY_PNG)

    # Blocked without --allow-images
    with patch("urllib.request.urlopen") as mock_urlopen:
        rc_blocked = main(["report", *_sample_paths(), "--image", str(img), "--dry-run"])
        assert rc_blocked == 1
        mock_urlopen.assert_not_called()
    err_blocked = capsys.readouterr().err
    assert "--allow-images" in err_blocked

    # Allowed with --allow-images prints warning and includes image preview
    rc_allowed = main(
        ["report", *_sample_paths(), "--image", str(img), "--allow-images", "--dry-run"]
    )
    assert rc_allowed == 0
    captured = capsys.readouterr()
    assert "WARNING" in captured.err
    assert "NOT locally redacted" in captured.err
    parsed = json.loads(captured.out)
    assert parsed["images_attached"] == 1


def test_cli_auto_mock_when_no_api_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    with patch("urllib.request.urlopen") as mock_urlopen:
        rc = main(["report", *_sample_paths(), "--no-save-map"])
        assert rc == 0
        mock_urlopen.assert_not_called()

    captured = capsys.readouterr()
    assert "XAI_API_KEY not set" in captured.err
    assert "## 고객 전달용 장애 보고서" in captured.out


def test_cli_live_flag_fails_without_api_key(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("XAI_API_KEY", raising=False)
    rc = main(["report", *_sample_paths(), "--live", "--no-save-map"])
    assert rc == 1
    captured = capsys.readouterr()
    assert "XAI_API_KEY" in captured.err
