"""Unit tests for the local redaction engine, mapping persistence, and round-trip restore."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from server_incident_scribe.redactor import RedactionMapping, Redactor, unredact_text

SAMPLES_DIR = Path(__file__).resolve().parent.parent / "samples"

ALL_SAMPLE_SECRETS = [
    # Hostnames & FQDNs
    "kr-db-prod-01",
    "kr-db-prod-01.seoul-idc.example",
    "san-ctrl-a",
    "san-ctrl-a.seoul-idc.example",
    "bkp-proxy01",
    "bkp-proxy01.seoul-idc.example",
    # IPv4 & IPv6
    "198.51.100.42",
    "192.0.2.20",
    "203.0.113.50",
    "192.0.2.45",
    "192.0.2.10",
    "2001:db8:100::20",
    # MAC & WWNs
    "00:00:5e:00:53:a1",
    "50:06:01:60:88:60:12:34",
    "50:06:01:60:88:60:12:35",
    "naa.600601601234567890abcdef12345678",
    # Serial numbers
    "SN-STG-904218A",
    "SN-SFP-774102K",
    "ST-RACK04-8821",
    # Users & Emails
    "idc_ops01",
    r"CORP\svc_veeam_bkp",
    "kim.minsu",
    "noc-alerts@example-idc.test",
    "customer-dba@customer-corp.example",
    "kim.minsu@example-idc.test",
]


def test_redacts_all_supported_entity_types() -> None:
    raw = (
        "Dec  5 02:14:09 app-node-01 sshd[123]: Accepted publickey for park.jihoon "
        "from 192.0.2.15 port 44321\n"
        "ipv6=[2001:db8:85a3::8a2e:370:7334]:443 mac=00:00:5e:00:53:ff "
        "cisco=0000.5e00.53aa\n"
        "wwn1=50:06:01:60:88:60:aa:bb wwn2=0x500601608860ccdd "
        "lun=naa.600601601234567890abcdef12345678\n"
        "Serial Number: SN-DELL-88412K Service Tag: TAG99201X\n"
        "Initiated by: CORP\\svc_backup_ops email=oncall@idc-lab.example\n"
        "Target: db02.seoul-idc.example\n"
    )
    redactor = Redactor()
    result = redactor.redact_text(raw)

    for secret in [
        "app-node-01",
        "park.jihoon",
        "192.0.2.15",
        "2001:db8:85a3::8a2e:370:7334",
        "00:00:5e:00:53:ff",
        "0000.5e00.53aa",
        "50:06:01:60:88:60:aa:bb",
        "0x500601608860ccdd",
        "naa.600601601234567890abcdef12345678",
        "SN-DELL-88412K",
        "TAG99201X",
        r"CORP\svc_backup_ops",
        "oncall@idc-lab.example",
        "db02.seoul-idc.example",
    ]:
        assert secret not in result.redacted_text, f"Leaked secret: {secret}"

    # WWN must not be partially matched as MAC
    counts = result.mapping.counts_by_category()
    assert counts["WWN"] == 3
    assert counts["MAC"] == 2
    assert counts["IPV6"] == 1
    assert counts["IP"] == 1
    assert counts["EMAIL"] == 1
    assert counts["SERIAL"] == 2
    assert counts["USER"] == 2
    assert counts["HOST"] == 2

    # Round-trip exact restore
    assert unredact_text(result.redacted_text, result.mapping) == raw


def test_consistent_placeholders_across_repeats_and_documents() -> None:
    docs = [
        (
            "syslog.log",
            "Dec  5 02:14:09 web-prod-01 kernel: link down on 192.0.2.10\n"
            "Dec  5 02:15:00 web-prod-01 sshd: Accepted publickey for ops_lee from 198.51.100.7\n",
        ),
        (
            "notes.txt",
            "Checked web-prod-01 (192.0.2.10) with ops_lee from 198.51.100.7.\n",
        ),
    ]
    redactor = Redactor()
    redacted_docs, mapping = redactor.redact_documents(docs)

    combined = "\n".join(content for _, content in redacted_docs)
    for secret in ["web-prod-01", "192.0.2.10", "198.51.100.7", "ops_lee"]:
        assert secret not in combined

    # Same placeholder reused in both files
    assert "HOST_1" in redacted_docs[0][1]
    assert "HOST_1" in redacted_docs[1][1]
    assert "IP_1" in redacted_docs[0][1]
    assert "IP_1" in redacted_docs[1][1]
    assert "USER_1" in redacted_docs[0][1]
    assert "USER_1" in redacted_docs[1][1]

    # Exact round-trip for each document
    for (_, orig), (_, red) in zip(docs, redacted_docs):
        assert unredact_text(red, mapping) == orig


def test_no_false_positives_on_timestamps_filenames_and_root() -> None:
    raw = (
        "2026-12-05T02:14:09Z INFO kernel: qla2xxx [0000:3b:00.0] "
        "checking vmkernel.log and systemd.service as USER=root\n"
    )
    result = Redactor().redact_text(raw)
    assert "02:14:09" in result.redacted_text
    assert "0000:3b:00.0" in result.redacted_text
    assert "vmkernel.log" in result.redacted_text
    assert "systemd.service" in result.redacted_text
    assert "USER=root" in result.redacted_text
    assert result.mapping.placeholder_to_original == {}


def test_unredact_handles_more_than_ten_placeholders_without_prefix_collision() -> None:
    lines = [f"host=node-{i:02d}.idc.example" for i in range(1, 13)]
    raw = "\n".join(lines)
    result = Redactor().redact_text(raw)
    assert "HOST_1" in result.redacted_text
    assert "HOST_12" in result.redacted_text
    assert unredact_text(result.redacted_text, result.mapping) == raw


def test_unredact_handles_korean_particles() -> None:
    result = Redactor().redact_text("host=kr-db-prod-01 ip=192.0.2.10")
    korean_text = "HOST_1의 스토리지 경로 및 HOST_1에서 IP_1로 접속 확인."
    restored = unredact_text(korean_text, result.mapping)
    assert restored == "kr-db-prod-01의 스토리지 경로 및 kr-db-prod-01에서 192.0.2.10로 접속 확인."


def test_mapping_save_load_and_permissions(tmp_path: Path) -> None:
    result = Redactor().redact_text("host=db01.idc.example ip=192.0.2.99")
    map_path = tmp_path / "secret-map.json"
    result.mapping.save(map_path)

    loaded = RedactionMapping.load(map_path)
    assert loaded.placeholder_to_original == result.mapping.placeholder_to_original
    assert unredact_text(result.redacted_text, loaded) == "host=db01.idc.example ip=192.0.2.99"

    if os.name == "posix":
        mode = stat.S_IMODE(map_path.stat().st_mode)
        assert mode == 0o600


def test_sample_logs_have_zero_leaks() -> None:
    sample_files = sorted(SAMPLES_DIR.iterdir())
    assert len(sample_files) == 4
    docs = [(str(p), p.read_text(encoding="utf-8")) for p in sample_files]

    redacted_docs, mapping = Redactor().redact_documents(docs)
    combined = "\n".join(content for _, content in redacted_docs)

    for secret in ALL_SAMPLE_SECRETS:
        assert secret.lower() not in combined.lower(), f"Sample secret leaked: {secret}"

    # Verify every single category was detected in the sample corpus
    counts = mapping.counts_by_category()
    for category in ("HOST", "IP", "IPV6", "MAC", "WWN", "SERIAL", "USER", "EMAIL"):
        assert counts.get(category, 0) >= 1, f"Expected at least 1 {category} redacted"
