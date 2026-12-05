"""Deterministic offline mock provider using LocalLogToolbox for tests, evals, and zero-cost demos."""

from __future__ import annotations

import json
import re

from .models import (
    ImpactAssessment,
    IncidentReport,
    NextStep,
    RootCauseHypothesis,
    TimelineEvent,
)
from .redactor import PLACEHOLDER_RE
from .tools import LocalLogToolbox


def _extract_placeholders(redacted_docs: list[tuple[str, str]]) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    seen: set[str] = set()
    for _, content in redacted_docs:
        for token in PLACEHOLDER_RE.findall(content):
            if token in seen:
                continue
            seen.add(token)
            category = token.rsplit("_", 1)[0]
            found.setdefault(category, []).append(token)
    return found


def _pick(found: dict[str, list[str]], category: str, index: int, fallback: str) -> str:
    items = found.get(category, [])
    if index < len(items):
        return items[index]
    return fallback


def _detect_scenario(combined_text: str) -> str:
    lower = combined_text.lower()
    if any(k in lower for k in ("certificate has expired", "x509", "ssl_handshake", "cert expired", "tls handshake")):
        return "tls_cert_expiry"
    if any(k in lower for k in ("raid", "degraded", "rebuild", "megaraid", "perc", "pd_failed")):
        return "raid_degraded_rebuild"
    if any(k in lower for k in ("bgp", "lacp", "802.3ad", "bond0", "hold timer", "flap")):
        return "network_lacp_flap"
    if any(k in lower for k in ("smartd", "smart", "uncorrectable", "reallocated_sector", "nvme", "media error")):
        return "disk_smart_failure"
    return "san_backup_sfp"


def _gather_evidence_via_toolbox(redacted_docs: list[tuple[str, str]]) -> list[str]:
    toolbox = LocalLogToolbox(redacted_docs)
    pattern = r"(error|fail|timeout|offline|degraded|link down|i/o|path|aborted|crc|fault|reset|expired|flap|smart|rebuild)"
    raw = toolbox.execute("grep_logs", {"pattern": pattern, "max_matches": 4})
    parsed = json.loads(raw)
    lines = [m["text"] for m in parsed.get("matches", [])]
    if lines:
        return lines
    for _, content in redacted_docs:
        for line in content.splitlines():
            if line.strip():
                lines.append(line.strip())
                if len(lines) >= 2:
                    return lines
    return ["No error lines detected in input."]


def generate_mock_report(
    redacted_docs: list[tuple[str, str]],
    *,
    lang: str = "ko",
) -> IncidentReport:
    """Return a deterministic IncidentReport referencing the input's actual placeholders and evidence."""
    found = _extract_placeholders(redacted_docs)
    host1 = _pick(found, "HOST", 0, "HOST_1")
    host2 = _pick(found, "HOST", 1, host1)
    host3 = _pick(found, "HOST", 2, host2)
    ip1 = _pick(found, "IP", 0, "IP_1")
    wwn1 = _pick(found, "WWN", 0, "WWN_1")
    serial1 = _pick(found, "SERIAL", 0, "SERIAL_1")
    user1 = _pick(found, "USER", 0, "USER_1")

    combined = "\n".join(content for _, content in redacted_docs)
    scenario = _detect_scenario(combined)
    evidence = _gather_evidence_via_toolbox(redacted_docs)
    affected = list(dict.fromkeys([host1, host2, host3]))

    if scenario == "disk_smart_failure":
        return _mock_disk_smart(host1, serial1, evidence, affected, lang)
    if scenario == "raid_degraded_rebuild":
        return _mock_raid_degraded(host1, serial1, evidence, affected, lang)
    if scenario == "network_lacp_flap":
        return _mock_network_lacp(host1, host2, ip1, evidence, affected, lang)
    if scenario == "tls_cert_expiry":
        return _mock_tls_cert(host1, ip1, evidence, affected, lang)
    return _mock_san_backup(host1, host2, host3, ip1, wwn1, serial1, user1, evidence, affected, lang)


def _mock_disk_smart(
    host1: str, serial1: str, evidence: list[str], affected: list[str], lang: str
) -> IncidentReport:
    if lang == "en":
        return IncidentReport(
            title=f"NVMe/Disk SMART Media Failure on {host1}",
            severity="P2-High",
            language="en",
            summary=f"Drive SMART uncorrectable media errors and read I/O failures occurred on {host1} (S/N {serial1}).",
            timeline=[
                TimelineEvent("04:11:02", "syslog", f"SMART daemon reported rising reallocated/uncorrectable sectors on {host1} (S/N {serial1})."),
                TimelineEvent("04:12:19", "syslog", f"Kernel logged unrecovered read I/O error on {host1} block device."),
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=True,
                confidence="high",
                hypothesis=f"[Hypothesis] Physical NAND/media degradation on disk drive S/N {serial1} in {host1} caused SMART uncorrectable read errors and I/O failures.",
                evidence_lines=evidence,
                alternative_hypotheses=["Loose SAS/NVMe backplane seating or controller cable fault."],
            ),
            impact=ImpactAssessment(affected, f"Elevated disk read latency and failed I/O operations on {host1}.", "15 minutes", "Medium — replace failing drive immediately."),
            actions_taken=[f"Collected SMART telemetry for S/N {serial1} on {host1} and cordoned workload."],
            next_steps=[NextStep("immediate", f"Replace failing disk S/N {serial1} on {host1} and verify array health.", "IDC Hardware Engineer")],
            customer_report=f"Dear Customer,\n\nA failing disk (S/N {serial1}) on {host1} triggered SMART media and read I/O errors. We recommend immediate drive replacement.\n\nBest regards,\nIDC Technical Support Team",
        )
    return IncidentReport(
        title=f"{host1} 디스크 SMART 미디어 불량 및 I/O 오류 보고서",
        severity="P2-High",
        language="ko",
        summary=f"{host1}(S/N {serial1})에서 디스크 SMART Uncorrectable 미디어 오류 및 읽기 I/O 장애가 발생하였습니다.",
        timeline=[
            TimelineEvent("04:11:02", "syslog", f"{host1}(S/N {serial1}) SMART 배드 섹터 및 미디어 오류 임계치 초과."),
            TimelineEvent("04:12:19", "syslog", f"{host1} 블록 디바이스 읽기 I/O 오류 발생."),
        ],
        root_cause_hypothesis=RootCauseHypothesis(
            is_hypothesis=True,
            confidence="high",
            hypothesis=f"[가설] {host1}에 장착된 디스크(S/N {serial1})의 물리적 미디어(SMART) 열화로 인해 복구 불가 읽기 I/O 오류가 발생한 것으로 추정됩니다.",
            evidence_lines=evidence,
            alternative_hypotheses=["서버 백플레인 슬롯 접촉 불량 가능성"],
        ),
        impact=ImpactAssessment(affected, f"{host1} 디스크 읽기 지연 및 I/O 오류 발생.", "약 15분", "중간 — 즉시 디스크 교체 필요."),
        actions_taken=[f"{host1} 디스크(S/N {serial1}) SMART 상세 로그 확보 및 상태 점검."],
        next_steps=[NextStep("immediate", f"{host1} 불량 디스크(S/N {serial1}) 교체 및 정합성 검증.", "IDC 하드웨어 엔지니어")],
        customer_report=f"안녕하세요, 고객사 담당자님.\n\n{host1} 서버 디스크(S/N {serial1})에서 SMART 미디어 오류가 감지되었습니다. 예방적 즉시 교체를 권장드립니다.\n\n감사합니다.\nIDC 기술지원팀 드림",
    )


def _mock_raid_degraded(
    host1: str, serial1: str, evidence: list[str], affected: list[str], lang: str
) -> IncidentReport:
    if lang == "en":
        return IncidentReport(
            title=f"RAID Array Degraded & Rebuild Latency on {host1}",
            severity="P2-High",
            language="en",
            summary=f"A physical drive failure placed the RAID volume on {host1} (S/N {serial1}) into degraded state, triggering hot-spare rebuild I/O contention.",
            timeline=[
                TimelineEvent("03:05:10", "raid_log", f"RAID controller on {host1} marked physical drive offline (S/N {serial1}) and transitioned volume to DEGRADED."),
                TimelineEvent("03:05:45", "raid_log", f"Hot-spare RAID rebuild started on {host1}, increasing write latency."),
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=True,
                confidence="high",
                hypothesis=f"[Hypothesis] Physical drive fault (S/N {serial1}) degraded the hardware RAID array on {host1}, and active rebuild traffic caused storage latency.",
                evidence_lines=evidence,
                alternative_hypotheses=["RAID controller cache battery (BBU) write-through fallback."],
            ),
            impact=ImpactAssessment(affected, f"RAID redundancy reduced and elevated I/O latency during rebuild on {host1}.", "Ongoing until rebuild completes", "Low — RAID parity preserved data integrity."),
            actions_taken=[f"Verified hot-spare rebuild progress on {host1} and logged drive S/N {serial1} for RMA."],
            next_steps=[NextStep("immediate", f"Replace faulted RAID drive S/N {serial1} on {host1} after rebuild verification.", "IDC Hardware Engineer")],
            customer_report=f"Dear Customer,\n\nThe RAID array on {host1} entered a degraded state due to a failed drive (S/N {serial1}). Hot-spare rebuild is underway with no data loss.\n\nBest regards,\nIDC Technical Support Team",
        )
    return IncidentReport(
        title=f"{host1} RAID 볼륨 Degraded 및 리빌드 지연 보고서",
        severity="P2-High",
        language="ko",
        summary=f"{host1}(S/N {serial1}) 물리 디스크 장애로 RAID 볼륨이 Degraded 상태로 전환되었으며 리빌드 과정에서 I/O 지연이 발생하였습니다.",
        timeline=[
            TimelineEvent("03:05:10", "raid_log", f"{host1} RAID 컨트롤러 물리 디스크(S/N {serial1}) Offline 처리 및 볼륨 Degraded 전환."),
            TimelineEvent("03:05:45", "raid_log", f"{host1} Hot-spare 리빌드 개시 및 쓰기 지연 상승."),
        ],
        root_cause_hypothesis=RootCauseHypothesis(
            is_hypothesis=True,
            confidence="high",
            hypothesis=f"[가설] {host1} RAID 어레이 내 물리 디스크(S/N {serial1}) 고장으로 Degraded 상태에 진입하였으며, 리빌드 I/O 부하로 지연이 발생한 것으로 추정됩니다.",
            evidence_lines=evidence,
            alternative_hypotheses=["RAID 컨트롤러 캐시 배터리(BBU) 방전으로 인한 Write-Through 전환 가능성"],
        ),
        impact=ImpactAssessment(affected, f"{host1} RAID 이중화 저하 및 리빌드 중 디스크 I/O 지연.", "리빌드 완료 시까지", "낮음 — RAID 패리티로 데이터 정합성 유지."),
        actions_taken=[f"{host1} Hot-spare 리빌드 진행률 확인 및 불량 디스크(S/N {serial1}) RMA 접수."],
        next_steps=[NextStep("immediate", f"{host1} 불량 디스크(S/N {serial1}) 교체 및 리빌드 완료 확인.", "IDC 하드웨어 엔지니어")],
        customer_report=f"안녕하세요, 고객사 담당자님.\n\n{host1} RAID 볼륨이 디스크(S/N {serial1}) 장애로 Degraded 상태가 되었으며 현재 정상 리빌드 중입니다.\n\n감사합니다.\nIDC 기술지원팀 드림",
    )


def _mock_network_lacp(
    host1: str, host2: str, ip1: str, evidence: list[str], affected: list[str], lang: str
) -> IncidentReport:
    if lang == "en":
        return IncidentReport(
            title=f"LACP Bond Flap & BGP Session Drop on {host1}",
            severity="P1-Critical",
            language="en",
            summary=f"Repeated LACP member link flaps on {host1} and BGP hold-timer expiry with peer {ip1} caused transient packet loss.",
            timeline=[
                TimelineEvent("11:20:04", "network_log", f"LACP bond0 member port flapped down on {host1} / {host2}."),
                TimelineEvent("11:20:35", "network_log", f"BGP neighbor {ip1} session dropped due to hold timer expired."),
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=True,
                confidence="high",
                hypothesis=f"[Hypothesis] Physical uplink LACP link flapping between {host1} and TOR switch {host2} triggered BGP hold-timer expiration with peer {ip1}.",
                evidence_lines=evidence,
                alternative_hypotheses=["Switch optics degradation or mismatched LACP rate configuration."],
            ),
            impact=ImpactAssessment(affected, f"Intermittent packet loss and route reconvergence on {host1}.", "12 minutes", "None — network transport impact only."),
            actions_taken=[f"Isolated flapping LACP member on {host1} and verified BGP peer {ip1} recovery."],
            next_steps=[NextStep("immediate", f"Inspect uplink transceiver and patch cable between {host1} and {host2}.", "IDC Network Engineer")],
            customer_report=f"Dear Customer,\n\nAn LACP uplink flap on {host1} caused a brief BGP session reset with {ip1}. Traffic stabilized after isolating the flapping link.\n\nBest regards,\nIDC Technical Support Team",
        )
    return IncidentReport(
        title=f"{host1} LACP 링크 플랩 및 BGP 세션 단절 보고서",
        severity="P1-Critical",
        language="ko",
        summary=f"{host1}의 LACP 본딩 포트 플랩 및 {ip1} BGP 피어 Hold Timer 만료로 일시적 패킷 손실이 발생하였습니다.",
        timeline=[
            TimelineEvent("11:20:04", "network_log", f"{host1} / {host2} LACP bond0 멤버 포트 링크 다운/업 반복 감지."),
            TimelineEvent("11:20:35", "network_log", f"BGP 피어 {ip1} Hold Timer 만료로 세션 단절."),
        ],
        root_cause_hypothesis=RootCauseHypothesis(
            is_hypothesis=True,
            confidence="high",
            hypothesis=f"[가설] {host1}과 TOR 스위치 {host2} 간 업링크 LACP 포트 플랩이 BGP 피어({ip1}) 세션 단절 및 라우팅 재수렴을 유발한 것으로 추정됩니다.",
            evidence_lines=evidence,
            alternative_hypotheses=["광 트랜시버 열화 또는 LACP fast/slow 타이머 불일치 가능성"],
        ),
        impact=ImpactAssessment(affected, f"{host1} 구간 일시적 패킷 손실 및 경로 재수렴.", "약 12분", "없음 — 네트워크 전송 계층 일시 영향."),
        actions_taken=[f"{host1} 플랩 발생 멤버 포트 격리 및 BGP 피어 {ip1} 정상 복구 확인."],
        next_steps=[NextStep("immediate", f"{host1}-{host2} 업링크 광모듈 및 패치케이블 점검/교체.", "IDC 네트워크 엔지니어")],
        customer_report=f"안녕하세요, 고객사 담당자님.\n\n{host1} LACP 업링크 플랩으로 BGP({ip1}) 세션이 일시 단절되었으나 포트 격리 후 정상화되었습니다.\n\n감사합니다.\nIDC 기술지원팀 드림",
    )


def _mock_tls_cert(
    host1: str, ip1: str, evidence: list[str], affected: list[str], lang: str
) -> IncidentReport:
    if lang == "en":
        return IncidentReport(
            title=f"TLS Certificate Expiration & HTTPS Handshake Failures on {host1}",
            severity="P1-Critical",
            language="en",
            summary=f"Expired TLS x509 certificate on {host1} ({ip1}) caused client HTTPS handshake failures until renewed.",
            timeline=[
                TimelineEvent("00:00:05", "proxy_log", f"TLS handshake errors spiked on {host1} ({ip1}): x509 certificate has expired."),
                TimelineEvent("00:18:40", "engineer_notes", f"Renewed TLS certificate deployed and reloaded on {host1}."),
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=True,
                confidence="high",
                hypothesis=f"[Hypothesis] The server TLS x509 certificate on {host1} ({ip1}) expired without automatic renewal/reload, causing SSL/TLS handshake failures.",
                evidence_lines=evidence,
                alternative_hypotheses=["Intermediate CA chain mismatch or stale reverse-proxy worker reload."],
            ),
            impact=ImpactAssessment(affected, f"HTTPS API clients failed TLS validation against {host1}.", "18 minutes (00:00 - 00:18)", "None — transport authentication error only."),
            actions_taken=[f"Issued and deployed renewed TLS certificate on {host1} and verified HTTPS 200 responses."],
            next_steps=[NextStep("short-term", f"Add 30-day certificate expiry monitoring and automated reload checks on {host1}.", "IDC Platform Operations")],
            customer_report=f"Dear Customer,\n\nAn expired TLS certificate on {host1} caused temporary HTTPS handshake failures from 00:00 to 00:18. Service was restored immediately upon certificate renewal.\n\nBest regards,\nIDC Technical Support Team",
        )
    return IncidentReport(
        title=f"{host1} TLS 인증서 만료로 인한 HTTPS 핸드셰이크 장애 보고서",
        severity="P1-Critical",
        language="ko",
        summary=f"{host1}({ip1})의 TLS(x509) 인증서 만료로 인해 HTTPS 연결 실패가 발생하였으며, 인증서 갱신 배포 후 정상화되었습니다.",
        timeline=[
            TimelineEvent("00:00:05", "proxy_log", f"{host1}({ip1})에서 x509 인증서 만료(certificate has expired) 오류 급증."),
            TimelineEvent("00:18:40", "engineer_notes", f"{host1} 신규 TLS 인증서 배포 및 서비스 리로드 완료."),
        ],
        root_cause_hypothesis=RootCauseHypothesis(
            is_hypothesis=True,
            confidence="high",
            hypothesis=f"[가설] {host1}({ip1})의 서버 TLS x509 인증서가 만료되어 자동 갱신/리로드가 수행되지 않음에 따라 HTTPS 핸드셰이크 오류가 발생한 것으로 추정됩니다.",
            evidence_lines=evidence,
            alternative_hypotheses=["중간 CA 체인 누락 또는 리버스 프록시 워커 프로세스 미반영 가능성"],
        ),
        impact=ImpactAssessment(affected, f"{host1} 대상 HTTPS 클라이언트 TLS 검증 실패.", "약 18분 (00:00 ~ 00:18)", "없음 — 전송 계층 인증 오류."),
        actions_taken=[f"{host1} 신규 TLS 인증서 교체 및 HTTPS 정상 응답 검증."],
        next_steps=[NextStep("short-term", f"{host1} 인증서 만료 30일 전 사전 경보 및 자동 갱신 점검 추가.", "IDC 플랫폼 운영팀")],
        customer_report=f"안녕하세요, 고객사 담당자님.\n\n{host1} 서버의 TLS 인증서 만료로 00:00~00:18 사이 HTTPS 접속 오류가 발생하였으나, 갱신 인증서 적용 후 정상 복구되었습니다.\n\n감사합니다.\nIDC 기술지원팀 드림",
    )


def _mock_san_backup(
    host1: str,
    host2: str,
    host3: str,
    ip1: str,
    wwn1: str,
    serial1: str,
    user1: str,
    evidence: list[str],
    affected: list[str],
    lang: str,
) -> IncidentReport:
    if lang == "en":
        return IncidentReport(
            title=f"SAN Path Degradation & Backup Job Failure on {host1}",
            severity="P2-High",
            language="en",
            summary=(
                f"A Fibre Channel path failure between {host1} ({ip1}) and storage controller "
                f"{host2} caused transient storage I/O latency and interrupted the scheduled "
                f"backup job on {host3}. Multipath failover preserved database availability; "
                "optical transceiver replacement restored full redundancy."
            ),
            timeline=[
                TimelineEvent(
                    timestamp="02:14:09",
                    source="syslog",
                    event=f"Kernel logged SCSI I/O timeout and multipath path failure on {host1} ({wwn1}).",
                ),
                TimelineEvent(
                    timestamp="02:14:12",
                    source="storage_array",
                    event=f"Storage controller {host2} (S/N {serial1}) reported FC port link down and RX optical power drop.",
                ),
                TimelineEvent(
                    timestamp="02:15:03",
                    source="backup_log",
                    event=f"Scheduled backup job initiated by {user1} on {host3} aborted due to snapshot I/O timeout.",
                ),
                TimelineEvent(
                    timestamp="02:38:00",
                    source="engineer_notes",
                    event=f"On-call engineer inspected {host2}, replaced degraded SFP+ transceiver, and confirmed all paths active.",
                ),
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=True,
                confidence="high",
                hypothesis=(
                    f"[Hypothesis] Physical-layer degradation of the FC SFP+ optical transceiver "
                    f"on storage controller {host2} (S/N {serial1}, WWN {wwn1}) caused CRC errors "
                    f"and link loss, triggering multipath failover on {host1} and backup snapshot "
                    f"timeouts on {host3}. Hardware RMA diagnostics are required to confirm."
                ),
                evidence_lines=evidence,
                alternative_hypotheses=[
                    "Contaminated or bent LC-LC OM4 fiber patch cable between TOR FC switch and controller port.",
                    "Transient FC switch ASIC port fault requiring switch-side DOM telemetry review.",
                ],
            ),
            impact=ImpactAssessment(
                affected_systems=affected,
                service_impact=(
                    f"Brief I/O latency spike (~24 min degraded redundancy) on {host1}; no full service outage "
                    f"thanks to active-active multipath. Nightly backup job on {host3} failed and required rerun."
                ),
                duration="24 minutes (02:14 - 02:38)",
                data_loss_risk="Low — database remained online via surviving path; backup rerun completed cleanly.",
            ),
            actions_taken=[
                f"Verified active surviving SAN paths on {host1} ({ip1}) and confirmed database read/write health.",
                f"Replaced suspected faulty SFP+ transceiver on {host2} (S/N {serial1}) and verified optical DOM levels.",
                f"Confirmed multipath path recovery and re-ran the failed backup job on {host3}.",
            ],
            next_steps=[
                NextStep(
                    priority="immediate",
                    action=f"Submit removed SFP+ module from {host2} (S/N {serial1}) for vendor RMA failure analysis.",
                    owner_role="IDC Hardware Engineer",
                ),
                NextStep(
                    priority="short-term",
                    action="Audit FC switch port CRC/DOM optical power thresholds and enable proactive warning alerts.",
                    owner_role="Storage / SAN Operations",
                ),
                NextStep(
                    priority="long-term",
                    action=f"Verify backup retry policy and snapshot quiesce timeout tuning on {host3}.",
                    owner_role="Backup Operations",
                ),
            ],
            customer_report=(
                f"Dear Customer,\n\n"
                f"We are writing to share the incident report regarding the SAN path degradation "
                f"and backup job failure observed on {host1} and {host3}.\n\n"
                f"1. Summary\n"
                f"At 02:14, a Fibre Channel link drop occurred on storage controller {host2} "
                f"(S/N {serial1}), causing temporary I/O latency on {host1} and aborting the nightly "
                f"backup job on {host3}. Because dual-path redundancy remained active, core database "
                f"service stayed online without downtime.\n\n"
                f"2. Suspected Root Cause (Hypothesis)\n"
                f"Log evidence and optical power readings point to a degraded SFP+ optical transceiver "
                f"on {host2} ({wwn1}). The suspected module has been queued for vendor RMA verification.\n\n"
                f"3. Resolution & Preventive Actions\n"
                f"Our on-call engineer replaced the SFP+ transceiver at 02:38, restoring full multipath "
                f"redundancy, and successfully completed a manual rerun of the backup job. We are "
                f"also reviewing FC optical-power alerting thresholds to detect degradation earlier.\n\n"
                f"Please let us know if you need any additional details.\n"
                f"Best regards,\n"
                f"IDC Technical Support Team"
            ),
        )

    return IncidentReport(
        title=f"{host1} SAN 경로 장애 및 {host3} 백업 작업 실패 보고서",
        severity="P2-High",
        language="ko",
        summary=(
            f"{host1}({ip1})과 스토리지 컨트롤러 {host2} 간 Fibre Channel 경로 장애로 인해 "
            f"일시적인 스토리지 I/O 지연 및 {host3} 정기 백업 작업 실패가 발생하였습니다. "
            "멀티패스(Multipath) 이중화 경로를 통해 데이터베이스 서비스 중단 없이 유지되었으며, "
            "광 트랜시버(SFP+) 교체 후 전체 경로 정상화를 확인하였습니다."
        ),
        timeline=[
            TimelineEvent(
                timestamp="02:14:09",
                source="syslog",
                event=f"{host1} 커널에서 SCSI I/O 타임아웃 및 멀티패스 경로 장애 감지 ({wwn1}).",
            ),
            TimelineEvent(
                timestamp="02:14:12",
                source="storage_array",
                event=f"스토리지 컨트롤러 {host2}(S/N {serial1}) FC 포트 링크 다운 및 광 수신 감도(RX) 저하 경보 발생.",
            ),
            TimelineEvent(
                timestamp="02:15:03",
                source="backup_log",
                event=f"{user1} 계정으로 실행된 {host3} 정기 백업 작업이 스냅샷 I/O 타임아웃으로 중단됨.",
            ),
            TimelineEvent(
                timestamp="02:38:00",
                source="engineer_notes",
                event=f"당직 엔지니어 현장 점검 후 {host2} 의심 SFP+ 모듈 교체 및 전체 멀티패스 경로 복구 완료.",
            ),
        ],
        root_cause_hypothesis=RootCauseHypothesis(
            is_hypothesis=True,
            confidence="high",
            hypothesis=(
                f"[가설] 스토리지 컨트롤러 {host2}(S/N {serial1}, WWN {wwn1})의 FC SFP+ 광 트랜시버 "
                f"물리 계층 열화로 인해 CRC 에러 및 링크 다운이 발생하였으며, 이로 인해 {host1}의 "
                f"멀티패스 페일오버와 {host3} 백업 스냅샷 타임아웃이 유발된 것으로 추정됩니다. "
                "(제조사 RMA 정밀 분석을 통해 최종 확정 필요)"
            ),
            evidence_lines=evidence,
            alternative_hypotheses=[
                "FC 스위치와 스토리지 컨트롤러 간 LC-LC 광 패치케이블 오염 또는 절곡 가능성",
                "FC 스위치 측 포트 ASIC 일시 오류 가능성 (스위치 DOM 텔레메트리 추가 확인 필요)",
            ],
        ),
        impact=ImpactAssessment(
            affected_systems=affected,
            service_impact=(
                f"{host1}에서 약 24분간 스토리지 경로 이중화 저하 및 일시적 I/O 지연 발생 "
                f"(멀티패스 생존 경로로 서비스 무중단 유지). {host3} 야간 정기 백업 1회 실패 후 재수행 완료."
            ),
            duration="약 24분 (02:14 ~ 02:38)",
            data_loss_risk="낮음 — 생존 경로를 통해 DB 정합성 유지되었으며, 백업 재실행 정상 완료.",
        ),
        actions_taken=[
            f"{host1}({ip1}) 멀티패스 생존 경로 및 데이터베이스 정상 동작 여부 즉시 점검.",
            f"{host2}(S/N {serial1}) 이상 SFP+ 광 트랜시버 교체 및 광 출력/수신 감도(DOM) 정상 수치 확인.",
            f"전체 SAN 경로 Active 복구 확인 후 {host3} 실패 백업 작업 수동 재실행 및 완료 검증.",
        ],
        next_steps=[
            NextStep(
                priority="immediate",
                action=f"{host2}(S/N {serial1})에서 탈거한 SFP+ 모듈 제조사 RMA 분석 의뢰.",
                owner_role="IDC 하드웨어 엔지니어",
            ),
            NextStep(
                priority="short-term",
                action="FC 스위치 전 포트 CRC 에러 및 광 감도(DOM) 사전 경보 임계치 점검.",
                owner_role="스토리지/SAN 운영팀",
            ),
            NextStep(
                priority="long-term",
                action=f"{host3} 백업 작업 자동 재시도 정책 및 스냅샷 타임아웃 설정 최적화 검토.",
                owner_role="백업 운영팀",
            ),
        ],
        customer_report=(
            "안녕하세요, 고객사 담당자님.\n"
            "IDC 기술지원팀입니다.\n\n"
            f"금일 새벽 {host1} 및 {host3} 환경에서 발생한 SAN 경로 장애 및 백업 작업 실패 건에 대한 "
            "장애 보고서를 전달드립니다.\n\n"
            "1. 장애 개요\n"
            f"- 02:14경 스토리지 컨트롤러 {host2}(S/N {serial1})의 Fibre Channel 포트 링크 다운으로 인해 "
            f"{host1}의 스토리지 경로 이중화가 일시 저하되었으며, {host3}에서 수행 중이던 야간 정기 백업 "
            "작업이 중단되었습니다.\n"
            "- 멀티패스(Multipath) 이중화 구성이 정상 동작하여 핵심 데이터베이스 서비스 중단 없이 "
            "운영되었습니다.\n\n"
            "2. 추정 원인 (가설)\n"
            f"- 시스템 및 스토리지 로그와 광 수신 감도(DOM) 수치를 종합할 때, {host2}({wwn1})에 장착된 "
            "SFP+ 광 트랜시버 열화가 원인으로 추정됩니다. 정확한 원인 확정을 위해 탈거 부품의 제조사 "
            "RMA 분석을 진행할 예정입니다.\n\n"
            "3. 조치 내용 및 향후 계획\n"
            "- 02:38 당직 엔지니어가 이상 SFP+ 모듈을 신규 부품으로 교체하여 모든 SAN 경로를 정상화하였으며, "
            f"중단되었던 {host3} 백업 작업 또한 수동 재실행을 통해 정상 완료하였습니다.\n"
            "- 재발 방지를 위해 SAN 스위치 광 감도 사전 경보 임계치 및 백업 재시도 정책을 추가 점검하겠습니다.\n\n"
            "추가 문의 사항이 있으시면 언제든지 회신 부탁드립니다.\n"
            "감사합니다.\n"
            "IDC 기술지원팀 드림"
        ),
    )
