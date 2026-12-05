"""Render structured IncidentReport objects to clean Markdown or JSON."""

from __future__ import annotations

import json

from .models import IncidentReport


def render_markdown(report: IncidentReport) -> str:
    """Render an IncidentReport as structured Markdown in Korean or English."""
    is_ko = report.language == "ko"

    labels = {
        "severity": "심각도" if is_ko else "Severity",
        "summary": "요약" if is_ko else "Executive Summary",
        "timeline": "이벤트 타임라인" if is_ko else "Event Timeline",
        "time_col": "시각" if is_ko else "Timestamp",
        "source_col": "출처" if is_ko else "Source",
        "event_col": "내용" if is_ko else "Event",
        "rca": "추정 원인 (가설)" if is_ko else "Suspected Root Cause (Hypothesis)",
        "confidence": "신뢰도" if is_ko else "Confidence",
        "evidence": "근거 로그" if is_ko else "Evidence Lines",
        "alternatives": "대안 가설 (추가 확인 필요)" if is_ko else "Alternative Hypotheses",
        "impact": "영향 범위" if is_ko else "Impact Assessment",
        "affected": "영향 시스템" if is_ko else "Affected Systems",
        "service_impact": "서비스 영향" if is_ko else "Service Impact",
        "duration": "영향 시간" if is_ko else "Duration",
        "data_loss": "데이터 유실 위험" if is_ko else "Data Loss Risk",
        "actions": "조치 내역" if is_ko else "Actions Taken",
        "next_steps": "향후 조치 계획" if is_ko else "Next Steps",
        "priority_col": "우선순위" if is_ko else "Priority",
        "action_col": "조치 항목" if is_ko else "Action",
        "owner_col": "담당" if is_ko else "Owner",
        "customer_report": "고객 전달용 장애 보고서" if is_ko else "Customer-Facing Incident Report",
        "hypothesis_badge": (
            "> **주의:** 아래 원인은 로그 기반 **추정 가설**이며, 하드웨어/제조사 RMA 검증 전까지 확정 원인이 아닙니다."
            if is_ko
            else "> **Note:** The root cause below is a log-derived **hypothesis** and should be confirmed via hardware/vendor diagnostics."
        ),
    }

    lines: list[str] = [
        f"# {report.title}",
        "",
        f"- **{labels['severity']}:** `{report.severity}`",
        "",
        f"## {labels['summary']}",
        "",
        report.summary,
        "",
        f"## {labels['timeline']}",
        "",
        f"| {labels['time_col']} | {labels['source_col']} | {labels['event_col']} |",
        "| --- | --- | --- |",
    ]

    for ev in report.timeline:
        safe_event = ev.event.replace("|", "\\|")
        lines.append(f"| `{ev.timestamp}` | `{ev.source}` | {safe_event} |")

    rc = report.root_cause_hypothesis
    lines.extend(
        [
            "",
            f"## {labels['rca']}",
            "",
            labels["hypothesis_badge"],
            "",
            f"- **{labels['confidence']}:** `{rc.confidence}`",
            "",
            rc.hypothesis,
            "",
            f"### {labels['evidence']}",
            "",
        ]
    )
    for ev_line in rc.evidence_lines:
        lines.append(f"- `{ev_line}`")

    if rc.alternative_hypotheses:
        lines.extend(["", f"### {labels['alternatives']}", ""])
        for alt in rc.alternative_hypotheses:
            lines.append(f"- {alt}")

    imp = report.impact
    affected_str = ", ".join(f"`{sys}`" for sys in imp.affected_systems) or "-"
    lines.extend(
        [
            "",
            f"## {labels['impact']}",
            "",
            f"- **{labels['affected']}:** {affected_str}",
            f"- **{labels['service_impact']}:** {imp.service_impact}",
            f"- **{labels['duration']}:** {imp.duration}",
            f"- **{labels['data_loss']}:** {imp.data_loss_risk}",
            "",
            f"## {labels['actions']}",
            "",
        ]
    )
    for action in report.actions_taken:
        lines.append(f"- {action}")

    lines.extend(
        [
            "",
            f"## {labels['next_steps']}",
            "",
            f"| {labels['priority_col']} | {labels['action_col']} | {labels['owner_col']} |",
            "| --- | --- | --- |",
        ]
    )
    for step in report.next_steps:
        safe_action = step.action.replace("|", "\\|")
        lines.append(f"| `{step.priority}` | {safe_action} | {step.owner_role} |")

    lines.extend(
        [
            "",
            f"## {labels['customer_report']}",
            "",
            "---",
            "",
            report.customer_report.strip(),
            "",
            "---",
            "",
        ]
    )

    return "\n".join(lines)


def render_json(report: IncidentReport) -> str:
    """Render an IncidentReport as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"
