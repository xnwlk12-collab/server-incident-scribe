"""Data models and JSON schema for structured incident reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class TimelineEvent:
    timestamp: str
    source: str
    event: str


@dataclass(frozen=True)
class RootCauseHypothesis:
    is_hypothesis: bool
    confidence: str
    hypothesis: str
    evidence_lines: list[str]
    alternative_hypotheses: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class ImpactAssessment:
    affected_systems: list[str]
    service_impact: str
    duration: str
    data_loss_risk: str


@dataclass(frozen=True)
class NextStep:
    priority: str
    action: str
    owner_role: str


@dataclass(frozen=True)
class IncidentReport:
    title: str
    severity: str
    language: str
    summary: str
    timeline: list[TimelineEvent]
    root_cause_hypothesis: RootCauseHypothesis
    impact: ImpactAssessment
    actions_taken: list[str]
    next_steps: list[NextStep]
    customer_report: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> IncidentReport:
        rc = data["root_cause_hypothesis"]
        imp = data["impact"]
        return cls(
            title=str(data["title"]),
            severity=str(data["severity"]),
            language=str(data["language"]),
            summary=str(data["summary"]),
            timeline=[
                TimelineEvent(
                    timestamp=str(item["timestamp"]),
                    source=str(item["source"]),
                    event=str(item["event"]),
                )
                for item in data["timeline"]
            ],
            root_cause_hypothesis=RootCauseHypothesis(
                is_hypothesis=bool(rc.get("is_hypothesis", True)),
                confidence=str(rc["confidence"]),
                hypothesis=str(rc["hypothesis"]),
                evidence_lines=[str(line) for line in rc["evidence_lines"]],
                alternative_hypotheses=[
                    str(alt) for alt in rc.get("alternative_hypotheses", [])
                ],
            ),
            impact=ImpactAssessment(
                affected_systems=[str(s) for s in imp["affected_systems"]],
                service_impact=str(imp["service_impact"]),
                duration=str(imp["duration"]),
                data_loss_risk=str(imp["data_loss_risk"]),
            ),
            actions_taken=[str(a) for a in data["actions_taken"]],
            next_steps=[
                NextStep(
                    priority=str(step["priority"]),
                    action=str(step["action"]),
                    owner_role=str(step["owner_role"]),
                )
                for step in data["next_steps"]
            ],
            customer_report=str(data["customer_report"]),
        )


INCIDENT_REPORT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "title",
        "severity",
        "language",
        "summary",
        "timeline",
        "root_cause_hypothesis",
        "impact",
        "actions_taken",
        "next_steps",
        "customer_report",
    ],
    "properties": {
        "title": {
            "type": "string",
            "description": "Concise incident title.",
        },
        "severity": {
            "type": "string",
            "enum": ["P1-Critical", "P2-High", "P3-Medium", "P4-Low"],
        },
        "language": {
            "type": "string",
            "enum": ["ko", "en"],
        },
        "summary": {
            "type": "string",
            "description": "Short executive summary of what happened and current state.",
        },
        "timeline": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["timestamp", "source", "event"],
                "properties": {
                    "timestamp": {"type": "string"},
                    "source": {"type": "string"},
                    "event": {"type": "string"},
                },
            },
        },
        "root_cause_hypothesis": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "is_hypothesis",
                "confidence",
                "hypothesis",
                "evidence_lines",
                "alternative_hypotheses",
            ],
            "properties": {
                "is_hypothesis": {
                    "type": "boolean",
                    "description": "Always true; root cause inferred from logs is a hypothesis until hardware/vendor RMA confirms it.",
                },
                "confidence": {
                    "type": "string",
                    "enum": ["high", "medium", "low"],
                },
                "hypothesis": {
                    "type": "string",
                    "description": "Suspected root cause clearly framed as a hypothesis.",
                },
                "evidence_lines": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Direct log lines or redacted excerpts supporting this hypothesis.",
                },
                "alternative_hypotheses": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Other plausible causes to rule out during follow-up.",
                },
            },
        },
        "impact": {
            "type": "object",
            "additionalProperties": False,
            "required": [
                "affected_systems",
                "service_impact",
                "duration",
                "data_loss_risk",
            ],
            "properties": {
                "affected_systems": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "service_impact": {"type": "string"},
                "duration": {"type": "string"},
                "data_loss_risk": {"type": "string"},
            },
        },
        "actions_taken": {
            "type": "array",
            "items": {"type": "string"},
        },
        "next_steps": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["priority", "action", "owner_role"],
                "properties": {
                    "priority": {
                        "type": "string",
                        "enum": ["immediate", "short-term", "long-term"],
                    },
                    "action": {"type": "string"},
                    "owner_role": {"type": "string"},
                },
            },
        },
        "customer_report": {
            "type": "string",
            "description": "Polished customer-facing incident report in the requested language, preserving all redaction placeholders verbatim.",
        },
    },
}
