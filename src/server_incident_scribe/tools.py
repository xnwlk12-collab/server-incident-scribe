"""Read-only local investigation tools exposed to Grok for agentic log analysis.

All tools operate strictly on already-redacted logs and pass their outputs through
the Redactor again as defense-in-depth before returning anything to the API.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .redactor import Redactor

_TIME_RE = re.compile(r"\b(\d{2}:\d{2}:\d{2})\b")

INVESTIGATION_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "list_sources",
        "description": (
            "List all locally redacted log and note sources available for this incident, "
            "including line counts and observed timestamp ranges."
        ),
        "parameters": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "grep_logs",
        "description": (
            "Search the locally redacted logs for lines matching a regex or keyword pattern "
            "(case-insensitive). Returns matching lines with source name and line number."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Case-insensitive regex or substring pattern to search for.",
                },
                "source": {
                    "type": "string",
                    "description": "Optional filename filter (e.g., '01_syslog_db01.log').",
                },
                "max_matches": {
                    "type": "integer",
                    "description": "Maximum number of matching lines to return (default 25, max 100).",
                    "default": 25,
                },
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "type": "function",
        "name": "slice_time_window",
        "description": (
            "Return redacted log lines whose HH:MM:SS timestamp falls between start_time "
            "and end_time (inclusive), useful for correlating events across systems."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "start_time": {
                    "type": "string",
                    "description": "Start time in HH:MM:SS format (e.g. '02:14:00').",
                },
                "end_time": {
                    "type": "string",
                    "description": "End time in HH:MM:SS format (e.g. '02:16:00').",
                },
                "source": {
                    "type": "string",
                    "description": "Optional filename filter.",
                },
            },
            "required": ["start_time", "end_time"],
            "additionalProperties": False,
        },
    },
]


class LocalLogToolbox:
    """Executes read-only investigation tools against redacted logs with defense-in-depth redaction."""

    def __init__(
        self,
        redacted_docs: list[tuple[str, str]],
        redactor: Redactor | None = None,
    ) -> None:
        self._docs: list[tuple[str, list[str]]] = [
            (
                Path(name).name if name != "<stdin>" else "stdin.log",
                content.splitlines(),
            )
            for name, content in redacted_docs
        ]
        self._redactor = redactor

    def _safe_text(self, text: str) -> str:
        if self._redactor is None:
            return text
        return self._redactor.redact_text(text).redacted_text

    def list_sources(self) -> dict[str, Any]:
        sources: list[dict[str, Any]] = []
        for name, lines in self._docs:
            times = [m.group(1) for line in lines for m in [_TIME_RE.search(line)] if m]
            sources.append(
                {
                    "source": self._safe_text(name),
                    "line_count": len(lines),
                    "first_timestamp": times[0] if times else None,
                    "last_timestamp": times[-1] if times else None,
                }
            )
        return {"sources": sources}

    def grep_logs(
        self,
        pattern: str,
        source: str | None = None,
        max_matches: int = 25,
    ) -> dict[str, Any]:
        capped = max(1, min(int(max_matches), 100))
        try:
            regex = re.compile(pattern, re.IGNORECASE)
        except re.error:
            regex = re.compile(re.escape(pattern), re.IGNORECASE)

        matches: list[dict[str, Any]] = []
        for name, lines in self._docs:
            if source and source.lower() not in name.lower():
                continue
            for idx, line in enumerate(lines, start=1):
                if regex.search(line):
                    matches.append(
                        {
                            "source": self._safe_text(name),
                            "line_number": idx,
                            "text": self._safe_text(line),
                        }
                    )
                    if len(matches) >= capped:
                        return {"pattern": pattern, "matches": matches, "truncated": True}

        return {"pattern": pattern, "matches": matches, "truncated": False}

    def slice_time_window(
        self,
        start_time: str,
        end_time: str,
        source: str | None = None,
    ) -> dict[str, Any]:
        lines_in_window: list[dict[str, Any]] = []
        for name, lines in self._docs:
            if source and source.lower() not in name.lower():
                continue
            for idx, line in enumerate(lines, start=1):
                m = _TIME_RE.search(line)
                if not m:
                    continue
                ts = m.group(1)
                if start_time <= ts <= end_time:
                    lines_in_window.append(
                        {
                            "source": self._safe_text(name),
                            "line_number": idx,
                            "timestamp": ts,
                            "text": self._safe_text(line),
                        }
                    )
        return {
            "start_time": start_time,
            "end_time": end_time,
            "matches": lines_in_window,
        }

    def execute(self, name: str, raw_arguments: str | dict[str, Any]) -> str:
        """Dispatch a tool call by name and return a redacted JSON string."""
        if isinstance(raw_arguments, str):
            try:
                args = json.loads(raw_arguments) if raw_arguments.strip() else {}
            except json.JSONDecodeError as exc:
                return json.dumps({"error": f"Invalid tool arguments JSON: {exc}"})
        else:
            args = dict(raw_arguments)

        if name == "list_sources":
            result = self.list_sources()
        elif name == "grep_logs":
            result = self.grep_logs(
                pattern=str(args.get("pattern", "")),
                source=args.get("source"),
                max_matches=int(args.get("max_matches", 25)),
            )
        elif name == "slice_time_window":
            result = self.slice_time_window(
                start_time=str(args.get("start_time", "00:00:00")),
                end_time=str(args.get("end_time", "23:59:59")),
                source=args.get("source"),
            )
        else:
            result = {"error": f"Unknown tool: {name}"}

        serialized = json.dumps(result, ensure_ascii=False)
        return self._safe_text(serialized)
