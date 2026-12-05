"""Zero-dependency stdio MCP (Model Context Protocol) server for `scribe mcp`.

Exposes `redact`, `draft_report`, and `unredact` as MCP tools so Grok Build,
Grok Bot, or any MCP-compatible client can run privacy-first incident reporting.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from . import __version__
from .client import generate_report_via_grok, resolve_api_key
from .formatter import render_markdown
from .mock_provider import generate_mock_report
from .redactor import RedactionMapping, Redactor, unredact_text

MCP_PROTOCOL_VERSION = "2025-03-26"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "redact",
        "description": (
            "Locally redact sensitive IDC identifiers (IPv4/IPv6, MAC, WWN, FQDNs/hostnames, "
            "serial numbers, usernames, emails) from raw log text before any external LLM call. "
            "Saves a 0600-permissioned mapping file locally for later restoration."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Raw incident log or engineer note text to redact.",
                },
                "source_name": {
                    "type": "string",
                    "description": "Optional source filename label (default: 'incident.log').",
                    "default": "incident.log",
                },
                "map_file": {
                    "type": "string",
                    "description": "Local path to save the redaction mapping JSON (default: '.scribe-mapping.json').",
                    "default": ".scribe-mapping.json",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "draft_report",
        "description": (
            "Redact raw IDC logs locally, then generate a structured Korean or English incident "
            "report using the xAI Grok Responses API (or deterministic mock mode when mock=true "
            "or XAI_API_KEY is unset). Returns Markdown + structured JSON with placeholders preserved."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "logs": {
                    "type": "array",
                    "description": "Array of {name, content} log/note objects to redact and analyze.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": {"type": "string"},
                            "content": {"type": "string"},
                        },
                        "required": ["name", "content"],
                    },
                },
                "lang": {
                    "type": "string",
                    "enum": ["ko", "en"],
                    "default": "ko",
                    "description": "Output report language ('ko' or 'en').",
                },
                "mock": {
                    "type": "boolean",
                    "default": False,
                    "description": "Force deterministic offline mock mode (no network call).",
                },
                "unredact": {
                    "type": "boolean",
                    "default": False,
                    "description": "Restore original values locally in the returned report.",
                },
                "map_file": {
                    "type": "string",
                    "default": ".scribe-mapping.json",
                    "description": "Local path to save the redaction mapping JSON.",
                },
                "model": {
                    "type": "string",
                    "description": "Optional xAI Grok model override (default: grok-4.7).",
                },
            },
            "required": ["logs"],
            "additionalProperties": False,
        },
    },
    {
        "name": "unredact",
        "description": (
            "Locally restore original sensitive values in a redacted incident report using "
            "a saved .scribe-mapping.json file."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "Redacted report text containing placeholders like HOST_1, IP_1.",
                },
                "map_file": {
                    "type": "string",
                    "description": "Path to the local redaction mapping JSON file.",
                },
            },
            "required": ["text", "map_file"],
            "additionalProperties": False,
        },
    },
]


def _call_tool(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
    if name == "redact":
        text = str(arguments["text"])
        map_file = str(arguments.get("map_file", ".scribe-mapping.json"))
        redactor = Redactor()
        result = redactor.redact_text(text)
        saved_path = result.mapping.save(map_file)
        return {
            "redacted_text": result.redacted_text,
            "map_file": str(saved_path),
            "counts": result.mapping.counts_by_category(),
        }

    if name == "draft_report":
        raw_logs = arguments["logs"]
        docs = [(str(item["name"]), str(item["content"])) for item in raw_logs]
        lang = str(arguments.get("lang", "ko"))
        force_mock = bool(arguments.get("mock", False))
        do_unredact = bool(arguments.get("unredact", False))
        map_file = str(arguments.get("map_file", ".scribe-mapping.json"))
        model = arguments.get("model")

        redactor = Redactor()
        redacted_docs, mapping = redactor.redact_documents(docs)
        saved_path = mapping.save(map_file)

        api_key = resolve_api_key()
        used_mock = force_mock or not api_key
        if used_mock:
            report = generate_mock_report(redacted_docs, lang=lang)
        else:
            report = generate_report_via_grok(
                redacted_docs,
                lang=lang,
                model=model,
                api_key=api_key,
                redactor=redactor,
            )

        markdown = render_markdown(report)
        if do_unredact:
            markdown = unredact_text(markdown, mapping)

        return {
            "mode": "mock" if used_mock else "live",
            "language": lang,
            "map_file": str(saved_path),
            "redaction_counts": mapping.counts_by_category(),
            "markdown": markdown,
            "structured": report.to_dict(),
        }

    if name == "unredact":
        text = str(arguments["text"])
        map_path = Path(str(arguments["map_file"]))
        if not map_path.is_file():
            raise FileNotFoundError(f"Mapping file not found: {map_path}")
        mapping = RedactionMapping.load(map_path)
        return {"restored_text": unredact_text(text, mapping)}

    raise ValueError(f"Unknown MCP tool: {name}")


def handle_jsonrpc_message(message: dict[str, Any]) -> dict[str, Any] | None:
    """Process one JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    msg_id = message.get("id")
    method = message.get("method", "")
    params = message.get("params") or {}

    # Notifications have no id and expect no reply.
    if msg_id is None and method.startswith("notifications/"):
        return None

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {
                    "name": "server-incident-scribe",
                    "version": __version__,
                },
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {"tools": MCP_TOOLS},
        }

    if method == "tools/call":
        tool_name = str(params.get("name", ""))
        tool_args = params.get("arguments") or {}
        try:
            output = _call_tool(tool_name, tool_args)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(output, indent=2, ensure_ascii=False),
                        }
                    ],
                    "isError": False,
                },
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"Error: {exc}"}],
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Run the line-delimited JSON-RPC 2.0 stdio MCP server loop."""
    in_stream = stdin or sys.stdin
    out_stream = stdout or sys.stdout

    for raw_line in in_stream:
        line = raw_line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            err_resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {exc}"},
            }
            out_stream.write(json.dumps(err_resp, ensure_ascii=False) + "\n")
            out_stream.flush()
            continue

        response = handle_jsonrpc_message(message)
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False) + "\n")
            out_stream.flush()

    return 0
