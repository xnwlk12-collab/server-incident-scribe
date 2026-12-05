"""xAI Grok Responses API client with agentic tool calling, encrypted reasoning, and vision opt-in."""

from __future__ import annotations

import base64
import json
import os
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .models import INCIDENT_REPORT_JSON_SCHEMA, IncidentReport
from .redactor import Redactor
from .tools import INVESTIGATION_TOOL_SCHEMAS, LocalLogToolbox

DEFAULT_BASE_URL = "https://api.x.ai/v1"
DEFAULT_MODEL = "grok-4.7"
DEFAULT_REASONING_EFFORT = "medium"
DEFAULT_TIMEOUT_SECONDS = 120
DEFAULT_MAX_TOOL_TURNS = 6
MAX_IMAGE_BYTES = 25 * 1024 * 1024  # 25 MiB per docs.x.ai image input limit

SUPPORTED_IMAGE_MIME: dict[str, str] = {
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
}


class GrokAPIError(RuntimeError):
    """Raised when the xAI Grok API call fails or returns invalid structured output."""


class ImagePrivacyError(ValueError):
    """Raised when image input is supplied without explicit --allow-images opt-in."""


def resolve_model(cli_model: str | None = None) -> str:
    if cli_model:
        return cli_model
    return os.environ.get("XAI_MODEL", DEFAULT_MODEL).strip() or DEFAULT_MODEL


def resolve_base_url(cli_base_url: str | None = None) -> str:
    url = cli_base_url or os.environ.get("XAI_BASE_URL", DEFAULT_BASE_URL)
    return url.rstrip("/")


def resolve_api_key() -> str | None:
    key = os.environ.get("XAI_API_KEY", "").strip()
    return key or None


def build_system_prompt(lang: str, *, agentic: bool = True, has_images: bool = False) -> str:
    language_instruction = (
        "Write all prose fields (title, summary, timeline events, root cause hypothesis, "
        "impact, actions_taken, next_steps, and customer_report) in natural, professional Korean "
        "(존댓말/보고서체 suitable for IDC enterprise customers)."
        if lang == "ko"
        else "Write all prose fields (title, summary, timeline events, root cause hypothesis, "
        "impact, actions_taken, next_steps, and customer_report) in clear, professional English "
        "suitable for IDC enterprise customers."
    )
    tool_instruction = (
        "You have read-only local investigation tools (`list_sources`, `grep_logs`, "
        "`slice_time_window`) over the already-redacted logs. Use them when helpful to pull exact "
        "evidence lines or correlate timestamps across files before producing the final JSON report.\n"
        if agentic
        else ""
    )
    vision_instruction = (
        "One or more monitoring/storage alert screenshots are attached. Extract relevant alert "
        "metrics, LED/port states, or error codes, but do NOT copy unredacted hostnames or IPs "
        "from screenshots into the report if a redacted placeholder exists.\n"
        if has_images
        else ""
    )
    return (
        "You are an experienced IDC (Internet Data Center) systems engineer specializing in "
        "enterprise Linux/VMware servers, SAN storage arrays, network switches, TLS gateways, "
        "and backup systems (Veeam, NetBackup).\n"
        "Your task is to analyze redacted incident logs and engineer notes, then produce a structured "
        "incident report.\n\n"
        f"{tool_instruction}"
        f"{vision_instruction}"
        "Strict rules:\n"
        "1. Preserve every redaction placeholder (such as HOST_1, IP_1, IPV6_1, MAC_1, WWN_1, "
        "EMAIL_1, USER_1, SERIAL_1) VERBATIM so the engineer can locally restore real values later. "
        "Never invent, guess, or alter placeholder names.\n"
        "2. Always frame the root cause as a HYPOTHESIS (is_hypothesis=true) supported by exact "
        "evidence lines quoted from the redacted logs. Never state an unverified hardware fault as "
        "absolute fact.\n"
        "3. Build the timeline in chronological order, citing the log source for each event.\n"
        "4. Keep the customer_report polite, factual, concise, and ready to send to an enterprise "
        "customer after local un-redaction.\n"
        f"5. {language_instruction}"
    )


def format_redacted_bundle(redacted_docs: list[tuple[str, str]]) -> str:
    """Combine redacted (filename, content) pairs using basenames only (no local paths)."""
    sections: list[str] = []
    for name, content in redacted_docs:
        safe_name = Path(name).name if name != "<stdin>" else "stdin.log"
        sections.append(f"=== FILE: {safe_name} ===\n{content.strip()}")
    return "\n\n".join(sections)


def prepare_image_inputs(
    image_paths: list[str] | None,
    *,
    allow_images: bool,
    preview_only: bool = False,
) -> list[dict[str, Any]]:
    """Validate and encode image inputs for Grok Vision; strictly blocked unless allow_images=True."""
    if not image_paths:
        return []
    if not allow_images:
        raise ImagePrivacyError(
            "Image input is blocked by default because screenshots are NOT locally redacted "
            "and may contain visible IPs, hostnames, or customer identifiers. "
            "Re-run with --allow-images to explicitly opt in."
        )

    items: list[dict[str, Any]] = []
    for raw_path in image_paths:
        path = Path(raw_path)
        if not path.is_file():
            raise FileNotFoundError(f"Image file not found: {raw_path}")
        suffix = path.suffix.lower()
        mime = SUPPORTED_IMAGE_MIME.get(suffix)
        if not mime:
            supported = ", ".join(sorted(SUPPORTED_IMAGE_MIME))
            raise ValueError(
                f"Unsupported image format '{suffix}' for {path.name}. Supported: {supported}"
            )
        raw_bytes = path.read_bytes()
        if len(raw_bytes) > MAX_IMAGE_BYTES:
            raise ValueError(
                f"Image {path.name} exceeds xAI's 25 MiB limit ({len(raw_bytes)} bytes)."
            )
        if preview_only:
            image_url = f"data:{mime};base64,<redacted-preview:{path.name}:{len(raw_bytes)}-bytes>"
        else:
            b64 = base64.b64encode(raw_bytes).decode("ascii")
            image_url = f"data:{mime};base64,{b64}"
        items.append(
            {
                "type": "input_image",
                "image_url": image_url,
                "detail": "high",
            }
        )
    return items


def build_api_payload(
    redacted_docs: list[tuple[str, str]],
    *,
    lang: str = "ko",
    model: str | None = None,
    agentic: bool = True,
    reasoning_effort: str = DEFAULT_REASONING_EFFORT,
    image_paths: list[str] | None = None,
    allow_images: bool = False,
    preview_images: bool = False,
) -> dict[str, Any]:
    """Construct the exact xAI Responses API (/v1/responses) JSON payload."""
    resolved_model = resolve_model(model)
    image_items = prepare_image_inputs(
        image_paths,
        allow_images=allow_images,
        preview_only=preview_images,
    )
    bundle = format_redacted_bundle(redacted_docs)
    user_text = (
        f"Requested output language: {lang}\n"
        "Analyze the following locally redacted IDC incident logs and notes, "
        "and return the structured incident report JSON.\n\n"
        f"{bundle}"
    )

    user_content: list[dict[str, Any]] = [{"type": "input_text", "text": user_text}]
    user_content.extend(image_items)

    payload: dict[str, Any] = {
        "model": resolved_model,
        "instructions": build_system_prompt(
            lang, agentic=agentic, has_images=bool(image_items)
        ),
        "input": [{"role": "user", "content": user_content}],
        "reasoning": {"effort": reasoning_effort},
        "include": ["reasoning.encrypted_content"],
        "store": False,
        "temperature": 0.2,
        "text": {
            "format": {
                "type": "json_schema",
                "name": "incident_report",
                "strict": True,
                "schema": INCIDENT_REPORT_JSON_SCHEMA,
            }
        },
    }
    if agentic:
        payload["tools"] = INVESTIGATION_TOOL_SCHEMAS
    return payload


def _post_responses(
    endpoint: str,
    payload: dict[str, Any],
    api_key: str,
    timeout: int,
) -> dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        endpoint,
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "server-incident-scribe/0.1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        raise GrokAPIError(
            f"xAI API returned HTTP {exc.code} ({exc.reason}): {err_body}"
        ) from exc
    except urllib.error.URLError as exc:
        raise GrokAPIError(f"Failed to reach xAI API at {endpoint}: {exc.reason}") from exc
    except json.JSONDecodeError as exc:
        raise GrokAPIError(f"Invalid JSON returned by xAI API: {exc}") from exc


def _extract_output_text(response: dict[str, Any]) -> str:
    if isinstance(response.get("output_text"), str) and response["output_text"].strip():
        return response["output_text"]
    for item in response.get("output", []):
        if item.get("type") == "message":
            for part in item.get("content", []):
                if part.get("type") in ("output_text", "text") and isinstance(
                    part.get("text"), str
                ):
                    return part["text"]
    raise GrokAPIError("xAI Responses API returned no text output for incident report.")


def generate_report_via_grok(
    redacted_docs: list[tuple[str, str]],
    *,
    lang: str = "ko",
    model: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    agentic: bool = True,
    reasoning_effort: str = DEFAULT_REASONING_EFFORT,
    max_tool_turns: int = DEFAULT_MAX_TOOL_TURNS,
    image_paths: list[str] | None = None,
    allow_images: bool = False,
    redactor: Redactor | None = None,
) -> IncidentReport:
    """Send redacted logs to xAI Grok Responses API with optional agentic tool-calling loop."""
    key = api_key or resolve_api_key()
    if not key:
        raise GrokAPIError(
            "XAI_API_KEY is not set. Set XAI_API_KEY or run with --mock."
        )

    endpoint = f"{resolve_base_url(base_url)}/responses"
    payload = build_api_payload(
        redacted_docs,
        lang=lang,
        model=model,
        agentic=agentic,
        reasoning_effort=reasoning_effort,
        image_paths=image_paths,
        allow_images=allow_images,
        preview_images=False,
    )

    toolbox = LocalLogToolbox(redacted_docs, redactor=redactor)
    input_items: list[dict[str, Any]] = list(payload["input"])

    for _turn in range(max_tool_turns):
        payload["input"] = input_items
        response = _post_responses(endpoint, payload, key, timeout)
        output_items = response.get("output", [])
        function_calls = [
            item for item in output_items if item.get("type") == "function_call"
        ]

        if not function_calls or not agentic:
            raw_text = _extract_output_text(response)
            try:
                report_data = json.loads(raw_text)
                return IncidentReport.from_dict(report_data)
            except (KeyError, TypeError, json.JSONDecodeError) as exc:
                raise GrokAPIError(
                    f"Unexpected structured output from xAI API: {exc}"
                ) from exc

        # Per docs.x.ai Best Practices: append the entire output array (including
        # encrypted reasoning items) so Grok resumes with its reasoning plan intact.
        input_items.extend(output_items)
        for call in function_calls:
            tool_output = toolbox.execute(
                name=str(call.get("name", "")),
                raw_arguments=call.get("arguments", "{}"),
            )
            input_items.append(
                {
                    "type": "function_call_output",
                    "call_id": call["call_id"],
                    "output": tool_output,
                }
            )

    raise GrokAPIError(
        f"Agentic tool loop exceeded max_tool_turns ({max_tool_turns}) without producing a report."
    )
