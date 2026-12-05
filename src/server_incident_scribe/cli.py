"""CLI entry point (`scribe`) for server-incident-scribe."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .client import (
    DEFAULT_BASE_URL,
    DEFAULT_MODEL,
    DEFAULT_REASONING_EFFORT,
    GrokAPIError,
    ImagePrivacyError,
    build_api_payload,
    format_redacted_bundle,
    generate_report_via_grok,
    prepare_image_inputs,
    resolve_api_key,
    resolve_base_url,
    resolve_model,
)
from .formatter import render_json, render_markdown
from .mcp_server import serve_stdio
from .mock_provider import generate_mock_report
from .redactor import RedactionMapping, Redactor, unredact_text

DEFAULT_MAP_FILE = ".scribe-mapping.json"


def _read_inputs(paths: list[str]) -> list[tuple[str, str]]:
    docs: list[tuple[str, str]] = []
    for item in paths:
        if item == "-":
            docs.append(("<stdin>", sys.stdin.read()))
            continue
        p = Path(item)
        if not p.is_file():
            raise FileNotFoundError(f"Input file not found: {item}")
        docs.append((str(p), p.read_text(encoding="utf-8", errors="replace")))
    if not docs:
        raise ValueError("At least one input log or note file is required.")
    return docs


def _write_output(text: str, output_path: str | None) -> None:
    if output_path:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def _cmd_report(args: argparse.Namespace) -> int:
    # Enforce image privacy policy BEFORE reading or sending anything.
    image_paths: list[str] = list(args.image or [])
    if image_paths:
        prepare_image_inputs(
            image_paths, allow_images=args.allow_images, preview_only=True
        )
        print(
            "[scribe] WARNING: --allow-images is set. Attached image(s) are NOT locally "
            "redacted — verify screenshots contain no confidential customer IPs/hostnames "
            "before sending to xAI.",
            file=sys.stderr,
        )

    docs = _read_inputs(args.files)
    redactor = Redactor()
    redacted_docs, mapping = redactor.redact_documents(docs)

    counts = mapping.counts_by_category()
    total_redacted = sum(counts.values())
    counts_summary = ", ".join(f"{k}={v}" for k, v in counts.items()) or "none"
    agentic = not args.no_agentic

    if args.dry_run:
        endpoint = f"{resolve_base_url(args.base_url)}/responses"
        payload = build_api_payload(
            redacted_docs,
            lang=args.lang,
            model=args.model,
            agentic=agentic,
            reasoning_effort=args.reasoning_effort,
            image_paths=image_paths,
            allow_images=args.allow_images,
            preview_images=True,
        )
        dry_run_view = {
            "dry_run": True,
            "network_call": False,
            "endpoint": endpoint,
            "agentic_tools_enabled": agentic,
            "images_attached": len(image_paths),
            "redaction_summary": {
                "total_unique_tokens": total_redacted,
                "by_category": counts,
            },
            "payload": payload,
        }
        _write_output(
            json.dumps(dry_run_view, indent=2, ensure_ascii=False) + "\n", args.output
        )
        return 0

    if not args.no_save_map:
        saved_map = mapping.save(args.map_file)
        print(
            f"[scribe] Redacted {total_redacted} unique sensitive tokens ({counts_summary}). "
            f"Mapping saved locally to {saved_map}",
            file=sys.stderr,
        )
    else:
        print(
            f"[scribe] Redacted {total_redacted} unique sensitive tokens ({counts_summary}).",
            file=sys.stderr,
        )

    api_key = resolve_api_key()
    use_mock = args.mock or (not api_key and not args.live)

    if use_mock:
        if not args.mock and not api_key:
            print(
                "[scribe] XAI_API_KEY not set — running in deterministic --mock mode (no network call).",
                file=sys.stderr,
            )
        else:
            print(
                "[scribe] Running in deterministic --mock mode (no network call).",
                file=sys.stderr,
            )
        report = generate_mock_report(redacted_docs, lang=args.lang)
    else:
        model = resolve_model(args.model)
        print(
            f"[scribe] Calling xAI Grok Responses API ({model}, agentic={agentic}, "
            f"reasoning={args.reasoning_effort}) with redacted logs...",
            file=sys.stderr,
        )
        report = generate_report_via_grok(
            redacted_docs,
            lang=args.lang,
            model=model,
            api_key=api_key,
            base_url=args.base_url,
            agentic=agentic,
            reasoning_effort=args.reasoning_effort,
            image_paths=image_paths,
            allow_images=args.allow_images,
            redactor=redactor,
        )

    rendered = render_json(report) if args.format == "json" else render_markdown(report)
    if args.unredact:
        rendered = unredact_text(rendered, mapping)
        print(
            "[scribe] Output locally un-redacted using in-memory mapping.",
            file=sys.stderr,
        )

    _write_output(rendered, args.output)
    return 0


def _cmd_redact(args: argparse.Namespace) -> int:
    docs = _read_inputs(args.files)
    redactor = Redactor()
    redacted_docs, mapping = redactor.redact_documents(docs)

    if not args.no_save_map:
        saved = mapping.save(args.map_file)
        print(f"[scribe] Saved redaction mapping to {saved}", file=sys.stderr)

    bundle = format_redacted_bundle(redacted_docs) + "\n"
    _write_output(bundle, args.output)
    return 0


def _cmd_unredact(args: argparse.Namespace) -> int:
    mapping = RedactionMapping.load(args.map_file)
    if args.file == "-":
        content = sys.stdin.read()
    else:
        p = Path(args.file)
        if not p.is_file():
            raise FileNotFoundError(f"File not found: {args.file}")
        content = p.read_text(encoding="utf-8")

    restored = unredact_text(content, mapping)
    _write_output(restored, args.output)
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    return serve_stdio()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="scribe",
        description="Privacy-first IDC incident report generator powered by xAI Grok.",
    )
    parser.add_argument(
        "--version", action="version", version=f"server-incident-scribe {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scribe report
    p_report = subparsers.add_parser(
        "report",
        help="Redact log files locally, generate a structured incident report via Grok, and optionally un-redact.",
    )
    p_report.add_argument(
        "files",
        nargs="+",
        help="One or more log or note files (use '-' for stdin).",
    )
    p_report.add_argument(
        "--lang",
        choices=("ko", "en"),
        default="ko",
        help="Report language: 'ko' (Korean, default) or 'en' (English).",
    )
    p_report.add_argument(
        "--model",
        default=None,
        help=f"xAI Grok model name (default: $XAI_MODEL or '{DEFAULT_MODEL}').",
    )
    p_report.add_argument(
        "--base-url",
        default=None,
        help=f"xAI API base URL (default: $XAI_BASE_URL or '{DEFAULT_BASE_URL}').",
    )
    p_report.add_argument(
        "--reasoning-effort",
        choices=("low", "medium", "high"),
        default=DEFAULT_REASONING_EFFORT,
        help=f"Grok reasoning effort level (default: {DEFAULT_REASONING_EFFORT}).",
    )
    p_report.add_argument(
        "--no-agentic",
        action="store_true",
        help="Disable local read-only investigation tool calling (single-turn mode).",
    )
    p_report.add_argument(
        "--image",
        action="append",
        default=[],
        help="Attach a monitoring/storage alert screenshot for Grok Vision (requires --allow-images).",
    )
    p_report.add_argument(
        "--allow-images",
        action="store_true",
        help="Explicitly allow sending unredacted screenshot pixels to Grok Vision.",
    )
    p_report.add_argument(
        "--dry-run",
        action="store_true",
        help="Show the exact redacted Responses API payload without making any network call.",
    )
    p_report.add_argument(
        "--mock",
        action="store_true",
        help="Return a deterministic offline mock report without calling the xAI API.",
    )
    p_report.add_argument(
        "--live",
        action="store_true",
        help="Require a live xAI API call (fail if XAI_API_KEY is unset instead of auto-mocking).",
    )
    p_report.add_argument(
        "--unredact",
        action="store_true",
        help="Locally restore original values in the generated report.",
    )
    p_report.add_argument(
        "--map-file",
        default=DEFAULT_MAP_FILE,
        help=f"Local path to save the redaction mapping JSON (default: {DEFAULT_MAP_FILE}).",
    )
    p_report.add_argument(
        "--no-save-map",
        action="store_true",
        help="Do not write a local mapping file to disk.",
    )
    p_report.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown).",
    )
    p_report.add_argument(
        "-o",
        "--output",
        default=None,
        help="Write report to this file instead of stdout.",
    )
    p_report.set_defaults(func=_cmd_report)

    # scribe redact
    p_redact = subparsers.add_parser(
        "redact",
        help="Redact one or more log files locally without calling any API.",
    )
    p_redact.add_argument(
        "files", nargs="+", help="One or more input files (or '-' for stdin)."
    )
    p_redact.add_argument(
        "--map-file",
        default=DEFAULT_MAP_FILE,
        help=f"Local path to save the redaction mapping JSON (default: {DEFAULT_MAP_FILE}).",
    )
    p_redact.add_argument(
        "--no-save-map", action="store_true", help="Do not save mapping file."
    )
    p_redact.add_argument(
        "-o", "--output", default=None, help="Output file path (default: stdout)."
    )
    p_redact.set_defaults(func=_cmd_redact)

    # scribe unredact
    p_unredact = subparsers.add_parser(
        "unredact",
        help="Restore original values in a redacted report using a local mapping file.",
    )
    p_unredact.add_argument("file", help="Redacted report file (or '-' for stdin).")
    p_unredact.add_argument(
        "--map",
        dest="map_file",
        required=True,
        help="Path to the local redaction mapping JSON file.",
    )
    p_unredact.add_argument(
        "-o", "--output", default=None, help="Output file path (default: stdout)."
    )
    p_unredact.set_defaults(func=_cmd_unredact)

    # scribe mcp
    p_mcp = subparsers.add_parser(
        "mcp",
        help="Start a stdio MCP server exposing redact, draft_report, and unredact tools.",
    )
    p_mcp.set_defaults(func=_cmd_mcp)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (FileNotFoundError, ImagePrivacyError, ValueError, GrokAPIError) as exc:
        print(f"[scribe] Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
