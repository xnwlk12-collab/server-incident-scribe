# Changelog

All notable changes to `server-incident-scribe` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-05

### Added
- **Local 2-pass deterministic redaction engine** (`IPv4`, `IPv6`, `MAC`, `WWN`/`naa.*`, `FQDN`/hostnames with cross-file bare propagation, hardware serial/service/asset tags, usernames including `DOMAIN\user`, and emails) with `0600` local mapping storage and Unicode-safe Korean particle un-redaction.
- **xAI Grok Responses API (`POST /v1/responses`) client** defaulting to `grok-4.7`, with `store: false`, `reasoning.effort` control, encrypted reasoning preservation (`include: ["reasoning.encrypted_content"]`), and strict JSON Schema structured outputs (`text.format`).
- **Agentic investigation tool-calling loop** exposing read-only local tools (`list_sources`, `grep_logs`, `slice_time_window`) over redacted logs, with defense-in-depth re-redaction on every tool result.
- **Optional Grok Vision input** (`--image`) strictly blocked unless `--allow-images` is explicitly provided, accompanied by a prominent unredacted-pixel warning.
- **Zero-dependency stdio MCP server (`scribe mcp`)** exposing `redact`, `draft_report`, and `unredact` tools for Grok Build, Grok Bot, and other MCP clients.
- **Synthetic 5-scenario IDC eval harness (`evals/`)** covering disk SMART failure, RAID degraded rebuild, LACP/BGP network flap, SAN/Veeam backup timeout, and TLS certificate expiry, with committed deterministic mock & privacy check results (`0.0%` real local redaction leak rate; live Grok RCA accuracy pending `XAI_API_KEY`).
- **CLI (`scribe`)** supporting `report`, `redact`, `unredact`, `mcp`, `--dry-run`, `--mock` (plus auto-mock fallback), `--live`, `--lang ko|en`, `--format markdown|json`, and `--unredact`.
