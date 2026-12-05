# server-incident-scribe

[![CI](https://github.com/xnwlk12-collab/server-incident-scribe/actions/workflows/ci.yml/badge.svg)](https://github.com/xnwlk12-collab/server-incident-scribe/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](pyproject.toml)

![server-incident-scribe demo (mock mode, no API key)](assets/demo.gif)
*Real terminal recording of local redaction and Korean report generation in deterministic `--mock` mode (no API key, no network calls).*

**Turn raw IDC server, SAN, and backup logs into customer-ready Korean/English incident reports with Grok — without a single IP, hostname, WWN, or serial number ever leaving your machine.**

Zero third-party runtime dependencies. Runs as a standalone CLI (`scribe`) or as an MCP server (`scribe mcp`) for Grok Build and Grok Bot.

![Mock-mode terminal demo](assets/demo-mock.svg)
*Static terminal capture from deterministic `--mock` mode (no API key required, zero network calls).*

---

## The Problem

IDC system engineers supporting enterprise servers, SAN storage arrays, network switches, and backup systems (Veeam, NetBackup) spend significant post-incident time correlating fragmented logs across syslogs, storage controllers, backup proxies, and shift-handoff notes to draft a clear customer-facing report.

Conventional LLM workflows are unusable in IDC operations because raw logs are packed with confidential customer identifiers (IPs, FQDNs, WWNs, hardware serial numbers, service accounts, and operator emails) that must never leave the local machine.

`server-incident-scribe` enforces a strict **local-first privacy boundary**:
1. **Redact locally** with consistent placeholders (`HOST_1`, `IP_1`, `WWN_1`, `SERIAL_1`, `USER_1`, `EMAIL_1`) across all input files.
2. **Investigate & draft with Grok** via the xAI Responses API (`grok-4.7`) using read-only local investigation tools (`list_sources`, `grep_logs`, `slice_time_window`) and strict JSON Schema structured outputs.
3. **Restore locally** using a `0600`-permissioned `.scribe-mapping.json` file so the final report is ready to send to the customer.

---

## Why Grok

`server-incident-scribe` is built specifically around the capabilities that distinguish **xAI's Grok 4.7** and the **Grok Responses API** (`https://api.x.ai/v1/responses`):

- **Responses API with Encrypted Reasoning Continuity:** Per [xAI Best Practices](https://docs.x.ai/developers/model-capabilities/text/best-practices), `scribe` uses `POST /v1/responses` with `include: ["reasoning.encrypted_content"]` and `store: false`. During multi-turn agentic log investigation, Grok's reasoning state stays intact across tool calls while zero conversation history is stored server-side.
- **Agentic Local Tool Calling over Redacted Logs:** Grok can invoke local read-only tools (`list_sources`, `grep_logs`, `slice_time_window`) to pull targeted evidence lines and correlate timestamps across syslog, SAN, and backup files before committing to a root cause hypothesis. Every tool output is re-redacted before returning to xAI.
- **Strict Structured Outputs (`text.format` JSON Schema):** Forces every report to carry `is_hypothesis: true`, explicit `evidence_lines`, chronological `timeline`, `impact`, `actions_taken`, `next_steps`, and a polished Korean or English `customer_report`.
- **Native Multimodal Vision (Opt-In):** Grok 4.7 accepts storage/monitoring alert screenshots (`input_image`, `detail: "high"`). Because image pixels are not redacted, `--image` is **blocked by default** unless the engineer explicitly opts in with `--allow-images`.
- **MCP-Ready for Grok Build & Grok Bot (`scribe mcp`):** Ships with a zero-dependency stdio MCP server exposing `redact`, `draft_report`, and `unredact` so Grok Build, Grok Bot, or any MCP client can orchestrate privacy-safe incident drafting.

---

## Privacy Model & Architecture

```mermaid
flowchart LR
    subgraph Local["Local Machine (Trusted Boundary)"]
        Logs["Raw IDC Logs & Notes<br/>(syslog, SAN, Veeam, notes)"]
        Redactor["2-Pass Local Redactor<br/>HOST_1, IP_1, WWN_1, SERIAL_1..."]
        MapFile[(".scribe-mapping.json<br/>chmod 0600 • never uploaded")]
        Toolbox["Read-Only Local Toolbox<br/>list_sources / grep_logs / slice_time_window<br/>(re-redacts every tool result)"]
        ImageGate{"--allow-images?<br/>(Blocked by default)"}
        DryRun["--dry-run Inspector<br/>Exact JSON payload preview"]
        Unredact["Local Un-redactor<br/>Restores real values"]
        MCP["scribe mcp<br/>(Grok Build / Grok Bot)"]
    end

    subgraph Cloud["xAI API (store=false • Redacted Text Only)"]
        Grok["xAI Grok Responses API<br/>POST /v1/responses (grok-4.7)<br/>reasoning.encrypted_content + json_schema"]
    end

    Logs --> Redactor
    Redactor --> MapFile
    Redactor -. "--dry-run (no network)" .-> DryRun
    Redactor -- "Redacted text only" --> Grok
    Grok <--> |"function_call / redacted function_call_output"| Toolbox
    ImageGate -. "Opt-in warning + input_image" .-> Grok
    Grok -- "Structured IncidentReport JSON" --> Unredact
    MapFile --> Unredact
    MCP <--> Redactor
    MCP <--> Unredact
```

### Before vs. After Local Redaction (Synthetic Example)

| Raw Local Log (Never Sent) | Redacted Payload Sent to xAI |
| --- | --- |
| `Dec  5 02:14:07 kr-db-prod-01 kernel: ... port=50:06:01:60:88:60:12:34` | `Dec  5 02:14:07 HOST_1 kernel: ... port=WWN_1` |
| `Controller S/N: SN-STG-904218A RX -16.8 dBm on MAC 00:00:5e:00:53:a1` | `Controller S/N: SERIAL_1 RX -16.8 dBm on MAC MAC_1` |
| `mgmt_ip=192.0.2.20, mgmt_ipv6=2001:db8:100::20` | `mgmt_ip=IP_2, mgmt_ipv6=IPV6_1` |
| `Initiated by: CORP\svc_veeam_bkp` / `emailed to customer-dba@customer-corp.example` | `Initiated by: USER_2` / `emailed to EMAIL_2` |
| `Notes: SSH'd into kr-db-prod-01 from 198.51.100.42; swapped SN-SFP-774102K.` | `Notes: SSH'd into HOST_1 from IP_1; swapped SERIAL_2.` |

**What stays strictly local:** IPv4, IPv6, MAC, WWN/`naa.*`, hostnames/FQDNs (including cross-file bare references in notes), hardware serial/service/asset tags, usernames (`DOMAIN\user`, SSH, `sudo`, key-value), emails, local directory paths (only basenames are included), and `.scribe-mapping.json` (`chmod 0600`, gitignored).

**Important Vision Note:** Screenshot attachments (`--image`) are **NOT redacted**. Passing `--image` without `--allow-images` exits with an error; passing `--allow-images` prints a prominent warning to `stderr` before sending pixels.

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/xnwlk12-collab/server-incident-scribe.git
cd server-incident-scribe
pip install -e ".[dev]"
```

### 2. Preview the Exact Outbound Payload (`--dry-run`, Zero Network Calls)

```bash
scribe report samples/* --dry-run
```

### 3. Run Deterministic Mock Mode (No API Key Required)

```bash
# Korean report (default) with placeholders preserved
scribe report samples/* --mock

# Korean report with local un-redaction
scribe report samples/* --mock --unredact

# English report
scribe report samples/* --mock --lang en
```

### 4. Run Against the Live xAI Grok Responses API

```bash
export XAI_API_KEY="xai-..."
export XAI_MODEL="grok-4.7"   # default

scribe report samples/* --reasoning-effort high -o incident_redacted.md
scribe unredact incident_redacted.md --map .scribe-mapping.json -o incident_final.md
```

### 5. Attach a Monitoring / Storage Alert Screenshot (Explicit Vision Opt-In)

```bash
# Blocked by default to protect unredacted pixels:
scribe report samples/* --image alert.png            # -> exits with ImagePrivacyError

# Explicit opt-in with stderr warning:
scribe report samples/* --image alert.png --allow-images --dry-run
```

### 6. Use as an MCP Server (`scribe mcp`) in Grok Build / Grok Bot

Add `scribe mcp` to your MCP client configuration:

```json
{
  "mcpServers": {
    "server-incident-scribe": {
      "command": "scribe",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools:
- `redact` — redact raw logs locally and persist `.scribe-mapping.json` (`0600`)
- `draft_report` — redact locally, draft structured Korean/English report via Grok (or `mock: true`), and optionally un-redact
- `unredact` — restore original identifiers locally from a saved mapping file

---

## Synthetic Eval Harness

`evals/` contains 5 synthetic IDC incident scenarios covering disk, RAID, network, SAN/backup, and TLS certificate failures. Every run checks **both** the outbound Responses API payload **and** all local tool-call outputs against ground-truth secrets.

- **Redaction leak rate (`0.0%`, 0/37 leaked):** **Real measurement** from the deterministic local redaction engine, verified in CI on every push.
- **Mock pipeline check:** Deterministic canned mock responses validate end-to-end schema formatting, hypothesis labeling, and evidence extraction — **not** model RCA quality.
- **Live Grok RCA accuracy:** **Pending** (requires `XAI_API_KEY`; reproducible with the `--live` command below).

Committed deterministic mock & privacy check results (`evals/results_mock.json`):

| Case | Category | Secrets Checked | Leaks (Real) | Mock Pipeline Check | Live RCA |
| --- | --- | ---: | ---: | :---: | :---: |
| `disk_smart_failure` | Disk (SMART/Media) | 6 | **0** | PASS | Pending (`--live`) |
| `raid_degraded_rebuild` | RAID (Degraded/Rebuild) | 7 | **0** | PASS | Pending (`--live`) |
| `network_lacp_flap` | Network (LACP/BGP) | 9 | **0** | PASS | Pending (`--live`) |
| `backup_snapshot_timeout` | Backup / SAN (SFP+/Veeam) | 9 | **0** | PASS | Pending (`--live`) |
| `tls_cert_expiry` | TLS Certificate Expiry | 6 | **0** | PASS | Pending (`--live`) |
| **Total** | **5 IDC failure domains** | **37** | **0 (0.0%)** | **PASS (deterministic mock)** | **Pending** |

Reproduce the local privacy + mock pipeline check, or measure live `grok-4.7` RCA accuracy with your API key:

```bash
python -m evals.run_evals --mock -o evals/results_mock.json
XAI_API_KEY="xai-..." python -m evals.run_evals --live -o evals/results_live.json
```

---

## Roadmap

- **v0.2.0:** Streaming progress output for Responses API turns + custom site-specific regex/allowlist rules via `.scribe.toml`.
- **v0.3.0:** NetBackup / Dell iDRAC / HPE iLO / Cisco NX-OS specialized parsers and optional OCR-based bounding-box redaction for screenshots before Vision upload.
- **v0.4.0:** Direct ticket-draft export templates (Jira, ServiceNow, Zendesk) with local un-redaction hooks.

---

## Built with Grok

- **Powered by the xAI Grok API:** Calls `https://api.x.ai/v1/responses` (`grok-4.7`) with encrypted reasoning continuity, local read-only investigation tool calling, strict JSON Schema structured outputs, and opt-in Vision input.
- **Built with Grok Build:** Designed, implemented, tested, and evaluated with Grok Build for xAI's **Grok for Builders** program (`grok.com/builders`).

---

## 한국어 요약

`server-incident-scribe`는 IDC 시스템 엔지니어가 서버(`syslog`), SAN 스토리지, 백업(Veeam/NetBackup), 네트워크 스위치, TLS 게이트웨이 로그 및 현장 메모를 **로컬에서 먼저 비식별화**한 뒤 **xAI Grok Responses API(`grok-4.7`)**로 분석하여 고객 전달용 한국어/영어 장애 보고서를 생성하는 CLI 및 MCP 서버 도구입니다.

- **로컬 선(先) 비식별화 (유출률 0.0%):** IPv4/IPv6, MAC, WWN, 호스트명/FQDN, 시리얼 번호, 계정명, 이메일을 일관된 플레이스홀더(`HOST_1`, `IP_1` 등)로 치환하고 `0600` 권한의 로컬 매핑 파일로 안전하게 복원합니다(한국어 조사 `HOST_1의`, `IP_1에서` 완벽 지원).
- **Grok 에이전트 도구 호출 & Vision 옵트인:** Grok이 비식별화된 로그에 대해 `list_sources`, `grep_logs`, `slice_time_window` 도구를 호출해 근거를 교차 검증하며, 모니터링 스크린샷은 `--allow-images` 명시적 허용 없이는 전송을 차단합니다.
- **MCP 서버 (`scribe mcp`) & 평가 하네스 (`evals/`):** Grok Build / Grok Bot에서 바로 연동 가능한 stdio MCP 서버와 5개 IDC 장애 시나리오 평가 스위트를 제공합니다.

---

## Testing & License

All files in `samples/` and `evals/` use 100% synthetic data (RFC 5737 / RFC 3849 documentation IPs, RFC 7042 MACs, `.example`/`.test` domains).

```bash
pytest -v
```

MIT License — see [LICENSE](LICENSE).
