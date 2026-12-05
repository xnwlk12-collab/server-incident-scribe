# Contributing to `server-incident-scribe`

Thank you for your interest in contributing to `server-incident-scribe`!

## Privacy & Sample Data Rule (Strictly Enforced)

**Never commit real customer logs, real production IPs, real hostnames, real hardware serial numbers, or `.scribe-mapping.json` files.**

All test fixtures and sample files MUST use synthetic data only:
- IPv4: RFC 5737 documentation blocks (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`)
- IPv6: RFC 3849 documentation prefix (`2001:db8::/32`)
- MAC: RFC 7042 documentation range (`00:00:5e:00:53:00`–`ff`)
- Domains: `.example` or `.test`

## Local Development Setup

```bash
git clone https://github.com/xnwlk12-collab/server-incident-scribe.git
cd server-incident-scribe
pip install -e ".[dev]"
pytest -v
python -m evals.run_evals --mock
```

## Pull Request Checklist

1. **Zero-leak tests pass:** Run `pytest -v` and `python -m evals.run_evals --mock`. The redaction leak rate must remain `0.0%`.
2. **Minimal dependencies:** Keep core runtime dependencies at zero third-party packages; optional integrations go under `[project.optional-dependencies]`.
3. **Mock mode works offline:** Any new CLI flag or output field must work cleanly with `--mock` and `--dry-run` without requiring `XAI_API_KEY`.
4. **Keep PRs focused:** One clear improvement per pull request with concise commit messages.
