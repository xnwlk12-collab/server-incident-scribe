"""Local privacy-preserving redaction engine with consistent placeholders and round-trip restore."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Use ASCII identifier boundaries so Korean particles (e.g., HOST_1의, IP_2에서) still match cleanly.
PLACEHOLDER_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:HOST|IP|IPV6|MAC|WWN|EMAIL|USER|SERIAL)_\d+(?![A-Za-z0-9_])"
)

# Generic OS / log keywords that should not be treated as customer-identifying usernames or hostnames.
_IGNORED_USERNAMES = frozenset(
    {
        "root",
        "nobody",
        "daemon",
        "sys",
        "bin",
        "sync",
        "sshd",
        "systemd",
        "www-data",
        "nginx",
        "postgres",
        "mysql",
        "oracle",
        "system",
        "local",
        "unknown",
        "none",
        "n/a",
        "null",
        "true",
        "false",
        "user",
        "invalid",
    }
)

_IGNORED_HOST_TOKENS = frozenset(
    {
        "localhost",
        "local",
        "unknown",
        "none",
        "null",
        "true",
        "false",
        "active",
        "standby",
        "primary",
        "secondary",
        "online",
        "offline",
        "degraded",
        "failed",
        "faulted",
        "healthy",
        "normal",
        "ok",
        "up",
        "down",
        "ready",
        "busy",
        "error",
        "warn",
        "warning",
        "info",
        "debug",
        "notice",
        "alert",
        "crit",
        "critical",
        "emerg",
        "err",
        "kernel",
        "systemd",
        "cron",
        "sshd",
        "sudo",
        "multipathd",
        "iscsid",
    }
)

_NON_FQDN_TLDS = frozenset(
    {
        "log",
        "txt",
        "conf",
        "cfg",
        "ini",
        "json",
        "yaml",
        "yml",
        "xml",
        "csv",
        "tsv",
        "tar",
        "gz",
        "bz2",
        "xz",
        "zip",
        "bak",
        "vbk",
        "vib",
        "vbm",
        "vmdk",
        "vmx",
        "iso",
        "img",
        "bin",
        "sh",
        "bash",
        "py",
        "pl",
        "rb",
        "js",
        "ts",
        "go",
        "rs",
        "c",
        "h",
        "ko",
        "so",
        "service",
        "socket",
        "target",
        "timer",
        "mount",
        "slice",
        "scope",
        "db",
        "sql",
        "pid",
        "lock",
        "tmp",
        "pem",
        "crt",
        "key",
        "csr",
        "exe",
        "dll",
        "msi",
        "rpm",
        "deb",
        "out",
        "err",
        "md",
        "html",
        "css",
        "pdf",
    }
)

_NON_FQDN_PREFIXES = (
    "systemd.",
    "kernel.",
    "scsi.",
    "multipath.",
    "iscsi.",
    "ext4.",
    "xfs.",
    "nvme.",
    "vmlinuz.",
    "org.freedesktop.",
    "com.vmware.",
    "java.",
    "javax.",
)

# Regex patterns ordered from most specific to most general.
_WWN_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])"
    r"(?:(?:[0-9A-Fa-f]{2}:){7}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}-){7}[0-9A-Fa-f]{2})"
    r"(?![0-9A-Fa-f:-])"
    r"|\b0x[0-9A-Fa-f]{16}\b"
    r"|\bnaa\.[0-9A-Fa-f]{16,32}\b",
    re.IGNORECASE,
)

_MAC_RE = re.compile(
    r"(?<![0-9A-Fa-f:-])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])"
    r"|(?<![0-9A-Fa-f.])(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}(?![0-9A-Fa-f.])"
)

_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])"
    r"(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}"
    r"(?![0-9A-Fa-f:])"
)

_IPV4_RE = re.compile(
    r"(?<![0-9.A-Za-z_])(?:\d{1,3}\.){3}\d{1,3}(?!(?:\.\d)|[0-9A-Za-z_])"
)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_SERIAL_RE = re.compile(
    r"(\b(?:serial(?:\s*(?:number|no\.?|num|#))?|chassis\s*s/?n|drive\s*s/?n|"
    r"array\s*s/?n|controller\s*s/?n|s/n|sn|service\s*tag|asset\s*tag)\s*[:=]\s*['\"]?)"
    r"([A-Za-z0-9][A-Za-z0-9_-]{4,29})(?=['\"]?(?:\s|[,;.)\]}]|$))",
    re.IGNORECASE,
)

_USER_PATTERNS = (
    # DOMAIN\username
    re.compile(r"\b([A-Za-z][A-Za-z0-9_-]{1,20}\\[A-Za-z0-9._-]{2,64})\b"),
    # Key-value user patterns
    re.compile(
        r"(\b(?:user|username|userid|account|operator|engineer|login|uid_name|initiated_by)\s*[:=]\s*['\"]?)"
        r"([A-Za-z0-9._\\-]{2,64})(?=['\"]?(?:\s|[,;)\]}]|$))",
        re.IGNORECASE,
    ),
    # SSH / PAM / auth log patterns
    re.compile(
        r"(\b(?:Accepted\s+\S+\s+for|Failed\s+\S+\s+for(?:\s+invalid\s+user)?|"
        r"Invalid\s+user|session\s+(?:opened|closed)\s+for\s+user|for\s+user)\s+)"
        r"([A-Za-z0-9._\\-]{2,64})(?=\s|[,;)\]}]|$)",
        re.IGNORECASE,
    ),
    # sudo: <user> :
    re.compile(r"(\bsudo:\s+)([A-Za-z0-9._-]{2,64})(?=\s+:)"),
    # Backup / job initiator patterns
    re.compile(
        r"(\b(?:Initiated\s+by|Started\s+by|Run\s+as|Credential)\s*[:=]\s*['\"]?)"
        r"([A-Za-z0-9._\\-]{2,64})(?=['\"]?(?:\s|[,;)\]}]|$))",
        re.IGNORECASE,
    ),
)

_FQDN_RE = re.compile(
    r"(?<![A-Za-z0-9@._/-])"
    r"([a-zA-Z][a-zA-Z0-9-]{0,61}(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)"
    r"(?!(?:\.[A-Za-z0-9])|[A-Za-z0-9_-])"
)

_SYSLOG_RFC3164_HOST_RE = re.compile(
    r"^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)"
    r"([A-Za-z][A-Za-z0-9._-]{1,62})(?=\s+)",
    re.MULTILINE,
)

_SYSLOG_ISO_HOST_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+)"
    r"([A-Za-z][A-Za-z0-9._-]{1,62})(?=\s+)",
    re.MULTILINE,
)

_LABELED_HOST_RE = re.compile(
    r"(\b(?:host|hostname|server|node|client|target|array|storage\s*array|"
    r"media\s*server|master\s*server|backup\s*server|proxy|vm|esxi\s*host|controller)\s*[:=]\s*['\"]?)"
    r"([A-Za-z][A-Za-z0-9._-]{2,62})(?=['\"]?(?:\s|[,;)\]}:/]|$))",
    re.IGNORECASE,
)


@dataclass
class RedactionMapping:
    """Stores bidirectional mapping between placeholders and original sensitive values."""

    placeholder_to_original: dict[str, str] = field(default_factory=dict)
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    version: int = 1

    def counts_by_category(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for placeholder in self.placeholder_to_original:
            category = placeholder.rsplit("_", 1)[0]
            counts[category] = counts.get(category, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "created_at": self.created_at,
            "counts": self.counts_by_category(),
            "placeholder_to_original": self.placeholder_to_original,
        }

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n"
        target.write_text(payload, encoding="utf-8")
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        return target

    @classmethod
    def load(cls, path: str | Path) -> RedactionMapping:
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            placeholder_to_original=dict(raw["placeholder_to_original"]),
            created_at=str(raw.get("created_at", "")),
            version=int(raw.get("version", 1)),
        )


@dataclass(frozen=True)
class RedactionResult:
    redacted_text: str
    mapping: RedactionMapping


class Redactor:
    """Deterministic local redactor with consistent placeholders across multiple files."""

    def __init__(self) -> None:
        self._counters: dict[str, int] = {}
        # Normalized key -> placeholder
        self._value_to_placeholder: dict[str, str] = {}
        # Placeholder -> first-seen original string
        self._placeholder_to_original: dict[str, str] = {}
        # Bare tokens to propagate on pass 2 (normalized -> (original, placeholder))
        self._propagate_tokens: dict[str, tuple[str, str]] = {}

    @property
    def mapping(self) -> RedactionMapping:
        return RedactionMapping(
            placeholder_to_original=dict(self._placeholder_to_original)
        )

    def _is_placeholder(self, token: str) -> bool:
        return bool(PLACEHOLDER_RE.fullmatch(token))

    def _register(
        self,
        category: str,
        original: str,
        *,
        case_insensitive: bool = True,
        propagate: bool = False,
    ) -> str:
        if self._is_placeholder(original):
            return original
        norm_key = f"{category}:{original.lower() if case_insensitive else original}"
        if norm_key in self._value_to_placeholder:
            placeholder = self._value_to_placeholder[norm_key]
        else:
            count = self._counters.get(category, 0) + 1
            self._counters[category] = count
            placeholder = f"{category}_{count}"
            self._value_to_placeholder[norm_key] = placeholder
            self._placeholder_to_original[placeholder] = original

        if propagate and len(original) >= 4:
            self._propagate_tokens[original.lower()] = (original, placeholder)
        return placeholder

    def _is_valid_ipv6(self, token: str) -> bool:
        if "::" not in token and token.count(":") < 3:
            return False
        try:
            ipaddress.IPv6Address(token)
            return True
        except ValueError:
            return False

    def _is_valid_ipv4(self, token: str) -> bool:
        try:
            ipaddress.IPv4Address(token)
            return True
        except ValueError:
            return False

    def _is_valid_fqdn(self, token: str) -> bool:
        lower = token.lower()
        if self._is_placeholder(token):
            return False
        if any(lower.startswith(prefix) for prefix in _NON_FQDN_PREFIXES):
            return False
        parts = lower.split(".")
        if len(parts) < 2:
            return False
        tld = parts[-1]
        if tld in _NON_FQDN_TLDS or len(tld) < 2 or not tld.isalpha():
            return False
        if all(part.isdigit() for part in parts):
            return False
        return True

    def _is_valid_username(self, token: str) -> bool:
        if self._is_placeholder(token):
            return False
        cleaned = token.strip("'\"").lower()
        if len(cleaned) < 2 or cleaned in _IGNORED_USERNAMES:
            return False
        if cleaned.isdigit():
            return False
        return True

    def _is_valid_hostname(self, token: str) -> bool:
        if self._is_placeholder(token):
            return False
        lower = token.lower()
        if lower in _IGNORED_HOST_TOKENS or len(lower) < 2:
            return False
        if lower.isdigit():
            return False
        # Avoid matching plain file paths or extensions
        if "." in lower:
            return self._is_valid_fqdn(token)
        return True

    def _redact_pass1(self, text: str) -> str:
        # 1. WWNs (must precede MAC and IPv6)
        text = _WWN_RE.sub(
            lambda m: self._register("WWN", m.group(0), case_insensitive=True),
            text,
        )

        # 2. MAC addresses (must precede IPv6)
        text = _MAC_RE.sub(
            lambda m: self._register("MAC", m.group(0), case_insensitive=True),
            text,
        )

        # 3. IPv6 addresses
        def _sub_ipv6(match: re.Match[str]) -> str:
            token = match.group(0)
            if self._is_valid_ipv6(token):
                return self._register("IPV6", token, case_insensitive=True)
            return token

        text = _IPV6_CANDIDATE_RE.sub(_sub_ipv6, text)

        # 4. IPv4 addresses
        def _sub_ipv4(match: re.Match[str]) -> str:
            token = match.group(0)
            if self._is_valid_ipv4(token):
                return self._register("IP", token, case_insensitive=False)
            return token

        text = _IPV4_RE.sub(_sub_ipv4, text)

        # 5. Emails (must precede FQDNs)
        text = _EMAIL_RE.sub(
            lambda m: self._register(
                "EMAIL", m.group(0), case_insensitive=True, propagate=True
            ),
            text,
        )

        # 6. Serial numbers / Service tags / Asset tags
        def _sub_serial(match: re.Match[str]) -> str:
            prefix, value = match.group(1), match.group(2)
            if self._is_placeholder(value) or not any(c.isdigit() for c in value):
                return match.group(0)
            placeholder = self._register(
                "SERIAL", value, case_insensitive=True, propagate=True
            )
            return f"{prefix}{placeholder}"

        text = _SERIAL_RE.sub(_sub_serial, text)

        # 7. Usernames
        for pattern in _USER_PATTERNS:
            if pattern.groups == 1:

                def _sub_domain_user(match: re.Match[str]) -> str:
                    value = match.group(1)
                    if not self._is_valid_username(value):
                        return match.group(0)
                    placeholder = self._register(
                        "USER", value, case_insensitive=True, propagate=True
                    )
                    # Also propagate bare username after backslash if distinctive
                    if "\\" in value:
                        short_user = value.split("\\", 1)[1]
                        if self._is_valid_username(short_user) and len(short_user) >= 4:
                            self._propagate_tokens.setdefault(
                                short_user.lower(), (short_user, placeholder)
                            )
                    return placeholder

                text = pattern.sub(_sub_domain_user, text)
            else:

                def _sub_labeled_user(match: re.Match[str]) -> str:
                    prefix, value = match.group(1), match.group(2)
                    if not self._is_valid_username(value):
                        return match.group(0)
                    placeholder = self._register(
                        "USER", value, case_insensitive=True, propagate=True
                    )
                    return f"{prefix}{placeholder}"

                text = pattern.sub(_sub_labeled_user, text)

        # 8a. FQDNs
        def _sub_fqdn(match: re.Match[str]) -> str:
            token = match.group(1)
            if not self._is_valid_fqdn(token):
                return match.group(0)
            placeholder = self._register(
                "HOST", token, case_insensitive=True, propagate=True
            )
            short_host = token.split(".", 1)[0]
            if self._is_valid_hostname(short_host) and len(short_host) >= 4:
                self._propagate_tokens.setdefault(
                    short_host.lower(), (short_host, placeholder)
                )
            return placeholder

        text = _FQDN_RE.sub(_sub_fqdn, text)

        # 8b. Syslog header hostnames
        def _sub_syslog_host(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            if not self._is_valid_hostname(token):
                return match.group(0)
            placeholder = self._register(
                "HOST", token, case_insensitive=True, propagate=True
            )
            return f"{prefix}{placeholder}"

        text = _SYSLOG_RFC3164_HOST_RE.sub(_sub_syslog_host, text)
        text = _SYSLOG_ISO_HOST_RE.sub(_sub_syslog_host, text)

        # 8c. Explicitly labeled hostnames
        def _sub_labeled_host(match: re.Match[str]) -> str:
            prefix, token = match.group(1), match.group(2)
            if not self._is_valid_hostname(token):
                return match.group(0)
            placeholder = self._register(
                "HOST", token, case_insensitive=True, propagate=True
            )
            return f"{prefix}{placeholder}"

        text = _LABELED_HOST_RE.sub(_sub_labeled_host, text)

        return text

    def _redact_pass2(self, text: str) -> str:
        if not self._propagate_tokens:
            return text
        # Longest tokens first to prevent partial matches.
        ordered = sorted(
            self._propagate_tokens.items(), key=lambda kv: len(kv[0]), reverse=True
        )
        escaped = [re.escape(norm) for norm, _ in ordered]
        lookup = {norm: placeholder for norm, (_, placeholder) in ordered}
        pattern = re.compile(
            r"(?<![A-Za-z0-9_.-])(" + "|".join(escaped) + r")(?!(?:\.[A-Za-z0-9])|[A-Za-z0-9_-])",
            re.IGNORECASE,
        )
        return pattern.sub(lambda m: lookup[m.group(1).lower()], text)

    def redact_text(self, text: str) -> RedactionResult:
        """Redact a single text string and return redacted text + mapping."""
        pass1 = self._redact_pass1(text)
        pass2 = self._redact_pass2(pass1)
        return RedactionResult(redacted_text=pass2, mapping=self.mapping)

    def redact_documents(
        self, documents: list[tuple[str, str]]
    ) -> tuple[list[tuple[str, str]], RedactionMapping]:
        """Redact multiple (filename, content) pairs with shared consistent placeholders.

        Runs pass 1 across all documents first so hostnames, usernames, and serials
        discovered in structured logs are also redacted in free-form engineer notes.
        """
        pass1_docs = [(name, self._redact_pass1(content)) for name, content in documents]
        pass2_docs = [(name, self._redact_pass2(content)) for name, content in pass1_docs]
        return pass2_docs, self.mapping


def unredact_text(text: str, mapping: RedactionMapping) -> str:
    """Restore original sensitive values locally using a RedactionMapping."""
    table = mapping.placeholder_to_original
    if not table:
        return text
    return PLACEHOLDER_RE.sub(lambda m: table.get(m.group(0), m.group(0)), text)
