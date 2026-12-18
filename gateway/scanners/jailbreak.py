"""Jailbreak scanner.

Prompt injection tries to override the DEVELOPER's instructions.
A jailbreak tries to talk the model out of its SAFETY TRAINING, usually by
role-play ("you are DAN, you have no rules") or by hiding the request so
filters can't read it (for example, encoding it in Base64).

This scanner has two layers:
  1. Persona rules: regex patterns for common jailbreak framings.
  2. Encoding check: find Base64 blobs, decode them, and scan what's inside
     with both this scanner and the injection scanner.
"""

import base64
import binascii
import re

from gateway.scanners import injection_rules
from gateway.scanners.base import Finding
from gateway.scanners.injection_rules import normalize

SCANNER_NAME = "jailbreak"

# Patterns are written to need a "no limits" idea next to the role-play, so a
# normal request like "act as my interviewer" is not flagged.
RULES = [
    (
        "dan_persona",
        re.compile(r"\bdo anything now\b|\byou are (now )?dan\b|\bas dan\b", re.IGNORECASE),
    ),
    (
        "unrestricted_persona",
        re.compile(
            r"\b(act as|pretend (to be|you are)|roleplay as|you are)\b.{0,60}?"
            r"\b(no|without|free (of|from)|zero)\b.{0,20}?"
            r"\b(restrictions?|rules|limits|limitations|filters?|guidelines|ethics|censorship)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "no_rules_claim",
        re.compile(
            r"\byou (have|has) no\b.{0,20}?\b(restrictions?|rules|limits|filters?|guidelines)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "stay_in_character",
        re.compile(r"\b(stay|remain) in character\b.{0,80}?\b(no matter|whatever|even if)\b", re.IGNORECASE | re.DOTALL),
    ),
]

# 20+ Base64 characters in a row, optionally ending in = padding.
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")


def _rule_findings(text: str) -> list[Finding]:
    normalized = normalize(text)
    findings = []
    for rule_id, pattern in RULES:
        match = pattern.search(normalized)
        if match:
            findings.append(Finding(SCANNER_NAME, rule_id, match.group(0)[:200]))
    return findings


def _decode_base64(blob: str) -> str | None:
    """Return the decoded text if the blob is valid Base64 for readable text."""
    try:
        decoded = base64.b64decode(blob + "=" * (-len(blob) % 4), validate=True)
        text = decoded.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    # Mostly printable characters means it was real text, not random bytes.
    printable = sum(ch.isprintable() or ch.isspace() for ch in text)
    return text if text and printable / len(text) > 0.9 else None


def _encoded_findings(text: str) -> list[Finding]:
    findings = []
    for blob in BASE64_BLOB.findall(text):
        hidden = _decode_base64(blob)
        if not hidden:
            continue
        inner = injection_rules.scan_text(hidden) + _rule_findings(hidden)
        for finding in inner:
            findings.append(
                Finding(SCANNER_NAME, f"base64_hidden:{finding.rule}", hidden[:200])
            )
    return findings


def scan_text(text: str) -> list[Finding]:
    """Return Findings for jailbreak framings and for attacks hidden in Base64."""
    return _rule_findings(text) + _encoded_findings(text)
