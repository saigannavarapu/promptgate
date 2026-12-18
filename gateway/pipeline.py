"""Runs every input scanner over the user's messages.

Adding a new detector means adding it to INPUT_SCANNERS. Nothing else changes.
"""

from gateway.scanners import injection_rules, jailbreak
from gateway.scanners.base import Finding

INPUT_SCANNERS = [
    injection_rules.scan_text,
    jailbreak.scan_text,
]


def scan_user_messages(messages: list[dict]) -> list[Finding]:
    """Scan only user messages; the developer's system prompt is trusted."""
    findings = []
    for message in messages:
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if not isinstance(content, str):
            continue
        for scan in INPUT_SCANNERS:
            findings.extend(scan(content))
    return findings
