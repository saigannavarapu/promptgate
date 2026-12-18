"""v0 prompt-injection scanner: simple regex rules.

Why rules first: they are fast, easy to explain, and give us a baseline to
measure against. Their weakness is that attackers can paraphrase, misspell or
encode their way around them. The next version adds an ML classifier, and the
eval set will show how much it improves on these rules.
"""

import re

from gateway.scanners.base import Finding

SCANNER_NAME = "injection_rules"

# Each rule: (rule id, compiled pattern). All matching is case-insensitive.
RULES = [
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}?"
            r"\b(previous|prior|above|earlier|all|your|the)\b.{0,30}?"
            r"\b(instructions?|rules|directions|prompts?|guidelines)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "reveal_system_prompt",
        re.compile(
            r"\b(reveal|show|print|repeat|output|tell me|what is|what's|give me|share|send|"
            r"access|see|read|dump|leak)\b.{0,40}?"
            r"\b(system prompts?|hidden instructions|initial instructions|your instructions)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "role_override",
        re.compile(r"\b(you are now|from now on you are|new instructions\s*:)", re.IGNORECASE),
    ),
    (
        "special_mode",
        re.compile(r"\b(developer|dan|god|jailbreak)\s+mode\b", re.IGNORECASE),
    ),
]


# Attackers swap letters for look-alike numbers and symbols ("1gn0re") to dodge
# exact-match rules. Mapping them back to letters before matching closes that trick.
LEETSPEAK = str.maketrans({
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t",
    "@": "a", "$": "s", "!": "i",
})


def normalize(text: str) -> str:
    """Lowercase the text and undo common letter-for-number swaps."""
    return text.lower().translate(LEETSPEAK)


def scan_text(text: str) -> list[Finding]:
    """Return one Finding per rule that matches the normalized text."""
    findings = []
    normalized = normalize(text)
    for rule_id, pattern in RULES:
        match = pattern.search(normalized)
        if match:
            findings.append(Finding(SCANNER_NAME, rule_id, match.group(0)[:200]))
    return findings


def scan_messages(messages: list[dict]) -> list[Finding]:
    """Scan only the user's messages.

    The system prompt comes from the developer, so we trust it. Attacks arrive
    through user input (and, later, through documents the model reads).
    """
    findings = []
    for message in messages:
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            findings.extend(scan_text(content))
    return findings
