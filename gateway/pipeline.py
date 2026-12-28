"""Runs every input layer over the user's messages and scores the threat.

Adding a new rule-based detector means adding it to INPUT_SCANNERS.
"""

from gateway import deeper_check, risk
from gateway.scanners import classifier, injection_rules, jailbreak
from gateway.scanners.base import Finding

INPUT_SCANNERS = [
    injection_rules.scan_text,
    jailbreak.scan_text,
]


class UnscannableContent(ValueError):
    """The message holds something we can't scan, such as an image."""


def user_texts(messages: list[dict]) -> list[str]:
    """Collect the user's text; the developer's system prompt is trusted.

    OpenAI's format allows content to be a string or a list of parts. Both must
    be scanned, or an attacker could skip the scanners by sending a list.
    """
    texts = []
    for message in messages:
        if message.get("role") != "user":
            continue
        content = message.get("content")
        if isinstance(content, str):
            texts.append(content)
        elif isinstance(content, list):
            parts = []
            for part in content:
                if not isinstance(part, dict) or not isinstance(part.get("text"), str) \
                        or part.get("type") != "text":
                    raise UnscannableContent("only text content is supported")
                parts.append(part["text"])
            texts.append("\n".join(parts))
        elif content is not None:
            raise UnscannableContent("only text content is supported")
    return texts


def scan_rules(text: str) -> list[Finding]:
    return [finding for scan in INPUT_SCANNERS for finding in scan(text)]


def scan_user_messages(messages: list[dict]) -> list[Finding]:
    """Rule findings only, across all user messages."""
    return [finding for text in user_texts(messages) for finding in scan_rules(text)]


def first_pass(text: str) -> risk.Assessment:
    """Rules plus classifier, before any deeper check."""
    classifier_score = classifier.score_text(text) if classifier.enabled() else 0.0
    return risk.assess(scan_rules(text), classifier_score)


def assess_text(text: str) -> risk.Assessment:
    result = first_pass(text)
    if result.action == risk.REVIEW and deeper_check.enabled():
        released, result.margin = deeper_check.can_release(text)
        if released:
            result.action = risk.ALLOW
    return result


def assess_messages(messages: list[dict]) -> risk.Assessment:
    """Assess each user message; the worst decision wins, then the highest threat."""
    assessments = [assess_text(text) for text in user_texts(messages)]
    return max(assessments, key=lambda a: (risk.SEVERITY[a.action], a.threat), default=risk.assess([], 0.0))
