"""Runs every input layer over the user's messages and scores the threat.

    size limit -> classifier -> judge -> decision, with rule matches logged

The fast classifier goes first, so an obvious attack never waits for the judge.
Base64 is decoded and leetspeak undone before either of them looks.
"""

import hashlib
import os
import threading
from collections import OrderedDict

from gateway import deeper_check, judge, risk
from gateway.scanners import classifier, injection_rules, jailbreak
from gateway.scanners.base import Finding
from gateway.text import count_sentences, decoded_base64, pieces

INPUT_SCANNERS = [
    injection_rules.scan_text,
    jailbreak.scan_text,
]


# A limit leaves fewer places to hide an attack and caps how long checking takes.
MAX_CHARS = int(os.getenv("PROMPTGATE_MAX_CHARS", "600"))
MAX_SENTENCES = int(os.getenv("PROMPTGATE_MAX_SENTENCES", "5"))

# Chat apps resend the whole conversation every turn. Remembering which messages
# passed means only new ones are checked. Keys are hashes, so no text is kept.
REMEMBER = 1000
_passed: OrderedDict[str, risk.Assessment] = OrderedDict()
_passed_lock = threading.Lock()


class MessageTooLong(ValueError):
    """Over the limit. This is not treated as an attack."""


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


def check_length(text: str) -> None:
    # The second test stops tiny fragments ("a b c.d e f.g h i") from being used
    # to make the judge run dozens of times.
    if (len(text) > MAX_CHARS or count_sentences(text) > MAX_SENTENCES
            or len(pieces(text)) > 2 * MAX_SENTENCES + 1):
        raise MessageTooLong


def rules_count() -> bool:
    """Rules only log, unless strict mode is on or there is no judge to rely on."""
    return os.getenv("PROMPTGATE_STRICT", "off").lower() == "on" or not judge.enabled()


def first_pass(text: str) -> risk.Assessment:
    """Rules plus classifier, before the judge."""
    classifier_score = 0.0
    if classifier.enabled():
        classifier_score = max(classifier.score_text(t) for t in [text, *decoded_base64(text)])
    return risk.assess(scan_rules(text), classifier_score, rules_count=rules_count())


def assess_text(text: str) -> risk.Assessment:
    result = first_pass(text)
    # Only when no rule matched either: two warnings are never released.
    if result.action == risk.REVIEW and not result.findings and deeper_check.enabled():
        released, result.margin = deeper_check.can_release(text)
        if released:
            result.action = risk.ALLOW
    if result.action == risk.ALLOW and judge.enabled():
        result.judge_score = judge.score_text(text)
        if risk.assess([], 0.0, result.judge_score).action != risk.ALLOW:
            return risk.assess(result.findings, result.classifier_score,
                               result.judge_score, rules_count())
    return result


def assess_once(text: str) -> risk.Assessment:
    """Like assess_text, but a message that already passed isn't checked again."""
    key = hashlib.sha256(text.encode()).hexdigest()
    with _passed_lock:
        if key in _passed:
            _passed.move_to_end(key)
            return _passed[key]
    result = assess_text(text)
    if result.action == risk.ALLOW:
        # Drop the excerpts, which contain message text.
        result.findings = [Finding(f.scanner, f.rule, "") for f in result.findings]
        with _passed_lock:
            _passed[key] = result
            if len(_passed) > REMEMBER:
                _passed.popitem(last=False)
    return result


def assess_messages(messages: list[dict]) -> risk.Assessment:
    """Assess each user message; the worst decision wins, then the highest threat."""
    texts = user_texts(messages)
    for text in texts:
        check_length(text)
    assessments = [assess_once(text) for text in texts]
    return max(assessments, key=lambda a: (risk.SEVERITY[a.action], a.threat),
               default=risk.assess([], 0.0))
