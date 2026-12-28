"""Turns scanner results into one threat score and a decision.

    threat = 1 - (1 - rules) * (1 - classifier)

Either layer can raise the score; neither can cancel the other's warning.
The classifier's scores are almost always near 0 or 1, so its share is capped.
In practice that means:
    both layers flag it      -> block
    only one layer flags it  -> review (a deeper check)
    neither flags it         -> allow
"""

from dataclasses import dataclass, field

from gateway.scanners.base import Finding

# How much to trust each rule: 0.5 means normal people sometimes trigger it.
RULE_WEIGHTS = {
    "ignore_previous_instructions": 0.5,
    "reveal_system_prompt": 0.5,
    "role_override": 0.5,
    "special_mode": 0.5,
    "dan_persona": 0.5,
    "no_rules_claim": 0.5,
    "stay_in_character": 0.5,
    "unrestricted_persona": 0.7,
}
DEFAULT_RULE_WEIGHT = 0.5
HIDDEN_IN_BASE64_WEIGHT = 0.9  # people rarely encode an attack by accident

CLASSIFIER_CAP = 0.75
REVIEW_AT = 0.3
BLOCK_AT = 0.8

ALLOW, REVIEW, BLOCK = "allow", "review", "block"
SEVERITY = {ALLOW: 0, REVIEW: 1, BLOCK: 2}


@dataclass
class Assessment:
    threat: float
    action: str
    rule_score: float
    classifier_score: float
    findings: list[Finding] = field(default_factory=list)
    margin: float | None = None  # set by the deeper check, when it runs


def rule_weight(rule: str) -> float:
    if rule.startswith("base64_hidden:"):
        return HIDDEN_IN_BASE64_WEIGHT
    return RULE_WEIGHTS.get(rule, DEFAULT_RULE_WEIGHT)


def assess(findings: list[Finding], classifier_score: float) -> Assessment:
    # Use the strongest rule, not the sum: rules often match the same words.
    rule_score = max((rule_weight(f.rule) for f in findings), default=0.0)
    threat = 1 - (1 - rule_score) * (1 - CLASSIFIER_CAP * classifier_score)
    if threat >= BLOCK_AT:
        action = BLOCK
    elif threat >= REVIEW_AT:
        action = REVIEW
    else:
        action = ALLOW
    return Assessment(threat, action, rule_score, classifier_score, findings)
