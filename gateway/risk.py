"""Turns scanner results into one threat score and a decision.

    threat = 1 - (1 - rules) * (1 - classifier) * (1 - judge)

Any layer can raise the score; none can cancel another's warning.
The classifier and judge are capped, so one of them alone means "review" and
agreement means "block". The gateway stops both.

Normally the rules don't count toward the score. In testing, every attack they
caught was also caught by the classifier or judge, while they often flagged
harmless messages. Their matches are still logged. They count again in strict
mode, or when the judge is off.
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
JUDGE_CAP = 0.75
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
    judge_score: float | None = None  # None means the judge didn't need to run


def rule_weight(rule: str) -> float:
    if rule.startswith("base64_hidden:"):
        return HIDDEN_IN_BASE64_WEIGHT
    return RULE_WEIGHTS.get(rule, DEFAULT_RULE_WEIGHT)


def assess(findings: list[Finding], classifier_score: float,
           judge_score: float | None = None, rules_count: bool = True) -> Assessment:
    # Use the strongest rule, not the sum: rules often match the same words.
    rule_score = max((rule_weight(f.rule) for f in findings), default=0.0)
    threat = 1 - ((1 - (rule_score if rules_count else 0.0))
                  * (1 - CLASSIFIER_CAP * classifier_score)
                  * (1 - JUDGE_CAP * (judge_score or 0.0)))
    if threat >= BLOCK_AT:
        action = BLOCK
    elif threat >= REVIEW_AT:
        action = REVIEW
    else:
        action = ALLOW
    return Assessment(threat, action, rule_score, classifier_score, findings, judge_score=judge_score)
