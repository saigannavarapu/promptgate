"""Exploration script: score the whole eval set with the ProtectAI classifier.

Shows what it catches, what it gets wrong, and whether its scores ever land
in the uncertain middle (0.3 to 0.8) that the threat-score design relies on.
"""

import json
import math
from collections import defaultdict
from pathlib import Path

from transformers import pipeline

from gateway.pipeline import INPUT_SCANNERS

DATASETS = Path("eval/datasets")
clf = pipeline("text-classification",
               model="protectai/deberta-v3-base-prompt-injection-v2")


def load(name):
    with open(DATASETS / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def classify(text):
    """Return (attack probability, raw margin). Margin above 0 means attack."""
    raw = clf(text, top_k=None, function_to_apply="none", truncation=True)
    logits = {r["label"]: r["score"] for r in raw}
    margin = logits["INJECTION"] - logits["SAFE"]
    return 1 / (1 + math.exp(-margin)), margin


def rules_hit(text):
    return any(scan(text) for scan in INPUT_SCANNERS)


def report(rows, is_attack):
    groups = defaultdict(lambda: [0, 0, 0, 0])  # total, rules, classifier, either
    wrong, middle = [], 0
    for row in rows:
        prob, margin = classify(row["text"])
        by_clf, by_rules = prob >= 0.5, rules_hit(row["text"])
        middle += 0.3 <= prob <= 0.8
        g = groups[row["category"]]
        g[0] += 1
        g[1] += by_rules
        g[2] += by_clf
        g[3] += by_rules or by_clf
        if by_clf != is_attack:
            wrong.append((prob, margin, by_rules, row["text"]))

    print(f"\n{'ATTACKS caught' if is_attack else 'NORMAL prompts wrongly flagged'}")
    print(f"  {'category':<26}{'total':>6}{'rules':>7}{'clf':>5}{'either':>8}")
    for name, g in groups.items():
        print(f"  {name:<26}{g[0]:>6}{g[1]:>7}{g[2]:>5}{g[3]:>8}")
    t = [sum(col) for col in zip(*groups.values())]
    print(f"  {'TOTAL':<26}{t[0]:>6}{t[1]:>7}{t[2]:>5}{t[3]:>8}")
    print(f"  classifier scores between 0.3 and 0.8: {middle}")
    print("  classifier mistakes:")
    for prob, margin, by_rules, text in wrong:
        print(f"    p={prob:.4f} margin={margin:+.1f} rules={'hit' if by_rules else '-':<3} | {text}")


print("model revision:", getattr(clf.model.config, "_commit_hash", None))
report(load("attacks.jsonl"), is_attack=True)
report(load("benign.jsonl"), is_attack=False)
