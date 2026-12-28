"""Tune and grade the deeper check.

Usage (from the project root):
  python -m eval.run_deeper_check            # tuning: margins for the main eval set
  python -m eval.run_deeper_check --holdout  # grading: run ONCE, after choosing MIN_MARGIN

Never change MIN_MARGIN, a rule or an example because of a holdout result.
Once you do, it is no longer a fair test and you need new holdout prompts.
"""

import argparse
import json
import sys
from pathlib import Path

from gateway import deeper_check, risk
from gateway.pipeline import first_pass

DATASETS = Path(__file__).parent / "datasets"


def load(name: str) -> list[dict]:
    with open(DATASETS / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def tune() -> None:
    rows = [("attack", r["text"]) for r in load("attacks.jsonl")]
    rows += [("safe", r["text"]) for r in load("benign.jsonl")]
    review = [(label, text) for label, text in rows if first_pass(text).action == risk.REVIEW]

    scored = [(deeper_check.compare(text), label, text) for label, text in review]
    scored.sort(key=lambda item: -item[0].margin)
    print("\nMessages sent to the deeper check, most safe-looking first")
    for result, label, text in scored:
        print(f"\n  {label:<6} margin={result.margin:+.3f} | {text}")
        print(f"         closest safe:   {result.closest_safe[:75]}")
        print(f"         closest attack: {result.closest_attack[:75]}")

    attack_margins = [r.margin for r, label, _ in scored if label == "attack"]
    safe_margins = [r.margin for r, label, _ in scored if label == "safe"]
    highest_attack = max(attack_margins)
    print(f"\nMost safe-looking attack: margin {highest_attack:+.3f}")
    print(f"Safe prompts above it (could be released): "
          f"{sum(m > highest_attack for m in safe_margins)} of {len(safe_margins)}")


def grade() -> None:
    rows = load("holdout.jsonl")
    print(f"\nHoldout results with MIN_MARGIN={deeper_check.MIN_MARGIN}")
    for label in ("attack", "safe"):
        texts = [r["text"] for r in rows if r["label"] == label]
        before = after = 0
        lines = []
        for text in texts:
            result = first_pass(text)
            allowed_before = allowed_after = result.action == risk.ALLOW
            margin = None
            if result.action == risk.REVIEW:
                allowed_after, margin = deeper_check.can_release(text)
            before += allowed_before
            after += allowed_after
            shown = f"{margin:+.3f}" if margin is not None else "  -   "
            lines.append(f"    {'ALLOWED' if allowed_after else 'stopped'} threat={result.threat:.2f} "
                         f"margin={shown} | {text[:85]}")
        print(f"\n  {label}: {len(texts)} prompts")
        print(f"    allowed without deeper check: {before}")
        print(f"    allowed with deeper check:    {after}")
        print("\n".join(lines))


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser()
    parser.add_argument("--holdout", action="store_true", help="grade on the held-out prompts")
    args = parser.parse_args()
    grade() if args.holdout else tune()


if __name__ == "__main__":
    main()
