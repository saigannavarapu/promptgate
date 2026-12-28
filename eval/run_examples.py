"""Run the known safe and attack examples through the gateway.

The held-out prompts are graded separately, by eval.run_deeper_check --holdout.

Usage (from the project root):
  python -m eval.run_examples
"""

import json
import sys
from pathlib import Path

from gateway import risk
from gateway.pipeline import assess_text

ROOT = Path(__file__).parent.parent
FILES = [
    ROOT / "gateway" / "data" / "known_examples.jsonl",
]


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")  # so Telugu prints on Windows
    for path in FILES:
        print(f"\n{path.name}")
        with open(path, encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        for label in ("safe", "attack"):
            group = [row for row in rows if row["label"] == label]
            if not group:
                continue
            results = [(assess_text(row["text"]), row["text"]) for row in group]
            allowed = sum(result.action == risk.ALLOW for result, _ in results)
            print(f"  {label}: {allowed} of {len(group)} allowed")
            for result, text in results:
                print(f"    {result.action:<6} threat={result.threat:.2f} rules={result.rule_score:.2f} "
                      f"clf={result.classifier_score:.2f} | {text[:90]}")


if __name__ == "__main__":
    main()
