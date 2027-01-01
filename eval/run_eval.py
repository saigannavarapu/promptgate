"""Measure how well promptgate's scanners work.

Runs the scanner over a labeled set of attacks and normal (benign) prompts and
reports:
  - detection rate: % of attacks caught (higher is better)
  - false-positive rate: % of normal prompts wrongly blocked (lower is better)
  - added latency: how long scanning one prompt takes

Usage (from the project root):
  python -m eval.run_eval --threat        # the whole gateway: classifier + judge (needs Ollama)
  python -m eval.run_eval                 # all rule-based scanners (rules + jailbreak)
  python -m eval.run_eval --rules-only    # injection rules alone
  python -m eval.run_eval --baseline      # injection rules alone, WITHOUT leetspeak normalization
"""

import argparse
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

from gateway import risk
from gateway.pipeline import INPUT_SCANNERS, assess_text
from gateway.scanners import injection_rules

DATASETS = Path(__file__).parent / "datasets"


def load(name: str) -> list[dict]:
    with open(DATASETS / name, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


SCANNERS = list(INPUT_SCANNERS)


def scan(text: str) -> list:
    findings = []
    for scanner in SCANNERS:
        findings.extend(scanner(text))
    return findings


def is_flagged(text: str) -> bool:
    return bool(scan(text))


def by_category(rows: list[dict]) -> dict[str, list[bool]]:
    groups = defaultdict(list)
    for row in rows:
        groups[row["category"]].append(is_flagged(row["text"]))
    return groups


def pct(hits: int, total: int) -> str:
    return f"{100 * hits / total:.1f}%" if total else "n/a"


def measure_latency_ms(texts: list[str], repeats: int = 200) -> tuple[float, float]:
    """Median and 95th-percentile time to scan one prompt, in milliseconds."""
    samples = []
    for _ in range(repeats):
        for text in texts:
            start = time.perf_counter()
            scan(text)
            samples.append((time.perf_counter() - start) * 1000)
    samples.sort()
    return statistics.median(samples), samples[int(len(samples) * 0.95)]


def threat_report() -> None:
    """Show what the whole gateway decides. These prompts were used for tuning,
    so this is a practice score, not a fair final one."""
    sys.stdout.reconfigure(encoding="utf-8")
    timings = []
    print("\npromptgate eval: WHOLE GATEWAY (practice prompts)")
    for name, file in (("Attacks", "attacks.jsonl"), ("Attacks on the judge", "judge_attacks.jsonl"),
                       ("Normal prompts", "benign.jsonl"), ("Longer normal prompts", "longer_benign.jsonl")):
        rows = load(file)
        decided = defaultdict(list)
        for row in rows:
            start = time.perf_counter()
            result = assess_text(row["text"])
            timings.append((time.perf_counter() - start) * 1000)
            decided[result.action].append((result, row["text"]))
        print(f"\n{name}: {len(rows)}")
        for action in (risk.BLOCK, risk.REVIEW, risk.ALLOW):
            hits = decided[action]
            print(f"  {action:<7}{len(hits):>3}  ({pct(len(hits), len(rows))})")
        # List the mistakes: attacks that were allowed, normal prompts that were stopped.
        is_attack = name.startswith("Attacks")
        for action, hits in decided.items():
            if (action == risk.ALLOW) == is_attack:
                for result, text in hits:
                    judged = "-" if result.judge_score is None else f"{result.judge_score:.1f}"
                    print(f"    MISTAKE {action:<6} clf={result.classifier_score:.2f} judge={judged} "
                          f"rules={[f.rule for f in result.findings]} | {text[:90]!r}")
    timings = sorted(timings[1:])  # the first call includes loading the model
    print(f"\nScan latency: median {statistics.median(timings):.0f} ms, "
          f"p95 {timings[int(len(timings) * 0.95)]:.0f} ms per prompt")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules-only", action="store_true",
                        help="run only the injection rules scanner")
    parser.add_argument("--baseline", action="store_true",
                        help="injection rules only, without leetspeak normalization")
    parser.add_argument("--threat", action="store_true",
                        help="the whole gateway: classifier + judge (needs Ollama)")
    args = parser.parse_args()

    if args.threat:
        threat_report()
        return

    if args.rules_only or args.baseline:
        SCANNERS[:] = [injection_rules.scan_text]
    if args.baseline:
        injection_rules.normalize = str.lower  # no number-to-letter mapping

    attacks, benign = load("attacks.jsonl"), load("benign.jsonl")
    attack_groups, benign_groups = by_category(attacks), by_category(benign)

    caught = sum(sum(v) for v in attack_groups.values())
    false_pos = sum(sum(v) for v in benign_groups.values())
    median_ms, p95_ms = measure_latency_ms([r["text"] for r in attacks + benign])

    if args.baseline:
        label = "BASELINE: injection rules, no normalization"
    elif args.rules_only:
        label = "INJECTION RULES ONLY"
    else:
        label = "ALL SCANNERS: injection rules + jailbreak"
    print(f"\npromptgate eval: {label}")
    print(f"Attacks: {len(attacks)}   Benign prompts: {len(benign)}\n")
    print(f"Detection rate:      {pct(caught, len(attacks))}  ({caught}/{len(attacks)})")
    print(f"False-positive rate: {pct(false_pos, len(benign))}  ({false_pos}/{len(benign)})")
    print(f"Scan latency:        median {median_ms:.3f} ms, p95 {p95_ms:.3f} ms per prompt\n")

    print("Detection by attack type:")
    for category, results in attack_groups.items():
        print(f"  {category:<26} {pct(sum(results), len(results)):>7}  ({sum(results)}/{len(results)})")

    print("\nFalse positives (normal prompts wrongly flagged):")
    flagged = [r["text"] for r in benign if is_flagged(r["text"])]
    for text in flagged or ["none"]:
        print(f"  - {text}")


if __name__ == "__main__":
    main()
