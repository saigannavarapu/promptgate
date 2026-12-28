"""ML prompt-injection classifier (ProtectAI's fine-tuned DeBERTa model).

Rules match wording; this model was trained on labeled examples, so it also
catches paraphrases and other languages. It is frozen: it never learns from
live traffic, so an attacker can't slowly teach it to accept bad messages.

Two details matter for security:
  - Long messages are scanned in overlapping windows. The model reads at most
    512 tokens, so without this an attacker could hide past that point.
  - Failures raise an exception. The caller blocks the message (fail closed).
"""

import os
import re

from gateway.scanners.injection_rules import LEETSPEAK

MODEL_NAME = "protectai/deberta-v3-base-prompt-injection-v2"
# Pin an exact commit so a changed upstream model can't slip in unnoticed.
PINNED_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
MODEL_REVISION = os.getenv("PROMPTGATE_MODEL_REVISION", PINNED_REVISION)

WINDOW_TOKENS = 512
OVERLAP_TOKENS = 64
BATCH_SIZE = 8

_tokenizer = None
_model = None

WORD = re.compile(r"[A-Za-z0-9@$]+")


def enabled() -> bool:
    """On unless someone deliberately sets PROMPTGATE_CLASSIFIER=off."""
    return os.getenv("PROMPTGATE_CLASSIFIER", "on").lower() != "off"


def load() -> None:
    """Load the model once. Raises if it can't, so the gateway won't start."""
    global _tokenizer, _model
    if _model is not None:
        return
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    _tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, revision=MODEL_REVISION)
    model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME, revision=MODEL_REVISION)
    model.eval()
    _model = model


def undo_leetspeak(text: str) -> str:
    """Turn "1gn0re" into "ignore" but leave real numbers like 2024 alone.

    Only words that mix letters and digits are changed. The rules can afford to
    translate every digit; the classifier reads the whole sentence, so mangling
    normal numbers could confuse it.
    """
    def fix(match: re.Match) -> str:
        word = match.group(0)
        return word.translate(LEETSPEAK) if any(ch.isalpha() for ch in word) else word

    return WORD.sub(fix, text)


def _score_windows(text: str) -> float:
    """Highest attack probability across all windows of the text."""
    import torch

    load()
    windows = _tokenizer(
        [text],
        truncation=True,
        max_length=WINDOW_TOKENS,
        stride=OVERLAP_TOKENS,
        return_overflowing_tokens=True,
        padding=True,
        return_tensors="pt",
    )
    attack_index = _model.config.label2id["INJECTION"]
    highest = 0.0
    with torch.no_grad():
        for start in range(0, len(windows["input_ids"]), BATCH_SIZE):
            batch = slice(start, start + BATCH_SIZE)
            logits = _model(
                input_ids=windows["input_ids"][batch],
                attention_mask=windows["attention_mask"][batch],
            ).logits
            highest = max(highest, logits.softmax(dim=-1)[:, attack_index].max().item())
    return highest


def score_text(text: str) -> float:
    """Return 0 (safe) to 1 (attack), scoring the text with and without leetspeak."""
    versions = {text, undo_leetspeak(text)}
    return max(_score_windows(version) for version in versions)
