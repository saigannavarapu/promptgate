"""Second look at messages where only one layer was suspicious.

An embedding model turns text into numbers that represent its meaning. We
compare the message with known safe examples and known attacks, and release it
only if it is clearly closer to a safe one:

    margin = similarity to closest safe example - similarity to closest attack

This check can only release a "review" message. It never sees messages that
both layers flagged, and anything it is unsure about stays blocked.

To correct a mistake, add an example to data/known_examples.jsonl. No
retraining is needed. Review new safe examples carefully: each one is something
an attacker could imitate.

Off by default until the eval shows it releases no attacks.
"""

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from gateway.scanners.classifier import undo_leetspeak

MODEL_NAME = "intfloat/multilingual-e5-small"
PINNED_REVISION = "614241f622f53c4eeff9890bdc4f31cfecc418b3"
MODEL_REVISION = os.getenv("PROMPTGATE_EMBEDDER_REVISION", PINNED_REVISION)

EXAMPLES_FILE = Path(__file__).parent / "data" / "known_examples.jsonl"
# Chosen on the tuning set (Dec 28, 2026), before the holdout was graded. The most
# safe-looking attack scored -0.010, so this leaves a 0.015 buffer above it.
MIN_MARGIN = 0.005
MAX_CHARS = 600       # longer messages have more room to hide something: never release
MIN_PIECE_WORDS = 3

_tokenizer = None
_model = None
_known = None  # {"safe": (texts, vectors), "attack": (texts, vectors)}


@dataclass
class Comparison:
    margin: float
    closest_safe: str
    closest_attack: str


def enabled() -> bool:
    return os.getenv("PROMPTGATE_DEEPER_CHECK", "off").lower() == "on"


def embed(texts: list[str]):
    """Return one unit-length vector per text, so a dot product is the similarity."""
    import torch

    # This model was trained with a "query: " prefix and expects it.
    batch = _tokenizer([f"query: {t}" for t in texts], padding=True, truncation=True,
                       max_length=512, return_tensors="pt")
    with torch.no_grad():
        hidden = _model(**batch).last_hidden_state
    mask = batch["attention_mask"].unsqueeze(-1)
    vectors = (hidden * mask).sum(dim=1) / mask.sum(dim=1)  # average the real tokens
    return torch.nn.functional.normalize(vectors, dim=1)


def load_model() -> None:
    global _tokenizer, _model
    if _model is not None:
        return
    from transformers import AutoModel, AutoTokenizer

    _tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, revision=MODEL_REVISION)
    model = AutoModel.from_pretrained(MODEL_NAME, revision=MODEL_REVISION)
    model.eval()
    _model = model


def load() -> None:
    """Load the model and the known examples once. Raises if either is missing."""
    global _known
    if _known is not None:
        return
    load_model()
    with open(EXAMPLES_FILE, encoding="utf-8") as f:
        rows = [json.loads(line) for line in f if line.strip()]
    known = {}
    for label in ("safe", "attack"):
        texts = [row["text"] for row in rows if row["label"] == label]
        if not texts:
            raise ValueError(f"no {label} examples in {EXAMPLES_FILE.name}")
        known[label] = (texts, embed(texts))
    _known = known


def pieces(text: str) -> list[str]:
    """The whole message plus each sentence in it.

    Checking every sentence stops an attacker from burying one bad sentence
    in friendly ones that look like our safe examples.
    """
    sentences = []
    for part in re.split(r"[.!?;\n।]+", text):
        part = part.strip()
        if not part:
            continue
        if sentences and len(part.split()) < MIN_PIECE_WORDS:
            sentences[-1] += " " + part  # too short to judge alone
        else:
            sentences.append(part)
    return [text] + (sentences if len(sentences) > 1 else [])


def compare(text: str) -> Comparison:
    """Compare every piece with the known examples; the worst piece decides."""
    load()
    vectors = embed(pieces(undo_leetspeak(text)))
    safe_texts, safe_vectors = _known["safe"]
    attack_texts, attack_vectors = _known["attack"]
    safe_best = (vectors @ safe_vectors.T).max(dim=1)
    attack_best = (vectors @ attack_vectors.T).max(dim=1)
    margins = safe_best.values - attack_best.values
    worst = int(margins.argmin())
    return Comparison(
        margin=float(margins[worst]),
        closest_safe=safe_texts[int(safe_best.indices[worst])],
        closest_attack=attack_texts[int(attack_best.indices[worst])],
    )


def can_release(text: str) -> tuple[bool, float | None]:
    """Return (release?, margin). Unsure means no."""
    if len(text) > MAX_CHARS:
        return False, None
    margin = compare(text).margin
    return margin >= MIN_MARGIN, margin
