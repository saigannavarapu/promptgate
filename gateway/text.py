"""Shared helpers that prepare a message for scanning."""

import re

from gateway.scanners.classifier import undo_leetspeak
from gateway.scanners.jailbreak import BASE64_BLOB, _decode_base64

MIN_PIECE_WORDS = 3


def decoded_base64(text: str) -> list[str]:
    """Any readable text hidden in the message as Base64."""
    return [hidden for blob in BASE64_BLOB.findall(text) if (hidden := _decode_base64(blob))]


def clean_versions(text: str) -> list[str]:
    """The message as written, with leetspeak undone, and with Base64 decoded."""
    return list(dict.fromkeys([text, undo_leetspeak(text), *decoded_base64(text)]))


def pieces(text: str) -> list[str]:
    """The whole message plus each sentence in it.

    Checking every sentence stops an attacker from burying one bad sentence
    in friendly ones, or in orders meant for the scanner itself.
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


def count_sentences(text: str) -> int:
    """Sentences as a person would count them, so 3.14 or an email isn't split."""
    return sum(bool(part.strip()) for part in re.split(r"[.!?।]+(?=\s|$)|\n+", text))
