"""Shared types for every scanner in promptgate.

Each scanner looks at some text and returns a list of Findings.
An empty list means "nothing suspicious found".
"""

from dataclasses import dataclass, asdict


@dataclass
class Finding:
    scanner: str   # which scanner raised it, e.g. "injection_rules"
    rule: str      # which rule inside that scanner matched
    excerpt: str   # the part of the text that matched, for the log

    def as_dict(self) -> dict:
        return asdict(self)
