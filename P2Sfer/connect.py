"""Step 1: Happy-Eyeballs staggered parallel TCP candidate racer (zero socket leaks)."""

from __future__ import annotations

from .wan import (
    LABEL,
    PER_TRY_TIMEOUT,
    PRIORITY,
    STAGGER,
    Candidate,
    race_connect,
)

__all__ = [
    "Candidate",
    "LABEL",
    "PER_TRY_TIMEOUT",
    "PRIORITY",
    "STAGGER",
    "race_connect",
]