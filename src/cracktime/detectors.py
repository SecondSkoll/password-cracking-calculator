"""Pattern detectors for password decomposition.

Each detector returns a list of :class:`Match` objects spanning non-overlapping
candidate interpretations of substrings of the password. The decomposition DP
in :mod:`cracktime.entropy` then selects the cover with the minimum total
guess count (attacker-oriented: the weakest known interpretation wins).

Guess counts are heuristic, zxcvbn-inspired approximations — order-of-magnitude
only, not precise. See METHODOLOGY.md.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from importlib.resources import files
from typing import Dict, List, Optional, Tuple


@dataclass(frozen=True)
class Match:
    """A single candidate interpretation of a password substring."""

    span_start: int
    span_end: int  # exclusive
    kind: str  # common-password | dictionary | keyboard | sequence | repeat | date | bruteforce
    base_guesses: int
    extra: Dict[str, object] = field(default_factory=dict)


# Leetspeak normalization table. Maps substitution characters back to their
# most likely letter. Order matters when several substitutions exist; here we
# normalize per-character so a single map suffices.
LEET_MAP: Dict[str, str] = {
    "@": "a",
    "4": "a",
    "8": "b",
    "(": "c",
    "{": "c",
    "[": "c",
    "3": "e",
    "9": "g",
    "1": "i",
    "!": "i",
    "|": "i",
    "0": "o",
    "$": "s",
    "5": "s",
    "7": "t",
    "2": "z",
}


def _load_wordlist() -> List[str]:
    """Load the bundled common-password list via importlib.resources."""
    data_path = files("cracktime").joinpath("data/common_passwords.txt")
    words: List[str] = []
    with data_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            word = line.strip()
            if word:
                words.append(word)
    return words


def _leet_normalize(text: str) -> Tuple[str, int, int]:
    """Normalize leetspeak and case; return (normalized, leet_count, upper_count)."""
    out_chars: List[str] = []
    leet_count = 0
    upper_count = 0
    for ch in text:
        if ch in LEET_MAP:
            out_chars.append(LEET_MAP[ch])
            leet_count += 1
        elif ch.isupper():
            out_chars.append(ch.lower())
            upper_count += 1
        else:
            out_chars.append(ch)
    return "".join(out_chars), leet_count, upper_count


class CommonPasswordDetector:
    """Matches exact (case-insensitive) common-password substrings."""

    name = "common-password"

    def __init__(self) -> None:
        self._words = _load_wordlist()
        self._rank: Dict[str, int] = {}
        for index, word in enumerate(self._words):
            key = word.lower()
            if key not in self._rank:
                self._rank[key] = index + 1
        self.list_size = len(self._words)

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        lower = password.lower()
        length = len(password)
        for start in range(length):
            for end in range(start + 1, length + 1):
                candidate = lower[start:end]
                if candidate in self._rank:
                    rank = self._rank[candidate]
                    matches.append(
                        Match(
                            span_start=start,
                            span_end=end,
                            kind=self.name,
                            base_guesses=rank,
                            extra={"word": candidate, "rank": rank},
                        )
                    )
        return matches


class DictionaryDetector:
    """Matches dictionary words, including after leetspeak normalization.

    Guesses = ``rank × variation_mult`` where ``variation_mult`` accounts for
    case toggles and leet-substitution ambiguity at the matched positions
    (each ambiguous position roughly doubles the attacker's search space).
    """

    name = "dictionary"

    def __init__(self) -> None:
        self._words = _load_wordlist()
        self._rank: Dict[str, int] = {}
        for index, word in enumerate(self._words):
            key = word.lower()
            if key not in self._rank:
                self._rank[key] = index + 1

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        length = len(password)
        for start in range(length):
            for end in range(start + 1, length + 1):
                candidate = password[start:end]
                normalized, leet_count, upper_count = _leet_normalize(candidate)
                if normalized in self._rank:
                    rank = self._rank[normalized]
                    # Ambiguity multiplier: 2^(ambiguous positions). A position
                    # is ambiguous if it was either leet-substituted or
                    # uppercased in the original — the attacker must try both
                    # forms when mutating the dictionary word.
                    ambiguous = leet_count + upper_count
                    variation_mult = 2 ** ambiguous if ambiguous > 0 else 1
                    # Skip plain exact-lowercase matches: those are already
                    # covered (identical guess count) by the common-password
                    # detector, which produces the more specific finding.
                    if leet_count == 0 and upper_count == 0:
                        continue
                    matches.append(
                        Match(
                            span_start=start,
                            span_end=end,
                            kind=self.name,
                            base_guesses=rank * variation_mult,
                            extra={
                                "word": normalized,
                                "rank": rank,
                                "leet_count": leet_count,
                                "upper_count": upper_count,
                                "variation_mult": variation_mult,
                            },
                        )
                    )
        return matches


# QWERTY keyboard rows (lowercase + shifted variants).
_KEYBOARD_ROWS = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
]
_KEYBOARD_SHIFTS = [
    "~!@#$%^&*()_+",
    "QWERTYUIOP{}|",
    "ASDFGHJKL:\"",
    "ZXCVBNM<>?",
]


def _build_adjacency() -> Dict[str, List[str]]:
    """Build the keyboard adjacency map.

    Neighbors are horizontal within each QWERTY row (across both the
    lowercase and shifted rows) plus the shifted/unshifted pair of each key.
    **Diagonal** walks (e.g. ``1qaz``) and **mixed-case** walks (e.g.
    ``qWe``) are NOT modeled; only same-row horizontal steps and same-key
    case toggles are recognized. See METHODOLOGY.md for this limitation.
    """
    adj: Dict[str, List[str]] = {}
    rows = _KEYBOARD_ROWS + _KEYBOARD_SHIFTS
    for row in rows:
        for i, ch in enumerate(row):
            neighbors = adj.setdefault(ch, [])
            if i > 0:
                left = row[i - 1]
                if left not in neighbors:
                    neighbors.append(left)
            if i < len(row) - 1:
                right = row[i + 1]
                if right not in neighbors:
                    neighbors.append(right)
    # Cross-link shifted/unshifted pairs of the same physical key.
    for base, shifted in zip(_KEYBOARD_ROWS, _KEYBOARD_SHIFTS):
        for b, s in zip(base, shifted):
            if s not in adj.setdefault(b, []):
                adj[b].append(s)
            if b not in adj.setdefault(s, []):
                adj[s].append(b)
    return adj


class KeyboardDetector:
    """Detects same-row horizontal keyboard walks of length >= 3.

    Only horizontal neighbors within a QWERTY row (lowercase and shifted) and
    same-key case toggles are recognized. Diagonal walks (``1qaz``) and
    mixed-case walks (``qWe``) are not modeled; see METHODOLOGY.md.
    """

    name = "keyboard"
    _adjacency = _build_adjacency()
    # Approximate attacker keyspace: starts × neighbors per step.
    _START_KEYS = 10
    _AVG_NEIGHBORS = 3

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        length = len(password)
        i = 0
        while i < length:
            j = i + 1
            while j < length and password[j] in self._adjacency.get(password[j - 1], []):
                j += 1
            walk_len = j - i
            if walk_len >= 3:
                # Allow a single trailing shifted pair to count? Keep simple:
                # only the contiguous adjacency walk above counts.
                guesses = self._START_KEYS * (self._AVG_NEIGHBORS ** (walk_len - 1)) * walk_len
                matches.append(
                    Match(
                        span_start=i,
                        span_end=j,
                        kind=self.name,
                        base_guesses=guesses,
                        extra={"walk": password[i:j], "length": walk_len},
                    )
                )
                i = j
            else:
                i += 1
        return matches


class SequenceDetector:
    """Detects ascending/descending alphabetical or numeric runs (length >= 3)."""

    name = "sequence"

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        length = len(password)
        i = 0
        while i < length:
            j = i + 1
            direction = 0
            while j < length:
                prev = password[j - 1]
                cur = password[j]
                delta = ord(cur) - ord(prev)
                if delta == 0:
                    break  # handled by RepeatDetector
                if direction == 0:
                    if abs(delta) == 1:
                        direction = delta
                    else:
                        break
                elif delta != direction:
                    break
                j += 1
            run_len = j - i
            if run_len >= 3:
                sample = password[i]
                if sample.isdigit():
                    alphabet = 10
                elif sample.isalpha() and sample.islower():
                    alphabet = 26
                elif sample.isalpha() and sample.isupper():
                    alphabet = 26
                else:
                    alphabet = 95
                # alphabet × length × 2 (direction)
                guesses = alphabet * run_len * 2
                matches.append(
                    Match(
                        span_start=i,
                        span_end=j,
                        kind=self.name,
                        base_guesses=guesses,
                        extra={"run": password[i:j], "length": run_len, "alphabet": alphabet},
                    )
                )
                i = j
            else:
                i += 1
        return matches


class RepeatDetector:
    """Detects runs of the same character (length >= 3)."""

    name = "repeat"

    @staticmethod
    def _char_pool(ch: str) -> int:
        if ch.isdigit():
            return 10
        if ch.isalpha() and ch.islower():
            return 26
        if ch.isalpha() and ch.isupper():
            return 52
        return 95  # printable ASCII fallback

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        length = len(password)
        i = 0
        while i < length:
            j = i + 1
            while j < length and password[j] == password[i]:
                j += 1
            run_len = j - i
            if run_len >= 3:
                pool = self._char_pool(password[i])
                guesses = pool * run_len
                matches.append(
                    Match(
                        span_start=i,
                        span_end=j,
                        kind=self.name,
                        base_guesses=guesses,
                        extra={"char": password[i], "length": run_len, "pool": pool},
                    )
                )
                i = j
            else:
                i += 1
        return matches


# Date regexes: YYYYMMDD, MMDDYYYY, DDMMYYYY, with optional ./- separators.
_DATE_PATTERNS = [
    (re.compile(r"(\d{4})[./-]?(\d{2})[./-]?(\d{2})"), "ymd"),
    (re.compile(r"(\d{2})[./-]?(\d{2})[./-]?(\d{4})"), "mdy_or_dmy"),
]


def _valid_date(year: int, month: int, day: int) -> bool:
    if year < 1900 or year > 2025:
        return False
    if month < 1 or month > 12:
        return False
    if day < 1 or day > 31:
        return False
    return True


class DateDetector:
    """Detects plausible date patterns with year in 1900-2025."""

    name = "date"
    YEAR_MIN = 1900
    YEAR_MAX = 2025
    SEPARATORS = ("", ".", "/", "-")

    def detect(self, password: str) -> List[Match]:
        matches: List[Match] = []
        seen_spans = set()
        for regex, layout in _DATE_PATTERNS:
            for found in regex.finditer(password):
                a, b, c = found.group(1), found.group(2), found.group(3)
                span = (found.start(), found.end())
                if span in seen_spans:
                    continue
                # Try interpretations
                valid = False
                if layout == "ymd":
                    year, month, day = int(a), int(b), int(c)
                    valid = _valid_date(year, month, day)
                    formats = 3  # ymd only but count the three layouts attacker tries
                else:
                    # mdy or dmy — both plausible, attacker tries both
                    year = int(c)
                    m1, d1 = int(a), int(b)
                    m2, d2 = int(b), int(a)
                    valid = _valid_date(year, m1, d1) or _valid_date(year, m2, d2)
                    formats = 3
                if not valid:
                    continue
                seen_spans.add(span)
                year_range = self.YEAR_MAX - self.YEAR_MIN + 1
                # years × date-layout variants × separator variants
                guesses = year_range * formats * len(self.SEPARATORS)
                matches.append(
                    Match(
                        span_start=found.start(),
                        span_end=found.end(),
                        kind=self.name,
                        base_guesses=guesses,
                        extra={
                            "layout": layout,
                            "year": year,
                            "raw": found.group(0),
                        },
                    )
                )
        return matches


def all_detectors() -> List:
    """Return the ordered detector registry used by estimate.py."""
    return [
        CommonPasswordDetector(),
        DictionaryDetector(),
        KeyboardDetector(),
        SequenceDetector(),
        RepeatDetector(),
        DateDetector(),
    ]
