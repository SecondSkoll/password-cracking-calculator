"""Guess-count estimation and decomposition (zxcvbn-inspired heuristics).

Everything here is an order-of-magnitude approximation. The decomposition
dynamic program picks the non-overlapping span cover with the minimum total
guess count — i.e. the weakest known interpretation of the password, which
is the attacker's most economical path. See METHODOLOGY.md.

Combination model: span guess counts are combined MULTIPLICATIVELY (not by
sum). Multiplication is the correct way to compose independent search spaces
(an attacker enumerates the cartesian product of pattern variants across the
fixed positions of the password). The plan's textual "sum" note was a
simplification that is mathematically unsound for brute-force spans — summing
per-character brute-force spans would make a random 16-character password
report a few hundred guesses, which is wrong by many orders of magnitude.

Brute-force spans use the FULL password's character-class pool raised to the
span length. This makes splitting a brute-force region into single-character
spans neutral (the product is unchanged), so the DP cannot artificially
underestimate a random region by carving it into tiny pieces. A pattern that
genuinely reduces the attacker's space (dictionary hit, keyboard walk, etc.)
still lowers the product, as it should.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from .detectors import Match


# Canonical match-kind priority for deterministic tie-breaking in the DP.
# More specific (attacker-cheaper) kinds win ties so findings stay meaningful.
_KIND_PRIORITY: Dict[str, int] = {
    "common-password": 1,
    "dictionary": 2,
    "keyboard": 3,
    "date": 4,
    "sequence": 5,
    "repeat": 6,
    "bruteforce": 7,
}


def bruteforce_guesses(text: str) -> int:
    """Estimate brute-force guess count from the character classes present.

    The pool size is the union of classes observed in ``text``:
    lowercase (26) + uppercase (26) + digit (10) + symbol (33) = 95 printable.
    Used directly by tests and as a reference helper; the decomposition DP
    uses :func:`_full_pool_brute_guesses` instead (see module docstring).
    """
    if not text:
        return 0
    pool = _class_pool(text)
    return pool ** len(text)


def _class_pool(text: str) -> int:
    pool = 0
    if any(c.islower() for c in text):
        pool += 26
    if any(c.isupper() for c in text):
        pool += 26
    if any(c.isdigit() for c in text):
        pool += 10
    if any((not c.isalnum()) and c.isprintable() for c in text):
        pool += 33
    if pool == 0:
        pool = 95
    return pool


def _full_pool_brute_guesses(password: str, length: int) -> int:
    """Brute guesses for a span of ``length`` chars using the FULL password pool.

    Using the whole-password pool (rather than the span's own classes) makes
    splitting a brute-force region into smaller spans neutral, so the DP
    cannot underestimate a random region. See module docstring.
    """
    if length <= 0:
        return 1
    return _class_pool(password) ** length


def best_decomposition(
    password: str, matches: List[Match]
) -> Tuple[List[Match], int]:
    """Select the minimum-guess non-overlapping cover of ``password``.

    Detector matches are merged with brute-force candidates for every span;
    the DP minimizes the PRODUCT of span guess counts. Returns the chosen
    matches in left-to-right order and the total guess count.
    """
    length = len(password)
    if length == 0:
        return [], 1  # multiplicative identity

    # best_at[(i, j)] = chosen Match covering password[i:j]
    best_at: Dict[Tuple[int, int], Match] = {}

    def consider(candidate: Match) -> None:
        key = (candidate.span_start, candidate.span_end)
        current = best_at.get(key)
        if current is None:
            best_at[key] = candidate
            return
        if candidate.base_guesses < current.base_guesses:
            best_at[key] = candidate
        elif candidate.base_guesses == current.base_guesses:
            if _KIND_PRIORITY.get(candidate.kind, 99) < _KIND_PRIORITY.get(
                current.kind, 99
            ):
                best_at[key] = candidate

    for m in matches:
        consider(m)

    # Brute-force fallback for every span, using the full-password pool so
    # that splitting is neutral (see module docstring).
    for i in range(length):
        for j in range(i + 1, length + 1):
            consider(
                Match(
                    span_start=i,
                    span_end=j,
                    kind="bruteforce",
                    base_guesses=_full_pool_brute_guesses(password, j - i),
                    extra={"length": j - i},
                )
            )

    infinity = float("inf")
    dp: List[float] = [infinity] * (length + 1)
    dp[0] = 1  # multiplicative identity
    choice: List[object] = [None] * (length + 1)  # choice[j] = (i, Match)
    for j in range(1, length + 1):
        for i in range(0, j):
            m = best_at.get((i, j))
            if m is None:
                continue
            candidate_total = dp[i] * m.base_guesses
            if candidate_total < dp[j]:
                dp[j] = candidate_total
                choice[j] = (i, m)

    chosen: List[Match] = []
    j = length
    while j > 0:
        step = choice[j]
        if step is None:
            # Should be unreachable: single-char bruteforce covers every span.
            break
        i, m = step  # type: ignore[misc]
        chosen.append(m)
        j = i
    chosen.reverse()
    total = int(dp[length]) if dp[length] != infinity else 1
    return chosen, total


def total_guesses(matches: List[Match]) -> int:
    """Combine a chosen match cover's guess counts (multiplicatively)."""
    total = 1
    for m in matches:
        total *= m.base_guesses
    return total
