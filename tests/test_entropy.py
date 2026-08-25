"""Tests for brute-force guess sizing and DP decomposition."""
import random

from cracktime.detectors import all_detectors, Match
from cracktime.entropy import (
    best_decomposition,
    bruteforce_guesses,
    total_guesses,
)


def test_bruteforce_pool_widens_with_more_classes():
    lower = bruteforce_guesses("abcdefgh")  # 26^8
    mixed_case = bruteforce_guesses("Abcdefgh")  # 52^8
    with_digit = bruteforce_guesses("Abcdefg1")  # 62^8
    with_symbol = bruteforce_guesses("Abcdef1!")  # 95^8
    assert lower < mixed_case < with_digit < with_symbol


def test_decomposition_le_naive_brute_force():
    """DP must be <= treating the whole password as one brute-force span."""
    for password in ("password", "P@ssw0rd", "qwerty", "abcd1234",
                      "xK9#mQ2vLpR7nB4z", "correcthorsebatterystaple"):
        matches = []
        for det in all_detectors():
            matches.extend(det.detect(password))
        _, total = best_decomposition(password, matches)
        assert total <= bruteforce_guesses(password)


def test_decomposition_is_deterministic():
    pw = "P@ssw0rd123!"
    matches = []
    for det in all_detectors():
        matches.extend(det.detect(pw))
    chosen1, total1 = best_decomposition(pw, matches)
    chosen2, total2 = best_decomposition(pw, matches)
    assert total1 == total2
    kinds1 = [(m.span_start, m.span_end, m.kind) for m in chosen1]
    kinds2 = [(m.span_start, m.span_end, m.kind) for m in chosen2]
    assert kinds1 == kinds2


def test_total_guesses_is_multiplicative_identity_for_single_match():
    m = Match(0, 4, "sequence", 208, {})
    assert total_guesses([m]) == 208
    assert total_guesses([]) == 1


def test_random_password_uses_brute_force_only():
    rng = random.Random(1234)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(20))
    matches = []
    for det in all_detectors():
        matches.extend(det.detect(pw))
    chosen, total = best_decomposition(pw, matches)
    # A truly random 20-char password should decompose into brute-force spans.
    assert all(m.kind == "bruteforce" for m in chosen)
    # ~95^20 order of magnitude.
    assert total >= 10**35
