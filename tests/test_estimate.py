"""Tests for the analyze() pipeline."""
import random

from cracktime.estimate import AnalysisResult, Finding, analyze
from cracktime.model import PRESETS, ordered_presets


def test_analyze_returns_result_with_all_presets():
    result = analyze("password")
    assert isinstance(result, AnalysisResult)
    for preset in ordered_presets():
        assert preset.key in result.times
        seconds, bucket = result.times[preset.key]
        assert isinstance(seconds, float)
        assert isinstance(bucket, str)


def test_common_password_is_trivial_offline():
    result = analyze("password")
    # Common-password rank 1 -> effectively zero guesses -> instant offline.
    for key in ("offline-fast-hash-gpu", "offline-bcrypt", "offline-argon2id"):
        seconds, bucket = result.times[key]
        assert bucket == "instant"
    # And flagged as a weakness.
    assert any(f.kind == "weakness" and "common-password" in f.message.lower()
               or f.kind == "weakness" and "common" in f.message.lower()
               for f in result.findings)


def test_random_long_password_is_very_hard():
    rng = random.Random(42)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(20))
    result = analyze(pw)
    for key, (seconds, bucket) in result.times.items():
        assert bucket in ("centuries", "many years"), f"{key}: {bucket}"
    # Findings should include strengths (length, mixed classes, not listed).
    strengths = [f for f in result.findings if f.kind == "strength"]
    assert len(strengths) >= 2


def test_crack_time_ordering_fast_hash_below_bcrypt_below_online():
    """Physically: faster hash -> shorter crack time.

    The planner note said "online < bcrypt < fast-hash times" which is the
    reverse of physical reality (online is slowest-rate, longest time).
    Asserting the correct relationship here.
    """
    result = analyze("xK9#mQ2vLpR7nB4z")
    online = result.times["online-throttled"][0]
    fast = result.times["offline-fast-hash-gpu"][0]
    bcrypt = result.times["offline-bcrypt"][0]
    argon = result.times["offline-argon2id"][0]
    assert fast < bcrypt < argon  # faster -> shorter
    assert fast < online          # online is slowest rate -> longest time
    assert online > argon


def test_findings_include_strengths_and_weaknesses_for_medium_password():
    result = analyze("Summer2024!")  # mixed classes but contains patterns
    kinds = {f.kind for f in result.findings}
    assert "strength" in kinds
    assert "weakness" in kinds


def test_password_not_stored_in_result_attributes():
    pw = "supersecret123!"
    result = analyze(pw)
    # Password must not appear in any field of the result object.
    for attr in vars(result):
        value = getattr(result, attr)
        assert pw not in repr(value)


def test_long_password_does_not_overflow():
    """A >=200-char mixed-class password must not raise; all buckets centuries.

    Regression for the bigint -> float OverflowError in crack-time conversion:
    a 200-char mixed-class password yields ~95^200 (~1e395) guesses, which
    exceeds the float range (~1.8e308). The conversion must saturate to +inf
    and bucketize to "centuries" for every preset.
    """
    rng = random.Random(12345)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(200))
    result = analyze(pw)  # must not raise
    assert result.guesses > 10**300
    for key, (seconds, bucket) in result.times.items():
        assert bucket == "centuries", f"{key}: {bucket} (seconds={seconds})"


def test_password_substring_no_contradictory_common_list_findings():
    """``analyze("password!")`` must not emit both a "not present" strength and
    a common-password weakness. The "password" substring is in the bundled
    list, so the weakness must fire and the "not present" strength must not.
    """
    result = analyze("password!")
    strengths = [f.message for f in result.findings if f.kind == "strength"]
    weaknesses = [f.message for f in result.findings if f.kind == "weakness"]
    has_common_weakness = any("common-password list" in w for w in weaknesses)
    has_not_present_strength = any("Not present" in s for s in strengths)
    assert has_common_weakness, "expected a common-password weakness for 'password!'"
    assert not has_not_present_strength, (
        "contradictory: 'Not present' strength emitted alongside a common-password weakness"
    )
