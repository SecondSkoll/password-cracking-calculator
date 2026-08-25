"""Tests for individual pattern detectors."""
from cracktime.detectors import (
    CommonPasswordDetector,
    DateDetector,
    DictionaryDetector,
    KeyboardDetector,
    RepeatDetector,
    SequenceDetector,
)


def _kinds(matches):
    return {m.kind for m in matches}


def test_common_password_detector_flags_password():
    det = CommonPasswordDetector()
    matches = det.detect("password!")
    assert "common-password" in _kinds(matches)
    # The full "password" substring (positions 0-8) must be a rank-1 hit.
    hits = [m for m in matches if m.span_start == 0 and m.span_end == 8]
    assert hits, "expected a common-password match covering 'password'"
    assert hits[0].extra["rank"] == 1


def test_dictionary_detector_flags_leet_variant_with_reduced_guesses():
    det = DictionaryDetector()
    from cracktime.entropy import bruteforce_guesses

    password = "P@ssw0rd"
    matches = det.detect(password)
    assert "dictionary" in _kinds(matches)
    full = [m for m in matches if m.span_start == 0 and m.span_end == len(password)]
    assert full, "expected a dictionary match covering the whole password"
    # Leet-substituted dictionary guess must be far below raw brute force.
    assert full[0].base_guesses < bruteforce_guesses(password)
    assert full[0].extra["leet_count"] >= 1


def test_keyboard_detector_flags_qwerty():
    det = KeyboardDetector()
    matches = det.detect("qwerty")
    assert "keyboard" in _kinds(matches)
    assert matches[0].span_end - matches[0].span_start >= 3


def test_sequence_detector_ascending_and_descending():
    det = SequenceDetector()
    assert "sequence" in _kinds(det.detect("abcd"))
    assert "sequence" in _kinds(det.detect("4321"))
    assert "sequence" in _kinds(det.detect("987"))


def test_repeat_detector_flags_run():
    det = RepeatDetector()
    matches = det.detect("aaaaaaa")
    assert "repeat" in _kinds(matches)
    assert matches[0].span_end - matches[0].span_start == 7


def test_date_detector_variants():
    det = DateDetector()
    for candidate in ("19900215", "15/02/1990", "02-15-1990"):
        matches = det.detect(candidate)
        assert "date" in _kinds(matches), f"date not detected for {candidate!r}"


def test_date_detector_rejects_invalid_dates():
    det = DateDetector()
    # 30/13/1990 has an impossible month/day in both mdy and dmy layouts.
    matches = det.detect("30131990")
    assert "date" not in _kinds(matches)
