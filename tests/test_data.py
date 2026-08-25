"""Tests for the bundled common-password dataset."""
from importlib.resources import files


def _load_wordlist():
    path = files("cracktime").joinpath("data/common_passwords.txt")
    with path.open("r", encoding="utf-8") as handle:
        return [line.strip() for line in handle if line.strip()]


def test_wordlist_loads_via_importlib_resources():
    words = _load_wordlist()
    assert len(words) >= 5000  # ~10k expected; allow shrinkage tolerance
    assert len(words) <= 20000


def test_wordlist_contains_expected_entries():
    words = set(w.lower() for w in _load_wordlist())
    for expected in ("password", "qwerty", "letmein", "123456"):
        assert expected in words, f"missing common password: {expected!r}"


def test_wordlist_entries_are_lowercase_unique_and_stripped():
    words = _load_wordlist()
    for w in words:
        assert w == w.lower(), f"non-lowercase entry: {w!r}"
        assert w.strip() == w, f"non-stripped entry: {w!r}"
    # Uniqueness: no duplicate entries.
    assert len(set(words)) == len(words), "wordlist contains duplicate entries"
