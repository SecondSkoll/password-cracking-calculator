"""Tests for report rendering."""
import json

from cracktime.estimate import AnalysisResult, Finding
from cracktime.model import ordered_presets
from cracktime.report import (
    bucketize,
    is_unreachable_in_lifetime,
    render_assumptions,
    render_json,
    render_text,
)


def _sample_result():
    times = {p.key: (1.0, "instant") for p in ordered_presets()}
    return AnalysisResult(
        password_length=8,
        guesses=10,
        findings=[
            Finding("strength", "Length ok."),
            Finding("weakness", "Common password."),
        ],
        times=times,
        decomposition=[],
    )


def test_bucketize_boundaries():
    assert bucketize(0.001) == "instant"
    assert bucketize(0.5) == "instant"
    assert bucketize(1) == "seconds"
    assert bucketize(30) == "seconds"
    assert bucketize(60) == "minutes"
    assert bucketize(3600) == "hours"
    assert bucketize(86400) == "days"
    assert bucketize(2629800) == "months"
    assert bucketize(31557600) == "years"
    assert bucketize(200 * 31557600) == "many years"
    assert bucketize(2000 * 31557600) == "centuries"


def test_is_unreachable_in_lifetime():
    assert is_unreachable_in_lifetime(200 * 31557600)
    assert not is_unreachable_in_lifetime(10)


def test_text_report_includes_education_block_and_findings():
    text = render_text(_sample_result())
    assert "How attackers crack passwords" in text
    assert "Strength" in text or "Strengths" in text
    assert "weakness" in text.lower() or "Weakness" in text
    # The sample result's finding messages must actually be rendered.
    assert "Length ok." in text
    assert "Common password." in text


def test_text_report_rounds_guess_count():
    """The text headline must not print the exact huge integer (false precision)."""
    result = AnalysisResult(
        password_length=16,
        guesses=540360087662636962890625,
        findings=[],
        times={p.key: (1.0, "instant") for p in ordered_presets()},
        decomposition=[],
    )
    text = render_text(result)
    # Exact 24-digit integer must NOT appear; a 2-sig-fig form must.
    assert "540,360,087,662,636,962,890,625" not in text
    assert "5.4e+23" in text


def test_text_report_small_guess_count_shown_plainly():
    result = AnalysisResult(
        password_length=8,
        guesses=42,
        findings=[],
        times={p.key: (1.0, "instant") for p in ordered_presets()},
        decomposition=[],
    )
    text = render_text(result)
    assert "Estimated guesses to crack: 42" in text


def test_text_report_never_contains_real_password():
    secret = "my-real-secret-123!"
    from cracktime.estimate import analyze

    result = analyze(secret)
    text = render_text(result)
    assert secret not in text


def test_json_report_parses_and_omits_password():
    secret = "my-real-secret-123!"
    from cracktime.estimate import analyze

    result = analyze(secret)
    payload = json.loads(render_json(result))
    assert "password" not in payload
    assert "password_value" not in payload
    assert payload["password_length"] == len(secret)
    assert "scenarios" in payload
    assert "findings" in payload
    assert "assumptions" in payload
    # Make sure the raw secret string is nowhere in the JSON text.
    assert secret not in render_json(result)


def test_json_report_strict_for_overflow_estimates():
    """Overflow-saturated estimates must emit RFC 8259-compliant JSON.

    A >=200-char mixed-class password overflows float; its seconds must be
    serialized as ``null`` (not ``Infinity``), with ``bucket == "centuries"``
    and ``unreachable_in_lifetime == true``. Strict parsing with
    ``parse_constant=raising`` must succeed (no Infinity/NaN token), and
    the exact bigint ``guesses`` must be preserved.
    """
    import random

    from cracktime.estimate import analyze

    def raising(_constant):
        raise AssertionError("non-finite JSON token emitted")

    rng = random.Random(12345)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(200))
    result = analyze(pw)
    text = render_json(result)

    assert "Infinity" not in text
    assert "NaN" not in text
    assert pw not in text

    payload = json.loads(text, parse_constant=raising)  # must not raise
    for scenario in payload["scenarios"].values():
        assert scenario["seconds"] is None, scenario
        assert scenario["bucket"] == "centuries"
        assert scenario["unreachable_in_lifetime"] is True
    assert payload["guesses"] == result.guesses  # exact bigint preserved


def test_json_report_finite_seconds_remain_numeric():
    """A normal password must keep numeric finite seconds in JSON."""
    from cracktime.estimate import analyze

    def raising(_constant):
        raise AssertionError("non-finite JSON token emitted for a finite case")

    result = analyze("Tr0ub4dour&3")
    text = render_json(result)
    assert "Infinity" not in text and "NaN" not in text
    payload = json.loads(text, parse_constant=raising)
    for key, scenario in payload["scenarios"].items():
        assert isinstance(scenario["seconds"], (int, float)), (key, scenario)
        assert scenario["seconds"] > 0


def test_render_assumptions_lists_all_presets():
    text = render_assumptions()
    for p in ordered_presets():
        assert p.title in text
        assert p.key in text
