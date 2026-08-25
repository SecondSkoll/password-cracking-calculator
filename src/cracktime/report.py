"""Human-readable and JSON report rendering."""
from __future__ import annotations

import json
import math
from typing import Any, Dict, List

from .estimate import AnalysisResult, Finding
from .model import AttackPreset, ordered_presets

# Seconds-per-unit constants (365.25-day year, 30.44-day month).
_MINUTE = 60.0
_HOUR = 3600.0
_DAY = 86400.0
_MONTH = 2629800.0  # ~30.44 days
_YEAR = 31557600.0  # 365.25 days


def bucketize(seconds: float) -> str:
    """Map a duration in seconds to a coarse human-readable bucket label."""
    if seconds < 1:
        return "instant"
    if seconds < _MINUTE:
        return "seconds"
    if seconds < _HOUR:
        return "minutes"
    if seconds < _DAY:
        return "hours"
    if seconds < _MONTH:
        return "days"
    if seconds < _YEAR:
        return "months"
    if seconds < 100 * _YEAR:
        return "years"
    if seconds < 1000 * _YEAR:
        return "many years"
    return "centuries"


def is_unreachable_in_lifetime(seconds: float) -> bool:
    """True when the estimate comfortably exceeds a human lifetime (~100y)."""
    return seconds >= 100 * _YEAR


def _format_guesses(n: int) -> str:
    """Format the guess count to ~2 significant figures (order-of-magnitude).

    Small counts (< 1000) are shown exactly with thousands separators; larger
    counts are shown in scientific notation built from the integer's own digits
    so no float conversion (and no overflow) occurs. The exact integer is
    preserved in the JSON output; the text report deliberately avoids false
    precision.
    """
    if n < 1000:
        return f"{n:,}"
    s = str(n)
    exponent = len(s) - 1
    return f"~{s[0]}.{s[1]}e+{exponent}"


def _format_duration(seconds: float, bucket: str) -> str:
    """Render a human-friendly duration string."""
    if bucket == "instant":
        return "instant (< 1s)"
    if bucket == "seconds":
        return f"~{seconds:.0f}s"
    if bucket == "minutes":
        return f"~{seconds / _MINUTE:.0f} min"
    if bucket == "hours":
        return f"~{seconds / _HOUR:.1f} h"
    if bucket == "days":
        return f"~{seconds / _DAY:.0f} days"
    if bucket == "months":
        return f"~{seconds / _MONTH:.0f} months"
    if bucket == "years":
        return f"~{seconds / _YEAR:.0f} years"
    if bucket == "many years":
        return f"~{seconds / _YEAR:.0f} years (effectively uncrackable in a human lifetime)"
    return "centuries (effectively uncrackable in a human lifetime)"


_EDUCATION_BLOCK = """How attackers crack passwords
  - Brute force: try every combination. Defended by length + a large character pool.
  - Dictionary & breached lists: common passwords and leaked credentials are tried first.
  - Rule mutations: dictionaries are mangled with case toggles, leetspeak, suffixes.
  - Markov / mask attacks: statistically likely character sequences are prioritized.
  - Takeaways: length beats complexity; use a unique password per site; rely on a
    password manager + 2FA; and ask services to use slow, memory-hard hashes
    (bcrypt, Argon2id) instead of fast ones (NTLM, MD5, SHA-1)."""


def render_text(result: AnalysisResult, presets: List[AttackPreset] | None = None) -> str:
    """Render the analysis as a human-readable report. Never includes the password."""
    if presets is None:
        presets = ordered_presets()

    lines: List[str] = []
    lines.append("password-cracking-calculator — estimate summary")
    lines.append("=" * 56)
    lines.append(f"Password length: {result.password_length}")
    lines.append(f"Estimated guesses to crack: {_format_guesses(result.guesses)}")
    lines.append("")
    lines.append("Scenarios (expected crack time = guesses / 2 / rate):")
    for preset in presets:
        seconds, bucket = result.times[preset.key]
        lines.append(
            f"  {preset.title:<28} ({preset.guesses_per_second:>9.2g} g/s): "
            f"{_format_duration(seconds, bucket)}"
        )
    lines.append("")

    strengths = [f for f in result.findings if f.kind == "strength"]
    weaknesses = [f for f in result.findings if f.kind == "weakness"]
    lines.append("Findings")
    if strengths:
        lines.append("  Strengths:")
        for f in strengths:
            lines.append(f"    + {f.message}")
    if weaknesses:
        lines.append("  Attack-relevant weaknesses:")
        for f in weaknesses:
            lines.append(f"    - {f.message}")
    if not strengths and not weaknesses:
        lines.append("  (none)")
    lines.append("")

    lines.append(_EDUCATION_BLOCK)
    lines.append("")
    lines.append(
        "Note: order-of-magnitude estimates only. Real attackers deploy rule "
        "pipelines, Markov models, and leaked-credential corpora; the only "
        "safe defense is a unique, high-entropy password per site plus 2FA."
    )
    return "\n".join(lines)


def render_json(result: AnalysisResult, presets: List[AttackPreset] | None = None) -> str:
    """Render the analysis as JSON. The password is never included.

    Non-finite crack-time estimates (overflow-saturated to +inf for very
    strong passwords) are serialized as ``"seconds": null`` rather than the
    non-RFC-8259 ``Infinity`` token; ``bucket`` and ``unreachable_in_lifetime``
    are retained so consumers still see the qualitative result. ``guesses``
    keeps the exact bigint.
    """
    if presets is None:
        presets = ordered_presets()

    scenarios: Dict[str, Any] = {}
    for preset in presets:
        seconds, bucket = result.times[preset.key]
        finite = math.isfinite(seconds)
        scenarios[preset.key] = {
            "title": preset.title,
            "guesses_per_second": preset.guesses_per_second,
            "seconds": seconds if finite else None,
            "bucket": bucket,
            "unreachable_in_lifetime": is_unreachable_in_lifetime(seconds),
        }

    payload: Dict[str, Any] = {
        "password_length": result.password_length,
        "guesses": result.guesses,
        "scenarios": scenarios,
        "findings": [
            {"kind": f.kind, "message": f.message} for f in result.findings
        ],
        "assumptions": [
            {
                "key": p.key,
                "title": p.title,
                "guesses_per_second": p.guesses_per_second,
                "notes": p.notes,
            }
            for p in ordered_presets()
        ],
    }
    # allow_nan=False guards against any non-finite value (Infinity/NaN)
    # ever being emitted; the seconds sanitization above is the intended path
    # for overflow estimates, and this guard makes a regression hard fail.
    return json.dumps(payload, indent=2, allow_nan=False)


def render_assumptions(presets: List[AttackPreset] | None = None) -> str:
    """Render the visible preset/rate assumptions table without running analysis."""
    if presets is None:
        presets = ordered_presets()

    lines: List[str] = []
    lines.append("password-cracking-calculator — attack preset assumptions")
    lines.append("=" * 56)
    for p in presets:
        lines.append(f"{p.title}")
        lines.append(f"  key:            {p.key}")
        lines.append(f"  guesses/sec:    {p.guesses_per_second:.2g}")
        lines.append(f"  notes:          {p.notes}")
        lines.append("")
    lines.append(
        "These rates are point-in-time approximations from public sources "
        "(hashcat benchmarks, RFC 9106, NIST SP 800-63B). See METHODOLOGY.md."
    )
    return "\n".join(lines)
