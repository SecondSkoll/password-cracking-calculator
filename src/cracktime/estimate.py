"""Password analysis pipeline: detectors -> entropy -> per-preset times -> findings."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

from .detectors import Match, all_detectors
from .entropy import best_decomposition
from .model import AttackPreset, ordered_presets


@dataclass
class Finding:
    """A single strength or weakness observation about the password."""

    kind: str  # "strength" | "weakness"
    message: str


@dataclass
class AnalysisResult:
    """Full analysis output for a single password."""

    password_length: int
    guesses: int
    findings: List[Finding] = field(default_factory=list)
    times: Dict[str, Tuple[float, str]] = field(default_factory=dict)
    decomposition: List[Match] = field(default_factory=list)


def _char_classes(password: str) -> List[str]:
    classes: List[str] = []
    if any(c.islower() for c in password):
        classes.append("lowercase letters")
    if any(c.isupper() for c in password):
        classes.append("uppercase letters")
    if any(c.isdigit() for c in password):
        classes.append("digits")
    if any((not c.isalnum()) and c.isprintable() for c in password):
        classes.append("symbols")
    return classes


def _to_float_safe(value) -> float:
    """Convert a (possibly huge) int to float, saturating to +inf on overflow.

    Crack-time conversion divides the guess count (an exact bigint) by a
    rate. For very strong passwords the bigint exceeds the float range
    (~1.8e308) and ``float(value)`` raises ``OverflowError``. Saturating to
    ``+inf`` is safe: ``bucketize`` already maps ``+inf`` to ``"centuries"``.
    """
    try:
        return float(value)
    except OverflowError:
        return float("inf")


def _synthesize_findings(
    password: str, chosen: List[Match]
) -> List[Finding]:
    findings: List[Finding] = []

    # Whether any common-password (substring) match was selected by the DP.
    has_common_in_decomp = any(m.kind == "common-password" for m in chosen)

    # --- Strengths ---
    if len(password) > 12:
        findings.append(
            Finding("strength", f"Length {len(password)} exceeds the 12-character heuristic floor."))
    classes = _char_classes(password)
    if len(classes) >= 3:
        findings.append(
            Finding("strength", f"Mixes {len(classes)} character classes ({', '.join(classes)})."))
    if not has_common_in_decomp:
        findings.append(
            Finding("strength", "Not present in the bundled ~10k common-password list."))

    # --- Weaknesses ---
    if len(password) < 8:
        findings.append(
            Finding("weakness", f"Short ({len(password)} chars): too few symbols for meaningful entropy."))

    seen_kinds = {m.kind for m in chosen}
    kind_messages = {
        "common-password": "Contains a password from the bundled common-password list — a top-priority attacker guess.",
        "dictionary": "Dictionary word recoverable after leetspeak normalization — rule-based attacks find it quickly.",
        "keyboard": "Contains a keyboard walk — adjacent-key patterns are high-priority attacker guesses.",
        "sequence": "Contains an ascending or descending sequence (abc / 321) — among the first things tried.",
        "repeat": "Contains a repeated character run — low-entropy and trivially guessable.",
        "date": "Contains a date-shaped pattern — common in personal passwords and prioritized by attackers.",
    }
    for kind in ("common-password", "dictionary", "keyboard", "sequence", "repeat", "date"):
        if kind in seen_kinds:
            findings.append(Finding("weakness", kind_messages[kind]))

    # If no weakness was found and we have meaningful entropy, note it.
    has_weakness = any(f.kind == "weakness" for f in findings)
    if not has_weakness and len(classes) >= 3 and len(password) >= 12:
        findings.append(
            Finding("strength", "No common pattern (dictionary, keyboard, sequence, repeat, date) detected."))

    return findings


def analyze(password: str) -> AnalysisResult:
    """Run the full estimation pipeline on ``password``.

    The password is never echoed, persisted, or sent over a network. Only the
    derived estimate is returned.
    """
    # Lazy import to avoid a circular dependency: report.render_* also imports
    # this module's types for rendering.
    from .report import bucketize

    detectors = all_detectors()
    all_matches: List[Match] = []
    for detector in detectors:
        all_matches.extend(detector.detect(password))

    chosen, total = best_decomposition(password, all_matches)

    findings = _synthesize_findings(password, chosen)

    times: Dict[str, Tuple[float, str]] = {}
    total_float = _to_float_safe(total)
    for preset in ordered_presets():
        seconds = total_float / 2.0 / preset.guesses_per_second
        times[preset.key] = (seconds, bucketize(seconds))

    return AnalysisResult(
        password_length=len(password),
        guesses=total,
        findings=findings,
        times=times,
        decomposition=chosen,
    )
