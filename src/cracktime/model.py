"""Attack scenario presets with documented guess rates.

All rates are point-in-time approximations drawn from public sources and are
intentionally conservative or representative, not precise. Estimates produced
by this package are order-of-magnitude and educational only.

Sources:
- hashcat (MIT) built-in benchmark mode ``-b``: https://hashcat.net/wiki/
- Public RTX 4090-class ``hashcat -b`` results reported by the community.
- Gosney, 2012 (~350 GH/s NTLM on a 25-GPU cluster), ZDNet Dec 2012 — historical anchor.
- Wheeler & Wolchok, "zxcvbn: Low-Budget Password Strength Estimation",
  https://dropbox.github.io/zxcvbn/ — methodology inspiration.
- RFC 9106 (Argon2) for memory-hard rationale and recommended parameters.
- NIST SP 800-63B for defender-side composition context.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class AttackPreset:
    """A single attack scenario with a documented guess rate."""

    key: str
    title: str
    guesses_per_second: float
    notes: str


PRESETS: Dict[str, AttackPreset] = {
    "online-throttled": AttackPreset(
        key="online-throttled",
        title="Online (throttled)",
        guesses_per_second=10.0,
        notes=(
            "A competently rate-limited live login endpoint (~10 guesses/s). "
            "Most realistic online attackers are bounded by lockout/throttle policy, "
            "not raw compute."
        ),
    ),
    "offline-fast-hash-gpu": AttackPreset(
        key="offline-fast-hash-gpu",
        title="Offline fast hash (GPU)",
        guesses_per_second=1e11,
        notes=(
            "NTLM/MD5/SHA1-class unsalted hashes on a high-end GPU rig "
            "(~100 GH/s). Based on public RTX 4090-class hashcat benchmark "
            "results; historical anchor Gosney 2012 ~350 GH/s NTLM on 25 GPUs."
        ),
    ),
    "offline-bcrypt": AttackPreset(
        key="offline-bcrypt",
        title="Offline bcrypt",
        guesses_per_second=2e5,
        notes=(
            "bcrypt cost ~10-12 on a modern GPU (~200 kH/s). hashcat-published "
            "approximation; bcrypt's adaptive cost is its core defense."
        ),
    ),
    "offline-argon2id": AttackPreset(
        key="offline-argon2id",
        title="Offline Argon2id",
        guesses_per_second=1e4,
        notes=(
            "Argon2id with RFC 9106-recommended-class parameters (m~64 MiB, t~3); "
            "memory-hard, parameter-dependent, and aggressively slow per guess. "
            "CONSERVATIVE — real rate depends heavily on the specific params."
        ),
    ),
}


def ordered_presets() -> List[AttackPreset]:
    """Return presets in the canonical display order."""
    return [
        PRESETS["online-throttled"],
        PRESETS["offline-fast-hash-gpu"],
        PRESETS["offline-bcrypt"],
        PRESETS["offline-argon2id"],
    ]
