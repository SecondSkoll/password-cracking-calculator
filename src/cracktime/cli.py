"""Command-line entry point for the cracktime estimator.

The password is obtained ONLY via :func:`getpass.getpass` — never from argv,
environment, or stdin redirection — and is never printed, logged, or included
in any output.
"""
from __future__ import annotations

import argparse
import getpass
import sys
from typing import List, Optional, Sequence

from .estimate import analyze
from .model import PRESETS, AttackPreset, ordered_presets
from .report import render_assumptions, render_json, render_text

PROMPT = "Password (input hidden): "


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cracktime",
        description=(
            "Offline, educational estimator for password-cracking times. "
            "The password is read via a hidden prompt and is never printed or logged."
        ),
    )
    parser.add_argument(
        "--scenario",
        action="append",
        choices=list(PRESETS.keys()),
        metavar="NAME",
        help="Limit output to one or more scenarios (may be repeated). "
        "Choices: %(choices)s. Default: all scenarios.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON instead of the text report.",
    )
    parser.add_argument(
        "--assumptions",
        action="store_true",
        help="Print the attack-preset assumptions table and exit without analysis.",
    )
    return parser


def _selected_presets(scenario_keys: Optional[Sequence[str]]) -> List[AttackPreset]:
    if not scenario_keys:
        return ordered_presets()
    seen: List[AttackPreset] = []
    for key in scenario_keys:
        preset = PRESETS[key]
        if preset not in seen:
            seen.append(preset)
    return seen


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.assumptions:
        sys.stdout.write(render_assumptions() + "\n")
        return 0

    # Read the password via a hidden prompt. NEVER from argv.
    password = getpass.getpass(PROMPT)

    if not password:
        sys.stderr.write("Error: empty password received. Nothing to analyze.\n")
        return 2

    presets = _selected_presets(args.scenario)
    result = analyze(password)

    if args.json:
        sys.stdout.write(render_json(result, presets) + "\n")
    else:
        sys.stdout.write(render_text(result, presets) + "\n")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
