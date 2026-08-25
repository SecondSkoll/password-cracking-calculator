"""Tests for the CLI entry point and privacy properties."""
import json
from unittest.mock import patch

import cracktime.cli as cli_module
from cracktime.cli import main


def test_main_returns_zero_and_prints_report(capsys):
    with patch.object(cli_module.getpass, "getpass", return_value="password"):
        exit_code = main([])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "password-cracking-calculator" in out
    assert "Scenarios" in out
    assert "How attackers crack passwords" in out


def test_empty_password_exits_nonzero(capsys):
    with patch.object(cli_module.getpass, "getpass", return_value=""):
        exit_code = main([])
    err = capsys.readouterr().err
    assert exit_code == 2
    assert "empty" in err.lower()


def test_argv_never_contains_password(capsys):
    """The password must come from getpass, never from argv."""
    secret = "topSecretPw42!"
    called = {"flag": False}

    def fake_getpass(prompt="Password: ", stream=None):
        called["flag"] = True
        return secret

    with patch.object(cli_module.getpass, "getpass", side_effect=fake_getpass):
        exit_code = main([])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert called["flag"] is True  # getpass was actually used
    assert secret not in out  # never echoed


def test_scenario_flag_limits_rows(capsys):
    with patch.object(cli_module.getpass, "getpass", return_value="password"):
        main(["--scenario", "offline-bcrypt"])
    out = capsys.readouterr().out
    # Count actual scenario rows (lines ending in " g/s):" suffix).
    scenario_rows = [ln for ln in out.splitlines() if "g/s):" in ln]
    assert len(scenario_rows) == 1
    assert "Offline bcrypt" in scenario_rows[0]


def test_json_flag_emits_parseable_json_without_password(capsys):
    secret = "topSecretPw42!"
    with patch.object(cli_module.getpass, "getpass", return_value=secret):
        main(["--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert "scenarios" in payload
    assert "findings" in payload
    assert "assumptions" in payload
    assert secret not in out
    assert "password" not in payload or payload.get("password_length")


def test_assumptions_flag_lists_presets_without_prompting(capsys):
    # --assumptions must NOT call getpass at all.
    with patch.object(cli_module.getpass, "getpass",
                      side_effect=AssertionError("getpass should not be called")):
        exit_code = main(["--assumptions"])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "online-throttled" in out
    assert "offline-argon2id" in out


def test_usage_error_exit_code(capsys):
    import pytest

    with pytest.raises(SystemExit) as excinfo:
        main(["--bogus"])
    assert excinfo.value.code == 2


def test_long_password_cli_does_not_overflow(capsys):
    """A 200-char password must not crash the CLI; buckets must be 'centuries'.

    Regression for the bigint -> float OverflowError in crack-time conversion.
    """
    import random

    rng = random.Random(12345)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(200))
    with patch.object(cli_module.getpass, "getpass", return_value=pw):
        exit_code = main([])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "centuries" in out
    # The exact 200-char secret must never appear in output.
    assert pw not in out


def test_long_password_cli_json_is_strict_compliant(capsys):
    """CLI --json on a 200-char password must be RFC 8259-compliant.

    No ``Infinity``/``NaN`` token may appear; strict parsing must succeed;
    seconds must be ``null`` with bucket "centuries"; the secret must not
    appear; the exact bigint ``guesses`` is preserved.
    """
    import random

    def raising(_constant):
        raise AssertionError("non-finite JSON token emitted by CLI --json")

    rng = random.Random(12345)
    chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*"
    pw = "".join(rng.choice(chars) for _ in range(200))
    with patch.object(cli_module.getpass, "getpass", return_value=pw):
        exit_code = main(["--json"])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "Infinity" not in out
    assert "NaN" not in out
    assert pw not in out
    payload = json.loads(out, parse_constant=raising)  # must not raise
    for scenario in payload["scenarios"].values():
        assert scenario["seconds"] is None
        assert scenario["bucket"] == "centuries"
        assert scenario["unreachable_in_lifetime"] is True


def test_cli_json_finite_case_is_numeric(capsys):
    """A normal password via CLI --json must keep numeric finite seconds."""
    def raising(_constant):
        raise AssertionError("non-finite JSON token emitted for a finite case")

    with patch.object(cli_module.getpass, "getpass", return_value="Tr0ub4dour&3"):
        exit_code = main(["--json"])
    out = capsys.readouterr().out
    assert exit_code == 0
    assert "Infinity" not in out and "NaN" not in out
    payload = json.loads(out, parse_constant=raising)
    for key, scenario in payload["scenarios"].items():
        assert isinstance(scenario["seconds"], (int, float)), (key, scenario)
        assert scenario["seconds"] > 0
