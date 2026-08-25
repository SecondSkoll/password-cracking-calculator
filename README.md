# password-cracking-calculator (`cracktime`)

An **offline**, **educational** command-line tool that estimates how long a
password would take to crack under four representative attack scenarios, and
explains the strengths and attack-relevant weaknesses of the entered password.

> ⚠️ **Safety notice.** Do **not** enter real production credentials into this
> tool. Use a throwaway or synthetic password to learn. The tool never sends
> data over a network and never prints the password, but pasting a real
> password into *any* learning tool is still a bad habit.

- **Hidden prompt.** The password is read via `getpass.getpass()` and is never
  echoed, never accepted as a command-line argument, never logged, and never
  included in JSON output.
- **Works offline.** No network access. A compact bundled common-password list
  (~10,000 entries, sourced from SecLists, MIT-licensed) is shipped inside the
  package and read via `importlib.resources`.
- **Standard library only.** Python ≥ 3.9. No runtime third-party dependencies.

## Install

```sh
# from a checkout (recommended)
uv sync

# or install the console command as an isolated tool
uv tool install .
```

## Usage

```sh
uv run cracktime                        # all four scenarios, text report
uv run cracktime --scenario offline-bcrypt --scenario offline-argon2id
uv run cracktime --json                 # machine-readable JSON (no password included)
uv run cracktime --assumptions          # print preset/rate assumptions and exit
```

The CLI prompts:

```
Password (input hidden):
```

JSON reports preserve the exact integer guess count. Scenario `seconds` values
are numbers when finite; if a very large estimate exceeds the available
floating-point range, `seconds` is `null` while `bucket` remains `"centuries"`
and `unreachable_in_lifetime` remains `true`.

### Exit codes

- `0` — success.
- `2` — empty password entered, or an argument-usage error (argparse default).

## Attack presets

| Scenario key               | Title                  | Guesses/sec | Rationale (point-in-time)                      |
|----------------------------|------------------------|-------------|-----------------------------------------------|
| `online-throttled`         | Online (throttled)     | 10          | Rate-limited live login endpoint.            |
| `offline-fast-hash-gpu`    | Offline fast hash (GPU)| 1e11        | NTLM/MD5-class on a high-end GPU rig.        |
| `offline-bcrypt`           | Offline bcrypt         | 2e5         | bcrypt cost ~10–12 on a modern GPU.          |
| `offline-argon2id`         | Offline Argon2id       | 1e4         | RFC 9106-class memory-hard; parameter-dependent. |

See [`METHODOLOGY.md`](METHODOLOGY.md) for the full estimation model, the
detection taxonomy, citations, and explicit limitations.

## What the tool detects

- Common / breached-password substrings (case-insensitive) against the bundled list.
- Dictionary words recoverable after **leetspeak normalization**
  (`@→a`, `4→a`, `0→o`, `1→i`, `3→e`, `5→s`, `7→t`, `8→b`, `$→s`, `!→i`, …).
- Same-row horizontal keyboard walks on QWERTY rows, including shifted rows and
  same-key shifted/unshifted toggles. Diagonal walks are not detected.
- Ascending/descending alphabetic or numeric **sequences** (`abcd`, `4321`).
- Repeated-character runs (`aaaa`).
- **Date** patterns (`YYYYMMDD`, `MMDDYYYY`, `DDMMYYYY`, with optional
  `.`/`/`/`-` separators; year range 1900–2025).
- Fallback to **brute-force composition** (charset classes observed: lower +
  upper + digit + symbol = up to 95 printable ASCII).

## Limitations (short version)

Estimates are **order-of-magnitude only**, not precise. Real attackers deploy
rule pipelines, Markov/mask models, and large leaked-credential corpora that
this tool does not simulate. Preset rates are point-in-time GPU figures and
will drift. See [`METHODOLOGY.md`](METHODOLOGY.md) for the full list.

## Privacy & security properties

- No network calls anywhere (stdlib only; bundled data via `importlib.resources`).
- Password obtained **only** via `getpass` — never `argv`, never environment.
- Password is never printed, logged, or included in `--json` output (enforced by tests).
- The bundled wordlist is dual-use data; its MIT-licensed source (SecLists) is
  attributed in [`NOTICE.md`](NOTICE.md).

## Testing

```sh
uv run pytest -q
```

## License

MIT. See [`NOTICE.md`](NOTICE.md) for third-party attribution.
