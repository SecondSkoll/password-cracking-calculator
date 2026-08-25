# Methodology

`cracktime` produces **order-of-magnitude**, educational estimates of how long
a password would take to crack. It is **not** a precision tool and its numbers
are not a guarantee of any real password's resistance to attack.

## Pipeline

1. **Detect** candidate pattern matches across the whole password using the
   detector family in `src/cracktime/detectors.py`.
2. **Decompose** the password into a non-overlapping span cover via a dynamic
   program in `src/cracktime/entropy.py` that minimizes the total guess count.
   This is intentionally attacker-oriented: the weakest known interpretation
   wins, because that is the attacker's most economical path.
3. **Combine** span guess counts **multiplicatively**. The total search space
   an attacker enumerates is the cartesian product of the per-span spaces
   (patterns sit in fixed positions of the password). Multiplication is the
   correct combiner; summing per-span spaces is mathematically unsound for
   brute-force spans and would make a random 16-character password report a
   few hundred guesses.
4. **Expected crack time** ≈ `guesses / 2 / rate` per preset (half the search
   space, average position of the target).
5. **Bucket** the duration into coarse labels (`instant`, `seconds`, `minutes`,
   `hours`, `days`, `months`, `years`, `many years`, `centuries`) and flag
   values that exceed a human lifetime (~100 years).
6. **Findings** are synthesized from the chosen decomposition and structural
   properties (length, mixed character classes, list membership).

## Detection taxonomy

| Detector | Matches | Guess model |
|---|---|---|
| `CommonPasswordDetector` | Exact case-insensitive substring in the bundled ~10k list | rank in the list (1-based) |
| `DictionaryDetector` | Dictionary word recoverable after leetspeak + case normalization | `rank × 2^(ambiguous positions)` (each leet-substituted or originally-uppercase position doubles the variant space) |
| `KeyboardDetector` | Same-row horizontal QWERTY walks (lower + shifted rows) and same-key case toggles, length ≥ 3 | `START_KEYS × AVG_NEIGHBORS^(len-1) × len` (≈10 × 3^(len-1)) |
| `SequenceDetector` | Ascending/descending alphabetic or numeric runs, length ≥ 3 | `alphabet × len × 2` (2 for direction) |
| `RepeatDetector` | Same-character runs, length ≥ 3 | `char_pool × len` |
| `DateDetector` | `YYYYMMDD`, `MMDDYYYY`, `DDMMYYYY` with optional `./-` separators, year 1900–2025 | `year_range × layouts × separators` |
| brute force (fallback) | Any contiguous unmatched region | `full_password_pool^len` |

The leetspeak normalization map is defined in `detectors.py` and includes:
`@→a, 4→a, 8→b, (→c, {→c, [→c, 3→e, 9→g, 1→i, !→i, |→i, 0→o, $→s, 5→s, 7→t, 2→z`.

### Why the brute-force fallback uses the full-password pool

Brute-force spans in the DP use the **full password's** character-class pool
(lower + upper + digit + symbol = up to 95) raised to the span length, rather
than the span's own observed classes. This makes splitting a brute-force
region into smaller spans *neutral* (the product is unchanged), so the DP
cannot artificially underestimate a random region by carving it into
single-character spans each with a tiny class pool. A pattern that genuinely
reduces the attacker's space (dictionary hit, keyboard walk, …) still lowers
the product. The public `bruteforce_guesses(text)` helper (used by tests)
keeps the per-segment-class semantics for direct inspection.

## Attack preset rates

| Preset | Rate | Basis |
|---|---|---|
| `online-throttled` | 10 guesses/s | A competently rate-limited live login endpoint. Most realistic online attackers are bounded by lockout/throttle policy, not raw compute. |
| `offline-fast-hash-gpu` | 1e11 guesses/s (~100 GH/s) | NTLM/MD5/SHA-1-class unsalted hashes on a high-end GPU rig. Based on public RTX 4090-class `hashcat -b` benchmark results; historical anchor: Gosney 2012 (~350 GH/s NTLM on a 25-GPU cluster). |
| `offline-bcrypt` | 2e5 guesses/s (~200 kH/s) | bcrypt cost ≈ 10–12 on a modern GPU. hashcat-published approximation; bcrypt's adaptive cost is its core defense. |
| `offline-argon2id` | 1e4 guesses/s | Argon2id with RFC 9106-recommended-class parameters (m ≈ 64 MiB, t ≈ 3). Memory-hard, parameter-dependent, aggressively slow per guess. **Conservative** — real rate depends heavily on the specific parameters. |

## Sources & further reading

- hashcat (MIT) — benchmark mode `hashcat -b`: <https://hashcat.net/wiki/>
- Gosney, 2012 (~350 GH/s NTLM, 25-GPU cluster), ZDNet, Dec 2012.
- Wheeler & Wolchok, "zxcvbn: Low-Budget Password Strength Estimation",
  <https://dropbox.github.io/zxcvbn/> — methodology inspiration.
- RFC 9106 (Argon2) — memory-hard rationale and recommended parameters.
- NIST SP 800-63B — defender-side composition context.
- SecLists (MIT) — bundled wordlist source; see `NOTICE.md`.

## Explicit limitations

- **Order-of-magnitude only.** Estimates are heuristic approximations, not
  measurements. Do not use them as a security gate.
- **No rule-engine simulation.** Real attackers mutate dictionaries with
  elaborate rule pipelines, Markov/mask models, and leaked-credential corpora.
  This tool approximates those with a fixed leetspeak table and substring
  matching against a small (~10k) list.
- **Preset rates are point-in-time.** GPU throughput rises over time; the
  fast-hash and bcrypt numbers will drift upward. Argon2id rate is heavily
  parameter-dependent.
- **Detection is heuristic.** Some weak passwords will not be flagged; some
  strong-looking ones may be underestimated by a lucky pattern match.
- **Keyboard walks are horizontal-only.** The `KeyboardDetector` recognizes
  same-row horizontal steps (across lowercase and shifted rows) plus
  same-key case toggles. Diagonal walks (e.g. `1qaz`, `qaz`, `Zaq1`) and
  mixed-case walks (e.g. `qWe`) are NOT detected; `1qaz` happens to be caught
  by the common-password list, but diagonal structure itself is not modeled.
- **Bundled list is small.** ~10k entries is far below the size of real
  breached-credential corpora (hundreds of millions).
- **No guarantee.** A password that scores "centuries" here is not
  necessarily safe; a unique, high-entropy password per site plus 2FA is the
  only sound defense.
