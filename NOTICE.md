# NOTICE

This product includes bundled data and references methodology from the
following sources.

## SecLists — bundled common-password list

The bundled file `src/cracktime/data/common_passwords.txt` is derived from
SecLists (`Passwords/Common-Credentials/10k-most-common.txt`), specifically
the 10,000 most-common passwords list.

- Source: <https://github.com/danielmiessler/SecLists>
- Path: `Passwords/Common-Credentials/10k-most-common.txt`
- License: MIT License (see below)
- Copyright (c) Daniel Miessler and SecLists contributors.

The file is reproduced verbatim (one lowercase password per line) and is read
at runtime via `importlib.resources`. It is bundled for offline use and is
**dual-use data**; it is included solely so the estimator can flag common
passwords. No network access is performed to retrieve it.

### MIT License (SecLists)

```
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in
all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
THE SOFTWARE.
```

## Methodology references

This project is inspired by, but does not include code from, the following
works (cited in `METHODOLOGY.md` and in source comments):

- hashcat (MIT), benchmark mode `hashcat -b` — <https://hashcat.net/wiki/>
- Gosney 2012 (~350 GH/s NTLM, 25-GPU cluster), ZDNet, Dec 2012.
- Wheeler & Wolchok, "zxcvbn: Low-Budget Password Strength Estimation" —
  <https://dropbox.github.io/zxcvbn/>
- RFC 9106 (Argon2).
- NIST SP 800-63B.

## Project license

The `cracktime` source code is licensed under the MIT License.
