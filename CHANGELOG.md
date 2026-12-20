# Changelog

User-facing strings are a public surface: firmauy-desktop translates them by their exact text. An
entry that adds, changes or removes one lists it verbatim, with `{placeholders}` where the text is
filled in at run time.

## 1.22.2

No code changes. Four dependencies are required at the versions that fix security advisories their
maintainers have published. None of these advisories was in GitHub's advisory database yet, so no
Dependabot alert or `pip-audit` run reported them.

- `pyhanko` is required at 0.38.2 or later; it was 0.35.1. One advisory bears on what `verify`
  answers about a PDF. `verify` requires a signature to cover the whole file, and pyhanko could
  report a signature as covering it when it did not, so a file with bytes outside the signature
  could come back `VALID` instead of `INDETERMINATE` (GHSA-639c-rx63-qgmx). Three are denial of
  service on a crafted PDF (GHSA-645q-4pcj-hw38, GHSA-jwpv-5xfq-39jq, GHSA-w7fh-vvfp-fggg).
  GHSA-2gpw-4g6f-fwm2 hides a change from DocMDP validation, which `verify` does not rely on: a
  revision added after the signature already makes it answer `INDETERMINATE`.
- `pyhanko-certvalidator` is required at 0.33.1 or later; it was 0.32.0. When revocation is
  checked (`--check-revocation`), an OCSP response with a forged responder could pass a revoked
  certificate as good (GHSA-39j8-2236-p86v), and a crafted chain could make path validation take
  quadratic time (GHSA-cmqx-pgqj-365f). Its blind SSRF in the built-in fetchers
  (GHSA-xwjg-jj2x-8xp3, which names pyhanko too) does not reach firmauy: every fetch goes through
  `outbound.py`, which checks each destination first.
- `urllib3` is required at 2.8.1 or later; it was 2.8.0. Two of its advisories are on the streaming
  read that `outbound.py` uses for the TSA response and the revocation fetches: a negative chunk
  size (GHSA-3964-798m-7ccq) and a multi-member gzip body that repeats data until memory runs out
  (GHSA-8qhf-47q9-4g2j). The other two need urllib3 to follow a redirect itself, which firmauy
  never lets it do (GHSA-rhw4-jf8v-p749), or brotlicffi, which firmauy does not install
  (GHSA-c576-wqhc-7pm8).
- `lxml` is required at 6.2.0 or later; it was 6.1.1. None of its three advisories reaches
  firmauy, which parses with `load_dtd=False` and uses no XPath, XSLT, `iterparse`,
  `XMLPullParser` or `xmlfile()` (GHSA-p8vp-2pg3-qf7w, GHSA-27mw-m39x-fm32, GHSA-23p9-v872-36p9).
  The floor rises anyway, as cryptography's did in 1.14.3, so that an install of firmauy does not
  keep a version that has them.
- The lock moves urllib3 to 2.8.1. It already held the other three at or above their new floors.

## 1.22.1

Documentation only; no code changes. The DeepWiki badge in the README is now drawn by Shields.io,
since GitHub stopped showing the one deepwiki.com serves; this release exists so that the PyPI page
shows it too. It is also the first release published with attestations: PyPI lists, for each file,
the repository and workflow that uploaded it.

## 1.22.0

### `fetch-identity` and `fetch-photo` report a failure as JSON

With `--json` or `--json-pretty`, a failure of `fetch-identity` or `fetch-photo` is now reported as
the JSON error object on stdout, the one the signing and verify commands report:

```json
{"schema_version": 2, "ok": false, "error_code": "card_not_found", "error": "No card found in reader \"ACS ACR39U 00 00\". Insert the cédula and try again."}
```

Until now the two commands ignored the flag when they failed: the red `Error: ...` line went to
stderr and stdout stayed empty, so a script had nothing to parse. Under `--json` that line is no
longer printed: a script that read it from stderr has to read `error` from stdout instead. The
exit code is still `1`.

- `error_code` is `reader_not_found`, `card_not_found`, `invalid_argument`, or `operation_failed`
  for anything else, such as a card that fails a command, or more than one reader and no
  `--reader`.
- The object is a single line, also with `--json-pretty`.
- `fetch-photo --json` with a file path or `-` is reported the same way, as `invalid_argument`.
  Its message is the same as before.
- Without `--json` the output is the same as before. The one exception is an error that carries
  no message: the line now ends with the name of its class, where it used to end at `Error:`.

### Reading files from the card

Both changes apply wherever firmauy reads a file from the cédula over PC/SC: `fetch-identity`,
`fetch-photo`, `firmauy.api.fetch_identity()` and the certificate that `--native` reads.

- **A `61 xx` answer to READ BINARY is followed.** A reader stack may answer READ BINARY with
  `61 xx` and hand over the data through GET RESPONSE (T=0). firmauy did not ask for it, and the
  read failed with `READ BINARY @{offset} failed: 61 {xx}`. It now collects the data, as it
  already did for SELECT and for the signature. A card that answers `90 00` is sent the same
  commands as before.
- **A response that never ends is refused.** A card or reader that keeps answering `61 xx` with
  more data used to hold the command for ever. A response collected through GET RESPONSE is now
  refused once it passes 4096 bytes, sixteen times the longest one firmauy asks for, the 256-byte
  signature. The limit also covers SELECT and the signature of `--native`.

#### New string

- `GET RESPONSE chain exceeded 4096 bytes.`
  (the error of a command that talks to the card over PC/SC, when a response passes the limit)

No other string was added, changed or removed.

### No DSA warning from pyHanko

cryptography 51 (2026-12-02) deprecated DSA and warns wherever one of its DSA types is imported.
pyHanko imports one as it loads. So with cryptography 51, which a new install gets, every firmauy
command began by printing this on stderr:

```
.../pyhanko/sign/signers/pdf_cms.py:20: CryptographyDeprecationWarning: DSA is deprecated and support will be removed in a future release. Use a more modern signature algorithm.
```

firmauy signs with the cédula's RSA key and has no DSA path, so the warning asked nothing of a
firmauy user. It is no longer shown when pyHanko raises it. Raised from anywhere else it is still
shown, and no other warning is filtered. The filter is added when `firmauy` is imported, so it
holds for the Python API as well.

### Dependencies and tests

- `pyhanko-certvalidator` is required at 0.32.0 or later; it was 0.31.1. It is the oldest version
  the test suite passes on.
- The lock moves to cryptography 51.0.1, the version a new install gets, so CI tests it.
  cryptography 50.0.0 is still the oldest one supported.
- The reader commands are tested against a simulated PC/SC reader and cédula, on Linux and on
  Windows. No test needs a reader or a card.
- CI also tests the lowest versions of the direct dependencies that `pyproject.toml` allows, and
  runs every Monday against the newest releases of the dependencies.

## 1.21.1

Documentation only; no code changes. The README and the usage guide now say that firmauy runs on
Linux or Windows (x64), which has been the case since 1.21.0, and name the Smart Card service where
they used to assume `pcscd`. This release exists so that the PyPI page says the same.

## 1.21.0

### Python 3.10 is no longer supported

firmauy now requires Python 3.11 or newer (`requires-python = ">=3.11"`). pip and uv will not
install 1.21.0 on Python 3.10; there, they keep resolving to 1.20.0. CI no longer tests 3.10.

### Windows support

Signing, `doctor` and the native PC/SC backend now work on Windows (x64). Linux behaviour, output and
strings are unchanged. macOS is not covered by this release.

- **Signed output is written on Windows.** Every signature used to fail at the commit, after the
  PIN had been entered and the card had signed: on Windows `os` has no `O_CLOEXEC`, `O_NOFOLLOW` or
  `O_NONBLOCK`, and Windows will not rename, link or delete a file that is still open. The staging
  file is now closed before the commit and before any cleanup, and no `.firmauy-*.part` is left
  behind after a failure. The cleanup waits up to a second for another program, such as a virus
  scanner, to let go of the staging file. Staging and input files are opened with `O_BINARY`, so no
  `\n` becomes `\r\n` on the way.
- **The guarantees that hold on Windows:** the commit is atomic, a symlink at the output is
  replaced rather than written through, and `overwrite=False` still refuses an existing file, a
  file that appears while signing, and a dangling symlink (`os.link` on NTFS). On FAT32 and exFAT,
  which have no hard links, the same reservation fallback as on Linux is used. `--input-dir` still
  refuses a file that was swapped for another file or a link after it was listed.
- **What Windows gives up:** there is no POSIX access control. The signed file inherits its folder's
  NTFS permissions like any new file there, nothing is carried over from a file it replaces, and
  there is no 0600 window while it is written. So on Windows `OutputAccessControlError` and
  `OutputCommittedError` are never raised, and the `chmod u+r` advice never appears.
- **`DEFAULT_PKCS11_LIB`** on Windows is `%ProgramFiles%\Thales\Classic Client\BIN\gclib.dll`
  (Thales Classic Client), so a 64-bit Python gets the 64-bit module. Unchanged elsewhere:
  `/usr/lib/pkcs11/libgclib.so`.
- **The national CA cache** lives in `%LOCALAPPDATA%\firmauy\national-ca` on Windows. Unchanged
  elsewhere: `$XDG_CACHE_HOME/firmauy/national-ca`, or `~/.cache/firmauy/national-ca`.
- **`doctor` checks the Smart Card service (SCardSvr)** on Windows instead of pcscd. The check
  passes when PC/SC can list readers. A stopped service is not a finding: Windows starts it when a
  reader is plugged in. No check suggests a Linux command on Windows.
- CI runs the suite on `windows-latest` with Python 3.11 and 3.14.

#### New strings (Windows only)

`doctor` row, shown on Windows in place of `pcscd running`:

- `Smart Card service available`

Its detail on a WARN is the PC/SC error as pyscard reports it.

`doctor` fix texts:

- `Connect the reader; Windows starts the Smart Card service (SCardSvr) on its own.`
  (`Smart Card service available`, and `PC/SC reader detected` when listing readers fails)
- `Connect a reader and check that Windows lists it under "Smart card readers" in Device Manager.`
  (`PC/SC reader detected`, none found)
- `Install Thales Classic Client (the cédula middleware), or pass --pkcs11-lib.`
  (`PKCS#11 module present`)
- `A 64-bit Python cannot load the 32-bit gclib.dll. Use the 64-bit one: {default module path}`
  (`PKCS#11 module present` for a path under `Program Files (x86)`, and `PKCS#11 module loads` for
  a 32-bit module, recognised by its PE header)
- `Insert the cédula and check the reader connection / Smart Card service.`
  (`cédula token detected`)

Errors and messages:

- `PC/SC reader support (pyscard) could not be loaded. Reinstall firmauy.`
- `Could not reach the Smart Card service ({error}). Connect the reader; Windows starts the Smart Card service (SCardSvr) on its own.`
- `No PC/SC readers found. Is a reader connected?` (also printed by `list-readers`)

#### Strings no longer shown on Windows

All are unchanged on Linux.

- The `pcscd running` row, with its details `installed but not running` and `not found` and its
  fixes `Start it: sudo systemctl enable --now pcscd` and
  `Install the smart-card stack: sudo pacman -S pcsclite ccid`
- `Install the middleware (Arch: yay -S cedula-uruguay-pkcs11), or pass --pkcs11-lib.`
- `Insert the cédula and check the reader connection / pcscd.`
- `Install the smart-card stack (sudo pacman -S pcsclite ccid) and start pcscd.`
- `Connect a reader and make sure pcscd is running.`
- `PC/SC reader support could not be loaded. Install the smart-card stack and start pcscd (Arch: sudo pacman -S pcsclite ccid; sudo systemctl enable --now pcscd).`
- `Could not reach the PC/SC daemon ({error}). Is pcscd running? (Arch: sudo systemctl enable --now pcscd)`
- `No PC/SC readers found. Is pcscd running and a reader connected?`

#### Changed strings on Linux

None.
