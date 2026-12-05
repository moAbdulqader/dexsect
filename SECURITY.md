# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `4.1.x` | Yes |
| `4.0.x` | Security fixes only |
| `< 4.0` | No |

## Threat Model & Safe Handling Notice

DexSect analyzes **untrusted third-party Android binaries** (`.apk`, `.xapk`, `.dex`, `.so`, `.xml`, SQLite `.db`, `.js.map`).
* All binary parsers (`axml.py`, `elf.py`, `bundle.py`) are pure Python and enforce bounds/size checks (including Zip Bomb limits and path-traversal guards).
* Embedded SQLite databases are always opened in **read-only URI mode** (`?mode=ro`).
* External tools (`apktool`, `jadx`, `blutter`, `Il2CppDumper`, `hermes-dec`) execute as bounded child processes with configurable `--timeout`. Always run static inspection inside a dedicated VM/container when analyzing potentially hostile malware samples.

## Reporting a Vulnerability

If you discover a security vulnerability in **DexSect** itself (e.g., command injection, path traversal, parser DoS, or unsafe deserialization):

1. **Do not** open a public GitHub Issue.
2. Email the maintainer directly at **`mohammed_abdulqader@proton.me`** (or open a private **GitHub Security Advisory** on the repository).
3. Include reproduction steps, affected file/version, and a minimal proof-of-concept if possible.

We aim to acknowledge reports within **72 hours** and issue a patched release promptly.
