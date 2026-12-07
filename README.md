# LockCheck

Zero-dependency lockfile integrity, insecure-registry, and git-ref pinning analyzer for `package-lock.json`, `pnpm-lock.yaml`, `poetry.lock`, and `Cargo.lock`.

## Features

- **`http://` registry / tarball detection (`LC001`)** — Flags non-HTTPS `resolved` / `url` / `source` entries.
- **Missing integrity hash detection (`LC002`)** — Flags `package-lock.json` packages missing `integrity` (`sha512-`/`sha256-`) digests.
- **Unpinned git branch dependencies (`LC003`)** — Flags `git+...#main`, `#master`, or `#HEAD` instead of commit SHAs.
- **CI-ready** — Emits `--json`, `--markdown` PR tables, and `--fail-on high|medium|low`.

## Installation

```bash
pip install -e .
```

## Usage

```bash
lockcheck scan . --fail-on high --json
```
