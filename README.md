![osint-footprint-checker banner](assets/banner.svg)

# osint-footprint-checker

[![CI](https://github.com/gravion-ux/osint-footprint-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/gravion-ux/osint-footprint-checker/actions/workflows/ci.yml) [![CodeQL](https://github.com/gravion-ux/osint-footprint-checker/actions/workflows/codeql.yml/badge.svg)](https://github.com/gravion-ux/osint-footprint-checker/actions/workflows/codeql.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)


Scores the public footprint of an asset **you own** — security.txt,
security headers, SPF/DMARC, dangling CNAMEs and TLS posture — from a JSON
snapshot, and prints the fix for every finding.

Applied coursework: the same public signals an OSINT analyst reads about a
target are the signals you should audit on your own assets first.
Snapshot-based and offline; it performs no probing of third-party systems.

## Install

```bash
pip install -e .
```

Requires Python 3.11+.

## Usage

```bash
osint-footprint-checker snapshot.json
osint-footprint-checker snapshot.json --format json
```

Snapshot shape: `security_txt` (bool), `headers` (map), `dns`
(`spf`, `dmarc`, optional `dangling_cname`), `tls` (`versions`,
`days_to_expiry`).

## Tests

```bash
pytest
```

## License

MIT

## How it works

You supply a JSON snapshot of your own asset's public signals
(security.txt presence, security headers, SPF/DMARC records, dangling
CNAMEs, TLS versions and expiry). The checker scores each signal,
explains the exposure it creates, and prints the fix, so an owner can
close the same gaps an OSINT analyst would read first.

## Scope and limitations

- Offline and snapshot-based: the tool performs no probing of
  third-party systems and makes no network requests.
- Scores reflect the snapshot you supply; stale snapshots produce stale
  advice.
- Audit assets you own or are authorised to assess.

## Development

```bash
pip install -e .
pytest
```

CI and CodeQL run on every push and pull request. See
[CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidance and
[SECURITY.md](SECURITY.md) for the security policy.
