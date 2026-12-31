# ctf-compose-hardener

[![CI](https://github.com/Kairin666/ctf-compose-hardener/actions/workflows/ci.yml/badge.svg)](https://github.com/Kairin666/ctf-compose-hardener/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-0f766e.svg)](https://www.python.org/)
[![Dependencies: None](https://img.shields.io/badge/dependencies-zero-2563eb.svg)](#quickstart)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Zero-dependency security linter, **SARIF 2.1.0** exporter, and hardening overlay generator for **CTF and security-range `docker-compose.yml` files**.

[中文文档](README.zh-CN.md)

## Quickstart

```bash
pip install -e .

# Lint a file or directory
compose-harden scan examples/insecure-compose.yml

# Export SARIF for GitHub Code Scanning
compose-harden scan challenges/ --format sarif --out results.sarif --fail-on high

# Generate a non-destructive hardening overlay
compose-harden overlay examples/insecure-compose.yml --out docker-compose.hardened.yml
```

## Rules (CH001–CH012)

| ID | Severity | Check |
| :--- | :--- | :--- |
| `CH001` | critical | `privileged: true` |
| `CH002` | critical | Host namespaces (`network_mode/pid/ipc: host`) |
| `CH003` | critical/high | `docker.sock` or sensitive host root mounts |
| `CH004` | medium | Ports not explicitly bound to `127.0.0.1` |
| `CH005` | medium | Missing `read_only: true` |
| `CH006` | medium | Missing `cap_drop: [ALL]` |
| `CH007` | medium | Missing `no-new-privileges:true` |
| `CH008` | low | Missing memory limit |
| `CH009` | low | Missing `pids_limit` |
| `CH010` | low | Running as root / omitted `user:` |
| `CH011` | high | Literal secret-like env vars |
| `CH012` | low | Unpinned `:latest` or tagless images |

## License

MIT — see [LICENSE](LICENSE).
