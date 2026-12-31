<p align="center">
  <img src="assets/banner.svg" alt="ctf-compose-hardener banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Kairin666/ctf-compose-hardener/actions/workflows/ci.yml"><img src="https://github.com/Kairin666/ctf-compose-hardener/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Kairin666/ctf-compose-hardener/releases/tag/v0.3.0"><img src="https://img.shields.io/badge/release-v0.3.0-0d9488.svg" alt="Release"></a>
  <img src="https://img.shields.io/badge/rules-CH001--CH020-2563eb.svg" alt="Rules">
  <img src="https://img.shields.io/badge/SARIF-2.1.0-4f46e5.svg" alt="SARIF">
  <img src="https://img.shields.io/badge/dependencies-zero-16a34a.svg" alt="Zero Deps">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-slate.svg" alt="MIT"></a>
</p>

<p align="center">
  <b>Static security linter, A–F posture scorer, SARIF 2.1.0 exporter, and hardening overlay generator for CTF & security-range <code>docker-compose.yml</code> files.</b><br>
  <a href="README.zh-CN.md">简体中文</a> · <a href="ROADMAP.md">Roadmap</a> · <a href="CONTRIBUTING.md">Contributing</a>
</p>

---

## Why This Exists

Public CTF and security-lab repositories routinely ship `docker-compose.yml` files with `privileged: true`, host namespace sharing, `0.0.0.0` port exposure, writable root filesystems, hardcoded flags/tokens, or missing `mem_limit`/`pids_limit`. Running them without preflight hardening risks host escapes and noisy-neighbor outages.

`ctf-compose-hardener` catches **20 container isolation issues (`CH001–CH020`)** in milliseconds, works with **zero dependencies**, emits **GitHub Code Scanning SARIF 2.1.0** or inline PR annotations, and generates a non-destructive hardening overlay.

## Workflow

```mermaid
flowchart LR
    A["docker-compose.yml"] --> B["Zero-Dep Parser"]
    B --> C["20 Security Rules (CH001-CH020)"]
    C --> D["Ignore Baseline (.json)"]
    D --> E["Posture Score (0-100 / A-F)"]
    E --> F["Text / JSON / SARIF / GitHub Annotations"]
    B --> G["Hardening Overlay Generator"]
```

## Drop-in GitHub Action

```yaml
- uses: Kairin666/ctf-compose-hardener@v0.3.0
  with:
    target: challenges/
    format: github   # text | json | sarif | github
    fail-on: high    # none | low | medium | high | critical
```

## CLI Quickstart

```bash
git clone https://github.com/Kairin666/ctf-compose-hardener.git
cd ctf-compose-hardener
pip install -e .

# Human-readable scan with A-F posture score
compose-harden scan examples/insecure-compose.yml

# Export SARIF 2.1.0 for GitHub Code Scanning
compose-harden scan challenges/ --format sarif --out results.sarif --fail-on high

# Apply a JSON baseline suppression file
compose-harden scan challenges/ --ignore-file .compose-harden-ignore.json

# Generate a non-destructive hardened override snippet
compose-harden overlay examples/insecure-compose.yml --out docker-compose.hardened.yml
```

## Real Example Output

```text
Posture: 0/100 (Grade F) · 14 finding(s) across 1 file(s)
  [CRITICAL] CH001 examples/insecure-compose.yml (web): Container runs in privileged mode.
  [CRITICAL] CH002 examples/insecure-compose.yml (web): Container shares a host namespace (network/pid/ipc).
  [CRITICAL] CH003 examples/insecure-compose.yml (web): Mounts the Docker socket inside the container.
  [HIGH    ] CH011 examples/insecure-compose.yml (web): Environment variable `APP_FLAG` appears to contain a hardcoded literal.
  [MEDIUM  ] CH004 examples/insecure-compose.yml (web): Port `8080:8080` is not explicitly bound to loopback.
  [MEDIUM  ] CH005 examples/insecure-compose.yml (web): Root filesystem is writable (`read_only: true` not set).
  ...
```

## Complete Rule Set (CH001–CH020)

| ID | Severity | Check |
| :--- | :--- | :--- |
| `CH001` | critical | `privileged: true` |
| `CH002` | critical | Host namespaces (`network_mode` / `pid` / `ipc: host`) |
| `CH003` | critical/high | `docker.sock` or sensitive host root mounts |
| `CH004` | medium | Ports not bound to loopback (`127.0.0.1` / `[::1]`) |
| `CH005` | medium | Missing `read_only: true` |
| `CH006` | medium | Missing `cap_drop: [ALL]` |
| `CH007` | medium | Missing `no-new-privileges:true` |
| `CH008` | low | Missing `mem_limit` / resource limit |
| `CH009` | low | Missing `pids_limit` |
| `CH010` | low | Runs as root or omits `user:` |
| `CH011` | high | Hardcoded secret-like literal in `environment:` |
| `CH012` | low | Unpinned `:latest` or tagless image |
| `CH013` | low | Writable bind/volume mount (missing `:ro`) |
| `CH014` | low | Missing CPU quota (`cpus:`) |
| `CH015` | high | Dangerous `cap_add` (`SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, etc.) |
| `CH016` | high | `seccomp=unconfined` or `apparmor=unconfined` |
| `CH017` | medium | `tmpfs` missing `noexec,nosuid` |
| `CH018` | high | Host hardware passthrough via `devices:` |
| `CH019` | high | `userns_mode: host` |
| `CH020` | low | Missing `healthcheck:` |

## Part of the Open Security & Agent Tooling Suite

**[trace-boundary-eval](https://github.com/Kairin666/trace-boundary-eval)** · **[ctf-compose-hardener](https://github.com/Kairin666/ctf-compose-hardener)** · **[sbom-license-gate](https://github.com/Kairin666/sbom-license-gate)** · **[ctf-workflow-spec](https://github.com/Kairin666/ctf-workflow-spec)** · **[semgrep-ctf-owasp2025](https://github.com/Kairin666/semgrep-ctf-owasp2025)** · **[redacted-secret-fixtures](https://github.com/Kairin666/redacted-secret-fixtures)**

## License

MIT — see [LICENSE](LICENSE).
