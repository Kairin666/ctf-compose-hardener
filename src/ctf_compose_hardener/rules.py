"""Security audit rules (CH001-CH020), posture scoring, ignore baseline, and SARIF/GitHub exporters."""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .parser import parse_compose_yaml

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}
SEVERITY_PENALTY = {"low": 3, "medium": 8, "high": 16, "critical": 25}
SECRET_KEY_RE = re.compile(r"(password|secret|token|api[_-]?key|private[_-]?key|flag)", re.I)
DANGEROUS_CAPS = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE", "SYS_MODULE", "NET_RAW"}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    service: str
    file: str
    message: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_env(env: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(env, dict):
        for k, v in env.items():
            pairs.append((str(k), str(v if v is not None else "")))
    elif isinstance(env, list):
        for item in env:
            text = str(item)
            if "=" in text:
                k, v = text.split("=", 1)
                pairs.append((k.strip(), v.strip()))
    return pairs


def _is_loopback_port(spec: str) -> bool:
    s = spec.strip().strip("'\"")
    return s.startswith("127.0.0.1:") or s.startswith("[::1]:") or s.startswith("localhost:")


def load_ignores(path: str | Path | None) -> set[tuple[str, str]]:
    """Load baseline suppressions as (rule_id, service) pairs ('*' wildcard allowed)."""
    if not path:
        return set()
    p = Path(path)
    if not p.is_file():
        return set()
    raw = json.loads(p.read_text(encoding="utf-8"))
    out: set[tuple[str, str]] = set()
    for item in raw.get("ignore", []):
        out.add((str(item.get("rule_id", "")).upper(), str(item.get("service", "*"))))
    return out


def compute_posture(findings: list[Finding]) -> dict[str, Any]:
    """Compute a 0-100 container hardening score and letter grade."""
    score = 100
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        score -= SEVERITY_PENALTY.get(f.severity, 0)
    score = max(0, score)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 65 else "D" if score >= 50 else "F"
    return {"score": score, "grade": grade, "counts": counts}


def scan_compose_file(path: str | Path, ignores: set[tuple[str, str]] | None = None) -> list[Finding]:
    p = Path(path)
    data = parse_compose_yaml(p.read_text(encoding="utf-8"))
    services = data.get("services") or {}
    if not isinstance(services, dict):
        return []
    suppressed = ignores or set()
    findings: list[Finding] = []
    fname = str(p.as_posix())

    for svc_name, cfg in services.items():
        if not isinstance(cfg, dict):
            continue

        def add(rid: str, sev: str, msg: str, rem: str) -> None:
            if (rid.upper(), svc_name) in suppressed or (rid.upper(), "*") in suppressed:
                return
            findings.append(Finding(rid, sev, svc_name, fname, msg, rem))

        if cfg.get("privileged") is True:
            add("CH001", "critical", "Container runs in privileged mode.", "Remove `privileged: true` and grant only specific capabilities.")

        if (
            str(cfg.get("network_mode") or "").lower() == "host"
            or str(cfg.get("pid") or "").lower() == "host"
            or str(cfg.get("ipc") or "").lower() == "host"
        ):
            add("CH002", "critical", "Container shares a host namespace (network/pid/ipc).", "Use an isolated internal bridge network instead.")

        volumes = cfg.get("volumes") or []
        if isinstance(volumes, list):
            for vol in volumes:
                vstr = str(vol)
                if "docker.sock" in vstr:
                    add("CH003", "critical", "Mounts the Docker socket inside the container.", "Remove docker.sock mount to prevent host escape.")
                elif vstr.startswith("/:") or vstr.startswith("/etc:") or vstr.startswith("/proc:"):
                    add("CH003", "high", f"Mounts sensitive host path `{vstr}`.", "Avoid mounting host system directories.")
                elif ":" in vstr and not vstr.endswith(":ro") and ":ro," not in vstr:
                    add("CH013", "low", f"Bind/volume mount `{vstr}` is writable (missing `:ro`).", "Append `:ro` to immutable challenge asset mounts.")

        ports = cfg.get("ports") or []
        if isinstance(ports, list):
            for port in ports:
                pstr = str(port)
                if not _is_loopback_port(pstr):
                    add("CH004", "medium", f"Port `{pstr}` is not explicitly bound to loopback.", "Bind local lab ports to `127.0.0.1:HOST:CONTAINER`.")

        if cfg.get("read_only") is not True:
            add("CH005", "medium", "Root filesystem is writable (`read_only: true` not set).", "Set `read_only: true` and mount `/tmp` via `tmpfs`.")

        cap_drop = [str(c).upper() for c in (cfg.get("cap_drop") or [])] if isinstance(cfg.get("cap_drop"), list) else []
        if "ALL" not in cap_drop:
            add("CH006", "medium", "Container does not drop all Linux capabilities.", "Add `cap_drop: [ALL]`.")

        sec_opt = [str(s).lower() for s in (cfg.get("security_opt") or [])] if isinstance(cfg.get("security_opt"), list) else []
        if not any("no-new-privileges" in s for s in sec_opt):
            add("CH007", "medium", "Missing `no-new-privileges:true` security option.", "Add `security_opt: [no-new-privileges:true]`.")
        if any("seccomp=unconfined" in s or "seccomp:unconfined" in s or "apparmor=unconfined" in s for s in sec_opt):
            add("CH016", "high", "Mandatory sandbox profile disabled (`unconfined`).", "Use default Docker seccomp/AppArmor profiles or a custom allowlist.")

        if "mem_limit" not in cfg and not (isinstance(cfg.get("deploy"), dict) and "resources" in cfg["deploy"]):
            add("CH008", "low", "No explicit memory limit configured.", "Set `mem_limit: 512m`.")

        if "pids_limit" not in cfg:
            add("CH009", "low", "No explicit `pids_limit` configured (fork-bomb risk).", "Set `pids_limit: 128`.")

        user = str(cfg.get("user") or "").strip().lower()
        if user in {"", "0", "root", "0:0"}:
            add("CH010", "low", "Service runs as root (or omits `user:`).", "Run as a dedicated non-root UID/GID (e.g., `1000:1000`).")

        for k, v in _iter_env(cfg.get("environment")):
            if SECRET_KEY_RE.search(k) and v and not v.startswith("${"):
                add("CH011", "high", f"Environment variable `{k}` appears to contain a hardcoded literal.", "Use `${VAR}` substitution from a secret store.")

        image = str(cfg.get("image") or "").strip()
        if image and (image.endswith(":latest") or (":" not in image and "@sha256:" not in image)):
            add("CH012", "low", f"Image `{image}` is unpinned (`:latest` or no tag).", "Pin an explicit version tag or `@sha256:` digest.")

        if "cpus" not in cfg and not (isinstance(cfg.get("deploy"), dict) and "resources" in cfg["deploy"]):
            add("CH014", "low", "No explicit CPU quota (`cpus:`) configured.", "Set `cpus: 1.0` to prevent noisy-neighbor starvation.")

        cap_add = [str(c).upper() for c in (cfg.get("cap_add") or [])] if isinstance(cfg.get("cap_add"), list) else []
        bad_caps = sorted(set(cap_add) & DANGEROUS_CAPS)
        if bad_caps:
            add("CH015", "high", f"Dangerous capability added: {', '.join(bad_caps)}.", "Remove elevated Linux capabilities unless strictly required.")

        tmpfs_list = cfg.get("tmpfs") or []
        if isinstance(tmpfs_list, list):
            for t in tmpfs_list:
                ts = str(t).lower()
                if "noexec" not in ts or "nosuid" not in ts:
                    add("CH017", "medium", f"tmpfs `{t}` missing `noexec,nosuid` flags.", "Mount tmpfs as `/tmp:rw,noexec,nosuid,size=64m`.")

        if cfg.get("devices"):
            add("CH018", "high", "Host hardware device(s) passed through via `devices:`.", "Remove direct device mappings from untrusted challenge containers.")

        if str(cfg.get("userns_mode") or "").lower() == "host":
            add("CH019", "high", "`userns_mode: host` disables user-namespace isolation.", "Remove `userns_mode: host`.")

        if "healthcheck" not in cfg:
            add("CH020", "low", "No `healthcheck:` configured for readiness monitoring.", "Add a lightweight healthcheck for reliable automated replay.")

    return findings


def generate_hardening_overlay(path: str | Path) -> str:
    """Generate a non-destructive docker-compose.hardened.yml override snippet."""
    data = parse_compose_yaml(Path(path).read_text(encoding="utf-8"))
    services = data.get("services") or {}
    lines = ["# Generated by ctf-compose-hardener v0.2.0 (review before applying)", "services:"]
    for svc_name in services:
        lines.extend(
            [
                f"  {svc_name}:",
                "    read_only: true",
                "    tmpfs:",
                "      - /tmp:rw,noexec,nosuid,size=64m",
                "    cap_drop:",
                "      - ALL",
                "    security_opt:",
                "      - no-new-privileges:true",
                "    pids_limit: 128",
                "    mem_limit: 512m",
                "    cpus: 1.0",
                "    networks:",
                "      - challenge_isolated",
                "",
            ]
        )
    lines.extend(["networks:", "  challenge_isolated:", "    internal: true", ""])
    return "\n".join(lines)


def to_github_annotations(findings: list[Finding]) -> str:
    """Emit GitHub Actions workflow command annotations."""
    lines = []
    for f in findings:
        lvl = "error" if f.severity in {"critical", "high"} else "warning" if f.severity == "medium" else "notice"
        lines.append(f"::{lvl} file={f.file},title={f.rule_id} ({f.service})::{f.message} Fix: {f.remediation}")
    return "\n".join(lines) + ("\n" if lines else "")


def to_sarif(findings: list[Finding]) -> dict[str, Any]:
    """Export findings in SARIF 2.1.0 format for GitHub Code Scanning."""
    level_map = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ctf-compose-hardener",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/Kairin666/ctf-compose-hardener",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "note"),
                        "message": {"text": f"[{f.service}] {f.message} Remediation: {f.remediation}"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file}}}],
                    }
                    for f in findings
                ],
            }
        ],
    }
