"""ctf-compose-hardener package exports (v0.2.0)."""

from .parser import parse_compose_yaml
from .rules import (
    Finding,
    compute_posture,
    generate_hardening_overlay,
    load_ignores,
    scan_compose_file,
    to_github_annotations,
    to_sarif,
)

__all__ = [
    "Finding",
    "compute_posture",
    "generate_hardening_overlay",
    "load_ignores",
    "parse_compose_yaml",
    "scan_compose_file",
    "to_github_annotations",
    "to_sarif",
]
__version__ = "0.3.0"
