"""Step 2: run Semgrep on a folder and turn its output into Finding objects."""

import json
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

# Semgrep's recommended rule set plus its Python rules. Broad and fairly
# noisy, which is the situation VulnSift is built for.
DEFAULT_CONFIGS = ("p/default", "p/python")


class ScanError(Exception):
    """Semgrep couldn't run or its output couldn't be read."""


@dataclass
class Finding:
    """One flagged location in the code.

    Several Semgrep rules often flag the same line (e.g. three different
    "shell injection" rules). We group those into one Finding so the AI is
    asked about each location once instead of once per rule.
    """

    path: str
    start_line: int
    end_line: int
    rule_ids: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    severity: str = "INFO"  # Semgrep's own rating: ERROR, WARNING, or INFO

    @property
    def location(self) -> str:
        return f"{self.path}:{self.start_line}"


def find_semgrep() -> str | None:
    """Find the semgrep executable, including in this Python's environment
    (e.g. .venv/bin) when that environment isn't activated."""
    beside_python = Path(sys.executable).parent / "semgrep"
    if beside_python.is_file():
        return str(beside_python)
    return shutil.which("semgrep")


# Higher number = more serious, so we keep the most serious rating in a group.
_SEVERITY_RANK = {"INFO": 0, "WARNING": 1, "ERROR": 2}


def parse_semgrep_output(data: dict) -> list[Finding]:
    """Turn Semgrep's JSON output into Findings, one per flagged location."""
    groups: dict[tuple[str, int, int], Finding] = {}

    for result in data.get("results", []):
        key = (result["path"], result["start"]["line"], result["end"]["line"])
        finding = groups.setdefault(
            key, Finding(path=key[0], start_line=key[1], end_line=key[2])
        )
        extra = result.get("extra", {})
        severity = extra.get("severity", "INFO")
        message = extra.get("message", "").strip()

        if result["check_id"] not in finding.rule_ids:
            finding.rule_ids.append(result["check_id"])
        if message and message not in finding.messages:
            finding.messages.append(message)
        if _SEVERITY_RANK.get(severity, 0) > _SEVERITY_RANK.get(finding.severity, 0):
            finding.severity = severity

    return sorted(groups.values(), key=lambda f: (f.path, f.start_line))


def run_semgrep(target: str, configs: tuple[str, ...] = DEFAULT_CONFIGS) -> list[Finding]:
    """Run Semgrep on `target` (a file or folder) with the given rule sets
    and return its findings."""
    semgrep = find_semgrep()
    if not semgrep:
        raise ScanError("Semgrep not found. Install it with: pip install semgrep")
    if not Path(target).exists():
        raise ScanError(f"Path not found: {target}")

    config_args = [arg for config in configs for arg in ("--config", config)]
    result = subprocess.run(
        # --metrics off: don't send usage data to Semgrep's servers.
        [semgrep, "scan", *config_args, "--json", "--quiet", "--metrics", "off", target],
        capture_output=True,
        text=True,
    )
    # Semgrep exits 0 on success (findings or not). Anything else is a failure.
    if result.returncode != 0:
        detail = result.stderr.strip()[-500:] or result.stdout.strip()[-500:]
        raise ScanError(f"Semgrep failed (exit code {result.returncode}): {detail}")

    try:
        data = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise ScanError(f"Couldn't read Semgrep's output: {error}") from error

    return parse_semgrep_output(data)
