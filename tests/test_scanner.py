from pathlib import Path

import pytest

from vulnsift.scanner import ScanError, find_semgrep, parse_semgrep_output, run_semgrep

DEMO_APP = Path(__file__).parent.parent / "examples" / "vulnerable_app"


def semgrep_result(path, line, rule, severity="ERROR", message="msg"):
    """Build one result in the shape Semgrep's JSON output uses."""
    return {
        "check_id": rule,
        "path": path,
        "start": {"line": line},
        "end": {"line": line},
        "extra": {"severity": severity, "message": message},
    }


def test_parse_groups_rules_on_the_same_line():
    data = {
        "results": [
            semgrep_result("app.py", 43, "subprocess-injection", "ERROR", "injection"),
            semgrep_result("app.py", 43, "subprocess-shell-true", "WARNING", "shell=True"),
            semgrep_result("app.py", 10, "md5", "WARNING", "weak hash"),
        ]
    }
    findings = parse_semgrep_output(data)

    assert [f.start_line for f in findings] == [10, 43]  # one per location, sorted
    shell = findings[1]
    assert shell.rule_ids == ["subprocess-injection", "subprocess-shell-true"]
    assert shell.messages == ["injection", "shell=True"]
    assert shell.severity == "ERROR"  # keeps the most serious rating
    assert shell.location == "app.py:43"


def test_parse_handles_no_results():
    assert parse_semgrep_output({"results": []}) == []


def test_run_semgrep_rejects_missing_path():
    with pytest.raises(ScanError, match="Path not found"):
        run_semgrep("no/such/folder")


@pytest.mark.skipif(find_semgrep() is None, reason="Semgrep not installed")
def test_run_semgrep_on_demo_app():
    """Runs the real Semgrep (needs internet the first time to download rules)."""
    findings = run_semgrep(str(DEMO_APP))
    flagged_files = {Path(f.path).name for f in findings}

    assert flagged_files == {"app.py"}
    assert len(findings) == 5  # the demo app has 5 flagged spots
    assert all(f.rule_ids and f.messages for f in findings)
