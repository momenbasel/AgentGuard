import io
import json
from unittest.mock import patch

import pytest

from agentguard.cli import main
from agentguard.scanner import Finding, ScanResult


def invoke(monkeypatch, args, stdin=""):
    monkeypatch.setattr("sys.argv", ["agentguard", "scan", *args])
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    with pytest.raises(SystemExit) as exc:
        main()
    return exc.value.code


@pytest.mark.parametrize("as_json", [True, False])
@pytest.mark.parametrize("severity, code", [("HIGH", 2), ("LOW", 0), (None, 0)])
def test_private_input_and_summary(monkeypatch, capsys, as_json, severity, code):
    command = "sample private command"
    result = ScanResult(command, packages_checked=2)
    if severity:
        result.findings.append(
            Finding(severity, "private category", "private package", "private message")
        )
    args = ["--stdin", "--summary-only", "--verbose"]
    if as_json:
        args.append("--json")
    with patch("agentguard.cli.Config.load") as config, patch(
        "agentguard.cli.scan_command", return_value=result
    ) as scan:
        assert invoke(monkeypatch, args, command + "\n") == code
        scan.assert_called_once_with(command, config.return_value)
        assert not config.return_value.verbose
    output = capsys.readouterr()
    assert "private" not in output.out + output.err
    if as_json:
        assert json.loads(output.out) == {
            "summary": {
                "total": int(bool(severity)),
                "max_severity": severity or "NONE",
                "blocked": code == 2,
                "packages_checked": 2,
            }
        }
    else:
        assert "Packages checked: 2" in output.out
        assert f"Highest severity: {severity or 'NONE'}" in output.out


@pytest.mark.parametrize("args", [[], ["--stdin"], ["--stdin", "private"]])
def test_input_errors_do_not_echo_commands(monkeypatch, capsys, args):
    with patch("agentguard.cli.scan_command") as scan:
        assert invoke(monkeypatch, args, "  \n") == 2
        scan.assert_not_called()
    output = capsys.readouterr()
    assert "private" not in output.err
    assert "--stdin" in output.err


def test_standard_json_is_compatible(monkeypatch, capsys):
    with patch("agentguard.cli.Config.load"), patch(
        "agentguard.cli.scan_command", return_value=ScanResult("demo")
    ):
        assert invoke(monkeypatch, ["--json", "demo"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["command"] == "demo"
    assert data["findings"] == []
    assert not data["summary"]["blocked"]


def test_config_errors_hide_input(monkeypatch):
    with patch(
        "agentguard.cli.Config.load",
        side_effect=json.JSONDecodeError("private message", "private config", 1),
    ):
        error = invoke(monkeypatch, ["--stdin"], "private command")
    assert error == "Invalid config JSON at line 1, column 2."
