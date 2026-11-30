import subprocess
import sys

import pytest

from src.core.scope_guard import ScopeViolationError
from src.tools.fuxploider_wrapper import run_fuxploider


def test_scan_uses_noninteractive_input_and_exposes_scanner_logs(monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(
            command, 0, stdout="banner\nFound entry points: []\n",
            stderr="INFO \x1b[32mExtension pdf seems valid for this form.\x1b[0m\n",
        )

    monkeypatch.setattr(subprocess, "run", run)
    result = run_fuxploider("http://localhost:3000", "/file-upload")

    command, kwargs = calls[0]
    assert kwargs["input"] == "y\n"
    assert "--true-regex" not in command
    assert "Extension pdf seems valid" in result["stdout"]
    assert "Found entry points" in result["stdout"]
    assert result["success"] is True
    assert result["stderr"].startswith("INFO")
    assert "\x1b" not in result["stdout"]


def test_script_installation_uses_its_own_working_directory(monkeypatch, tmp_path):
    script = tmp_path / "fuxploider.py"
    script.write_text("")
    monkeypatch.setenv("FUXPLOIDER_PATH", str(script))

    def run(command, **kwargs):
        assert command[:2] == [sys.executable, str(script)]
        assert kwargs["cwd"] == str(tmp_path)
        return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

    monkeypatch.setattr(subprocess, "run", run)
    assert run_fuxploider("http://localhost:3000", "/file-upload")["success"]


def test_tool_failure_has_diagnostic(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 2, stdout="", stderr="unrecognized argument"
        ),
    )
    result = run_fuxploider("http://localhost:3000", "/file-upload")
    assert not result["success"]
    assert result["error"]
    assert "unrecognized argument" in result["stdout"]


def test_zero_exit_with_no_valid_extensions_is_reported(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, stdout="", stderr="ERROR No valid extension found.\n"
        ),
    )
    result = run_fuxploider("http://localhost:3000", "/file-upload")
    assert not result["success"]
    assert "No valid extension found" in result["error"]


def test_timeout_preserves_partial_logs(monkeypatch):
    def run(command, **kwargs):
        raise subprocess.TimeoutExpired(command, 180, output=b"partial", stderr=b"progress")

    monkeypatch.setattr(subprocess, "run", run)
    result = run_fuxploider("http://localhost:3000", "/file-upload")
    assert result["error"] == "timeout"
    assert "partial" in result["stdout"]
    assert "progress" in result["stdout"]


def test_missing_executable_reports_error(monkeypatch):
    def run(command, **kwargs):
        raise FileNotFoundError("missing executable")

    monkeypatch.setattr(subprocess, "run", run)
    result = run_fuxploider("http://localhost:3000", "/file-upload")
    assert not result["success"]
    assert "missing executable" in result["error"]


def test_real_subprocess_receives_prompt_answer(monkeypatch, tmp_path):
    script = tmp_path / "fuxploider.py"
    script.write_text(
        "import pathlib, sys\n"
        "assert pathlib.Path.cwd() == pathlib.Path(__file__).parent\n"
        "assert input() == 'y'\n"
        "print('extension detected', file=sys.stderr)\n"
        "print('payload testing complete')\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("FUXPLOIDER_PATH", str(script))
    result = run_fuxploider("http://localhost:3000", "/file-upload")
    assert result["success"]
    assert "extension detected" in result["stdout"]
    assert "payload testing complete" in result["stdout"]


@pytest.mark.parametrize("endpoint", ["//example.com/upload", "http://example.com/upload"])
def test_rejects_nonlocal_form_action(monkeypatch, endpoint):
    def run(*args, **kwargs):
        pytest.fail("out-of-scope command must not run")

    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(ScopeViolationError):
        run_fuxploider("http://localhost:3000", endpoint)
