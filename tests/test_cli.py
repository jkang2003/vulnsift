import pytest

from vulnsift import __version__
from vulnsift.cli import main


def test_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_check_fails_without_api_key(monkeypatch, capsys):
    monkeypatch.setattr("vulnsift.cli.load_dotenv", lambda *args: None)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert main(["check"]) == 1
    assert "ANTHROPIC_API_KEY not set" in capsys.readouterr().out


def test_check_never_prints_key(monkeypatch, capsys):
    monkeypatch.setattr("vulnsift.cli.load_dotenv", lambda *args: None)
    fake_key = "sk-ant-test-not-a-real-key"
    monkeypatch.setenv("ANTHROPIC_API_KEY", fake_key)
    main(["check"])
    assert fake_key not in capsys.readouterr().out
