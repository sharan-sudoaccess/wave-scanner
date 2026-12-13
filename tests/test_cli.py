"""CLI gates: authorization, scope pre-flight, output location."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tests.mockserver import MockResponse, MockServer
from wavescan import cli
from wavescan.core.config import ScanConfig
from wavescan.core.evidence import Finding
from wavescan.modules import BaseModule, Target


class EchoModule(BaseModule):
    """Test double: fetches the target and reports a fixed finding."""

    name = "echo"
    description = "test module"
    vuln_class = "test"

    def run(self, target: Target, config: ScanConfig) -> list[Finding]:
        resp = self.client.get(target.url)
        return [Finding(vuln_class="test", severity="low", confidence=0.9, url=target.url,
                        parameter=None, payload=None, evidence=f"status {resp.status}",
                        reproduction_steps=[f"GET {target.url}"], module=self.name)]


@pytest.fixture
def with_echo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "available_modules", lambda: {"echo": EchoModule})


def run(*argv: str) -> int:
    return cli.main(list(argv))


def test_refuses_without_authorization_flag(mock_server: MockServer, with_echo: None, capsys) -> None:
    code = run("scan", "-t", mock_server.url, "--scope", "127.0.0.1", "--allow-private")
    assert code == cli.EXIT_REFUSED
    assert mock_server.requests == []
    err = capsys.readouterr().err
    assert "authorized security testing only" in err
    assert "--i-have-authorization" in err


def test_refuses_target_outside_scope(mock_server: MockServer, with_echo: None) -> None:
    code = run("scan", "-t", mock_server.url, "-t", "http://8.8.8.8/",
               "--scope", "127.0.0.1", "--allow-private", "--i-have-authorization")
    assert code == cli.EXIT_REFUSED
    assert mock_server.requests == []  # pre-flight fails before ANY target is touched


def test_refuses_localhost_without_allow_private(mock_server: MockServer, with_echo: None) -> None:
    code = run("scan", "-t", mock_server.url, "--scope", "127.0.0.1", "--i-have-authorization")
    assert code == cli.EXIT_REFUSED
    assert mock_server.requests == []


def test_refuses_output_inside_package(mock_server: MockServer, with_echo: None) -> None:
    pkg_dir = Path(cli.__file__).parent
    code = run("scan", "-t", mock_server.url, "--scope", "127.0.0.1", "--allow-private",
               "--i-have-authorization", "-o", str(pkg_dir / "out"))
    assert code == cli.EXIT_REFUSED
    assert not (pkg_dir / "out").exists()


def test_unknown_module_refused(mock_server: MockServer, with_echo: None) -> None:
    code = run("scan", "-t", mock_server.url, "--scope", "127.0.0.1", "--allow-private",
               "--i-have-authorization", "-m", "nope")
    assert code == cli.EXIT_REFUSED


def test_authorized_in_scope_scan_writes_json(mock_server: MockServer, with_echo: None, tmp_path: Path) -> None:
    mock_server.route("/", MockResponse())
    out = tmp_path / "reports"
    code = run("scan", "-t", mock_server.url + "/", "--scope", "127.0.0.1", "--allow-private",
               "--i-have-authorization", "--rate", "1000", "-o", str(out))
    assert code == cli.EXIT_OK
    [report_file] = out.glob("wave-report-*.json")
    report = json.loads(report_file.read_text())
    assert report["summary"]["total"] == 1
    assert report["findings"][0]["evidence"] == "status 200"
    assert len(mock_server.requests) == 1


def test_modules_command_lists_implemented(capsys) -> None:
    assert run("modules") == cli.EXIT_OK
    assert "xss" in capsys.readouterr().out


def test_bare_invocation_non_tty_errors_without_hanging(
    monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    # No subcommand in a non-interactive context must print usage and exit
    # non-zero WITHOUT prompting (a prompt here would hang a pipe/CI run).
    monkeypatch.setattr(cli, "_stdio_is_tty", lambda: False)
    with pytest.raises(SystemExit) as exc:
        cli.main([])
    assert exc.value.code == cli.EXIT_REFUSED
    assert "usage:" in capsys.readouterr().err


def test_bare_invocation_tty_launches_interactive(monkeypatch: pytest.MonkeyPatch) -> None:
    # No subcommand on a terminal routes to the interactive menu (stubbed here so
    # the test never actually blocks on input).
    monkeypatch.setattr(cli, "_stdio_is_tty", lambda: True)
    monkeypatch.setattr("wavescan.interactive.run_interactive", lambda: 0)
    assert cli.main([]) == 0
