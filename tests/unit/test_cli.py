from typer.testing import CliRunner

from patchwork.cli import app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "patchwork 0.1.0" in result.output


def test_scan_requires_explicit_authorization() -> None:
    result = runner.invoke(app, ["scan", "https://example.com"])

    assert result.exit_code == 2
    assert "--i-am-authorized" in result.output
    assert "Un scan non autorisé peut être illégal" in result.output


def test_environment_variables_cannot_replace_the_authorization_flag() -> None:
    result = runner.invoke(
        app,
        ["scan", "https://example.com"],
        env={"PATCHWORK_I_AM_AUTHORIZED": "true", "I_AM_AUTHORIZED": "true"},
    )

    assert result.exit_code == 2


def test_authorized_scan_stops_before_reconnaissance() -> None:
    result = runner.invoke(
        app,
        ["scan", "https://example.com", "--i-am-authorized"],
    )

    assert result.exit_code == 3
    assert "aucune requête réseau n'a été envoyée" in result.output
