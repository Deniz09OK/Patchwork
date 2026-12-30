"""The address typed for ``scan``: what is refused, when, and what the messages say."""

import re

import pytest
from typer.testing import CliRunner

import patchwork.cli as cli
from patchwork.models import HttpObservation, ReconObservation
from patchwork.recon.crawler import CrawlResult

runner = CliRunner()
SECRET = "zq7Marker"
EXAMPLE = " Example: https://your-site.example/.\n"
HTTP_ONLY = "The address must start with http:// or https://."
PORT = "The port of the target URL must be between 1 and 65535."
MISTYPED = {
    "": HTTP_ONLY,
    "   ": HTTP_ONLY,
    "lab.example": HTTP_ONLY,
    "www.lab.example": HTTP_ONLY,
    "lab.example:8080/app": HTTP_ONLY,
    "127.0.0.1:8080": HTTP_ONLY,
    "localhost:8080": HTTP_ONLY,
    "http//lab.example": HTTP_ONLY,
    "htp://lab.example": HTTP_ONLY,
    "ftp://lab.example": HTTP_ONLY,
    "http://": "The target URL must contain a host name.",
    "http:///app": "The target URL must contain a host name.",
    "http://[::1": "The target URL is invalid.",
    f"http://admin:{SECRET}@lab.example": "Credentials in the target URL are forbidden.",
    f"admin:{SECRET}@lab.example": HTTP_ONLY,
    f"http://lab.example:99999/?token={SECRET}": PORT,
    "http://lab.example:65536": PORT,
    "http://lab.example:0": PORT,
}
METADATA = ["169.254.169.254", "100.100.100.200", "[fd00:ec2::254]", "224.0.0.1"]


@pytest.fixture(params=["passive", "active-safe"])
def mode(request) -> str:
    return request.param


@pytest.fixture
def collected(monkeypatch) -> list[str]:
    """The addresses given to the crawl, which is replaced."""
    addresses = []

    async def collect(target, **options):
        addresses.append(target)
        page = HttpObservation("https://lab.example/app", 200, (), b"", (), None)
        return CrawlResult((ReconObservation(http=page, cookies=()),))

    monkeypatch.setattr(cli, "_collect", collect)
    return addresses


@pytest.fixture
def names(monkeypatch) -> dict[str, tuple[str, ...]]:
    """The addresses of each name. Sending a request is an error."""
    known = {"localhost": ("127.0.0.1",), "lab.example": ("192.168.1.10",)}

    async def resolve(self, host: str, port: int) -> tuple[str, ...]:
        return known.get(host, (host,))

    def no_network(*arguments, **options):
        raise AssertionError("no request must be sent")

    monkeypatch.setattr("patchwork.safety.policy.HostResolver.resolve", resolve)
    monkeypatch.setattr("httpx.AsyncHTTPTransport.handle_async_request", no_network)
    return known


def scan(target: str, *options: str):
    return runner.invoke(cli.app, ["scan", target, "--i-am-authorized", *options])


# --- An address that cannot be scanned ---


@pytest.mark.parametrize(("typed", "reason"), MISTYPED.items(), ids=ascii)
def test_a_mistyped_address_gives_code_2_a_reason_and_an_example(
    collected, mode, typed, reason
) -> None:
    result = scan(typed, "--allow-private", "--mode", mode)

    assert result.exit_code == 2 and collected == []
    assert result.output == reason + EXAMPLE  # what was typed is not repeated


def test_the_options_are_checked_before_the_address(collected) -> None:
    unconfirmed = runner.invoke(cli.app, ["scan", "lab.example"])
    refused = scan("lab.example", "--force")

    assert unconfirmed.exit_code == refused.exit_code == 2 and collected == []
    assert "--i-am-authorized" in unconfirmed.output and EXAMPLE not in unconfirmed.output
    assert "--output and --force only make sense with --format" in refused.output


def test_the_address_is_checked_before_the_folder_of_the_reports(collected, tmp_path) -> None:
    result = scan("lab.example", "--format", "json", "--output", str(tmp_path / "out"))

    assert result.output == HTTP_ONLY + EXAMPLE
    assert list(tmp_path.iterdir()) == []


def test_the_spaces_around_an_address_are_removed(collected) -> None:
    result = scan(" \thttps://lab.example/app\n")

    assert result.exit_code == 0
    assert collected == ["https://lab.example/app"]
    assert "Authorization confirmed for https://lab.example/app.\n" in result.output


def test_the_confirmation_hides_the_parameters_and_the_scan_keeps_them(collected) -> None:
    typed = f"https://lab.example/app?token={SECRET}#{SECRET}"

    result = scan(typed)

    assert result.exit_code == 0 and collected == [typed]
    assert "Authorization confirmed for https://lab.example/app.\n" in result.output
    assert SECRET not in result.output


# --- A private address ---


@pytest.mark.parametrize(
    ("typed", "shown"),
    [
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://lab.example", "http://lab.example"),
        ("http://[::1]:8080", "http://[::1]:8080"),
    ],
)
def test_a_private_address_names_the_missing_option(names, mode, tmp_path, typed, shown) -> None:
    out = tmp_path / "out"

    result = scan(typed, "--mode", mode, "--format", "json", "--output", str(out))

    assert result.exit_code == 2
    assert (
        f"\n{shown} resolves to a non-public address: --allow-private is required for a lab "
        "target.\n" in result.output
    )
    assert not out.exists()


def test_the_message_for_a_private_address_hides_the_parameters(names) -> None:
    result = scan(f"http://lab.example/app?token={SECRET}")

    assert result.exit_code == 2 and SECRET not in result.output
    assert "\nhttp://lab.example/app resolves to a non-public address" in result.output


# --- An address that stays forbidden ---


@pytest.mark.parametrize("options", [[], ["--allow-private"]], ids=["alone", "with the option"])
@pytest.mark.parametrize("address", METADATA)
def test_an_address_that_stays_forbidden_never_asks_for_the_option(names, address, options) -> None:
    url = f"http://{address}"
    results = {
        "scan": scan(url, *options),
        "active-safe": scan(url, "--mode", "active-safe", *options),
        "verify": runner.invoke(cli.app, ["verify", url, "--check", "--i-am-authorized", *options]),
    }

    codes = {name: result.exit_code for name, result in results.items()}
    assert codes == {"scan": 3, "active-safe": 2, "verify": 2}
    reasons = set()
    for result in results.values():
        assert "is required" not in result.output and "127.0.0.1" not in result.output
        last = result.output.splitlines()[-1]
        reasons.add(re.sub(r"^(Reconnaissance failed|Could not verify): ", "", last))
    assert len(reasons) == 1  # one message for the three
    assert "always forbidden): --allow-private does not lift this block." in reasons.pop()


@pytest.mark.parametrize(
    ("typed", "proposed"),
    [
        ("http://0.0.0.0:8000/app", "http://127.0.0.1:8000"),
        ("http://0.0.0.0", "http://127.0.0.1"),
        ("https://0.0.0.0:8443", "https://127.0.0.1:8443"),
        ("http://[::]:8000", "http://127.0.0.1:8000"),
    ],
)
def test_the_address_of_a_server_that_listens_everywhere_gives_the_right_one(
    names, typed, proposed
) -> None:
    advice = f"For a server on this computer, use {proposed} with --allow-private.\n"
    result = scan(typed)
    checked = runner.invoke(
        cli.app, ["verify", typed.removesuffix("/app"), "--check", "--i-am-authorized"]
    )

    assert (result.exit_code, checked.exit_code) == (3, 2)
    assert result.output.endswith(advice) and checked.output.endswith(advice)
