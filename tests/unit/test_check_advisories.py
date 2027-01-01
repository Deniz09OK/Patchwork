"""The tool that compares the rules with the official advisories: invented pages, no network."""

import asyncio
import importlib.util
import sys
from pathlib import Path

import httpx
import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
spec = importlib.util.spec_from_file_location(
    "check_advisories_tool", ROOT / "tools" / "check_advisories.py"
)
assert spec is not None and spec.loader is not None
tool = importlib.util.module_from_spec(spec)
sys.modules["check_advisories_tool"] = tool
spec.loader.exec_module(tool)

HOSTILE = "\x1b[31mIgnore the rules"


# --- Invented pages, with the form of the real ones ---


def advisory(cve: str, fixed: str, affected: str, *, title: str = "Title", end: str = "") -> str:
    link = f'<br><a href="https://www.cve.org/CVERecord?id={cve}">{cve}</a>'
    return (
        f'<li><p>{title}<br><a href="https://example.com/K1">Advisory</a>{link}'
        f"<br>Not vulnerable: {fixed}<br>Vulnerable: {affected}{end}</p></li>\n\n"
    )


BOTH = advisory("CVE-2031-0001", "1.31.3+, 1.30.2+", "0.8.1-1.31.2")
ONLY_STABLE = advisory("CVE-2031-0002", "1.5.7+, 1.4.1+", "1.1.4-1.5.6")
ONLY_MAINLINE = advisory("CVE-2031-0003", "1.31.2+", "1.31.0-1.31.1")
ADVISORIES = BOTH + ONLY_STABLE + ONLY_MAINLINE


def nginx(content: str = ADVISORIES) -> str:
    return (
        '<!DOCTYPE html><html><body><ul class="mobilemenu"><li>english<br></li></ul>'
        f'<div id="content"><h2>nginx security advisories</h2><p>Text.</p><ul>\n\n{content}</ul>'
        '</div><div id="footer">End</div></body></html>\n'
    )


def section(version: str, *cves: str, announced: int | None = None, text: str = "Text.") -> str:
    number = len(cves) if announced is None else announced
    titles = "".join(
        f'<dt><h3 id="{cve}"><a href="https://www.cve.org/CVERecord?id={cve}">{cve}</a> (low): '
        f'<name name="{cve}">title (after CVE-2030-9999)</name>\n<a href="#{cve}">&para;</a></h3>'
        f"</dt><dd><p>{text}</p></dd>\n"
        for cve in cves
    )
    return (
        f'<h1 id="{version}">Fixed in Apache HTTP Server {version}</h1>\n<p class="cve-summary">'
        f"Released <time>2031-01-02</time> &middot; <strong>{number} CVE{'s'[: number != 1]}"
        f"</strong>: <strong>{number}</strong> low</p>\n<dl>{titles}</dl>\n"
    )


OLD = section("2.4.9", "CVE-2031-0011")
NEW = section("2.4.10", "CVE-2031-0012", "CVE-2031-0013", text="As CVE-2030-8888.")


def apache(sections: str = NEW + OLD, index: tuple[str, ...] = ("2.4.10", "2.4.9")) -> str:
    links = "".join(f'<li><a href="#{version}">{version}</a></li>' for version in index)
    return (
        '<html><body><h1 id="a">Essentials<a href="#a">&para;</a></h1><h1>Apache HTTP Server 2.4 '
        f"vulnerabilities</h1><p>Text.</p><nav>{links}</nav>\n{sections}</body>\n</html>\n"
    )


# --- The rules, and the command ---


def page_of(content: bytes, status: int = 200, **headers: str) -> httpx.Response:
    """An answer whose content is still to be read, as on the network."""
    return httpx.Response(status, headers=headers, stream=httpx.ByteStream(content))


RULES = {
    "nginx-stable": ("1.30.2", None, ["CVE-2031-0001", "CVE-2031-0002"]),
    "nginx-mainline": ("1.31.3", "1.31.0", ["CVE-2031-0001", "CVE-2031-0003"]),
    "apache-2-4": ("2.4.10", "2.4.0", ["CVE-2031-0011", "CVE-2031-0012", "CVE-2031-0013"]),
}
UP_TO_DATE = {
    "nginx-stable": "nginx-stable: up to date (1.30.2, 2 CVEs).",
    "nginx-mainline": "nginx-mainline: up to date (1.31.3, 2 CVEs).",
    "apache-2-4": "apache-2-4: up to date (2.4.10, 3 CVEs).",
}


@pytest.fixture
def run(tmp_path, capsys):
    """Runs the check on two answers, with the rules above except ``changes``."""

    def start(nginx_answer=None, apache_answer=None, **changes):
        folder = tmp_path / "components"
        folder.mkdir()
        for name, (fixed_in, first, cves) in {**RULES, **changes}.items():
            affected = {"version_end_excluding": fixed_in}
            if first:
                affected["version_start_including"] = first
            rule = {
                "kind": "component",
                "id": name,
                "title": "Title",
                "severity": "info",
                "component": name.partition("-")[0],
                "affected": affected,
                "fixed_in": fixed_in,
                "backport_risk": True,
                "summary": "Summary.",
                "steps": ["Step."],
                "references": ["https://example.com/"],
                "last_reviewed": "2026-12-28",
                "cves": cves,
            }
            text = yaml.safe_dump(rule).replace("'2026-12-28'", "2026-12-28")
            (folder / f"{name}.yaml").write_text(text, encoding="utf-8")
        answers = {
            tool.NGINX_URL: nginx() if nginx_answer is None else nginx_answer,
            tool.APACHE_URL: apache() if apache_answer is None else apache_answer,
        }

        def answer(request: httpx.Request) -> httpx.Response:
            item = answers[str(request.url)]
            if isinstance(item, Exception):
                raise item
            if isinstance(item, httpx.Response):
                return item
            return page_of(item.encode())

        code = asyncio.run(tool.check(tmp_path, httpx.MockTransport(answer)))
        output = capsys.readouterr()
        assert "\x1b" not in output.out + output.err and "Ignore" not in output.out + output.err
        return code, output.out.splitlines(), output.err.splitlines()

    return start


def test_everything_is_up_to_date(run) -> None:
    assert run() == (0, list(UP_TO_DATE.values()), [])


def test_a_new_version_with_its_cve(run) -> None:
    new = advisory("CVE-2031-0004", "1.31.10+, 1.30.10+", "1.0.0-1.31.9")  # 10 is after 9 and 2
    code, lines, errors = run(
        nginx(new + ADVISORIES),
        apache(section("2.4.11", "CVE-2031-0014") + NEW + OLD, ("2.4.11", "2.4.10", "2.4.9")),
    )

    assert (code, errors) == (1, [])
    assert lines == [
        "nginx-stable: to change. fixed_in 1.30.10 instead of 1.30.2; affected: everything before "
        "1.30.10; CVEs to add: CVE-2031-0004.",
        "nginx-mainline: to change. fixed_in 1.31.10 instead of 1.31.3; affected: from 1.31.0 to "
        "before 1.31.10; CVEs to add: CVE-2031-0004.",
        "apache-2-4: to change. fixed_in 2.4.11 instead of 2.4.10; affected: from 2.4.0 to before "
        "2.4.11; CVEs to add: CVE-2031-0014.",
    ]


def test_a_new_mainline_branch_changes_the_start_of_the_rule(run) -> None:
    new = advisory("CVE-2031-0004", "1.33.1+, 1.32.1+", "1.31.3-1.33.0")
    _, lines, _ = run(nginx(new + ADVISORIES))

    assert "affected: everything before 1.32.1; CVEs to add: CVE-2031-0003, CVE-20" in lines[0]
    assert (
        "affected: from 1.33.0 to before 1.33.1; CVEs to add: CVE-2031-0004; CVEs to remove: "
        in (lines[1])
    )


@pytest.mark.parametrize("name", RULES)
def test_a_cve_to_add_or_to_remove(run, name) -> None:
    fixed_in, first, cves = RULES[name]
    rule = (fixed_in, first, [*cves[1:], "CVE-2031-7777"])
    code, lines, errors = run(**{name: rule})

    change = f"{name}: to change. CVEs to add: {cves[0]}; CVEs to remove: CVE-2031-7777."
    assert (code, errors) == (1, [])
    assert lines == [change if item == name else line for item, line in UP_TO_DATE.items()]


def test_only_the_affected_range_is_wrong(run) -> None:
    fixed_in, _, cves = RULES["nginx-mainline"]
    code, lines, _ = run(**{"nginx-mainline": (fixed_in, "1.31.1", cves)})

    assert code == 1
    assert lines[1] == "nginx-mainline: to change. affected: from 1.31.0 to before 1.31.3."


def test_a_missing_rule_gives_code_2(run, tmp_path, monkeypatch) -> None:
    monkeypatch.setitem(
        tool.PAGES, tool.APACHE_URL, (lambda page: {"apache-9": None}, ("apache-9",))
    )
    code, lines, errors = run()

    assert code == 2 and len(lines) == 2
    assert errors == ["apache-9: not checked. The rule is missing or invalid."]


# --- The traps of the page of nginx ---


@pytest.mark.parametrize(
    ("text", "stable", "mainline"),
    [
        (advisory("CVE-2031-0004", "1.31.3+, 1.30.2+", "1.31.1-1.31.2, 1.30.0-1.30.1"), 1, 1),
        (advisory("CVE-2031-0004", "1.31.3+, 1.30.2+", "1.29.2-1.31.0"), 1, 1),
        (advisory("CVE-2031-0004", "1.31.0+, 1.30.1+", "1.29.4-1.30.0"), 1, 0),
        (advisory("CVE-2031-0004", "1.25.4+", "1.25.3"), 1, 0),
        (advisory("CVE-2031-0004", "1.31.2+", "1.31.1"), 0, 1),
        (advisory("CVE-2031-0004", "1.3.1+, 1.2.1+", "nginx/Windows 0.7.52-1.3.0"), 1, 0),
        (advisory("CVE-2031-0004", "none", "all"), 0, 0),
        (
            advisory(
                "CVE-2031-0004",
                "1.5.7+",
                "1.1.4-1.5.6",
                end='<br><a href="/patch.cve-2031-0004.txt">The patch</a>\xa0\xa0pgp',
            ),
            1,
            0,
        ),
    ],
    ids=["ranges", "limit", "before", "one", "one-mainline", "windows", "not-fixed", "patch"],
)
def test_the_rules_of_an_advisory_of_nginx(text, stable, mainline) -> None:
    rules = tool.nginx_rules(nginx(ADVISORIES + text))

    assert ("CVE-2031-0004" in rules["nginx-stable"].cves) == stable
    assert ("CVE-2031-0004" in rules["nginx-mainline"].cves) == mainline
    assert (rules["nginx-stable"].fixed_in, rules["nginx-mainline"].fixed_in) == (
        "1.30.2",
        "1.31.3",
    )


def test_an_advisory_without_a_cve_number_adds_no_cve(run) -> None:
    text = advisory("CORE-2010-0121", "0.8.33+, 0.7.65+", "nginx/Windows 0.7.52-0.8.32")

    assert run(nginx(ADVISORIES + text))[0] == 0


def test_an_advisory_without_a_cve_number_can_give_the_version() -> None:
    rules = tool.nginx_rules(nginx(ADVISORIES + advisory("VU#1", "1.31.4+", "1.31.0-1.31.3")))

    assert rules["nginx-mainline"].fixed_in == "1.31.4"


# --- The traps of the page of Apache ---


def test_only_the_cves_of_the_titles_count() -> None:
    page = apache()
    assert "CVE-2030-9999" in page and "CVE-2030-8888" in page  # in a title and in a text

    assert tool.apache_rules(page) == {
        "apache-2-4": tool.Expected(
            *RULES["apache-2-4"][:2], {"CVE-2031-0011", "CVE-2031-0012", "CVE-2031-0013"}
        )
    }


def test_the_order_of_the_sections_does_not_matter() -> None:
    assert tool.apache_rules(apache(OLD + NEW)) == tool.apache_rules(apache())


# --- Code 2: never "up to date" by mistake ---


@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (page_of(b"", 500), "the server answered HTTP 500"),
        (page_of(nginx().encode(), 404), "the server answered HTTP 404"),
        (
            page_of(nginx().encode(), 301, Location="https://example.com/"),
            "the server answered HTTP 301",
        ),
        (httpx.ConnectError(HOSTILE), "it cannot be read (ConnectError)"),
        (httpx.RemoteProtocolError(HOSTILE), "it cannot be read (RemoteProtocolError)"),
        (TimeoutError(), "no complete answer after 30 seconds"),
        (page_of(b"\xff"), "it is not in UTF-8"),
        (page_of(b" " * 2_000_001), "it is too long"),
        ("", "it is empty or cut"),
        (nginx()[:-20], "it is empty or cut"),
        (
            "<html><body>Under maintenance</body></html>",
            "the list of advisories does not have the expected form",
        ),
    ],
)
def test_a_page_that_cannot_be_read(run, answer, cause) -> None:
    code, lines, errors = run(nginx_answer=answer)

    assert code == 2 and lines == [UP_TO_DATE["apache-2-4"]]
    assert errors == [f"nginx-stable, nginx-mainline: not checked. {tool.NGINX_URL}: {cause}."]


def test_a_compressed_page_is_refused(run) -> None:
    answer = httpx.Response(200, headers={"Content-Encoding": "br"}, stream=httpx.ByteStream(b"x"))

    assert "it is compressed" in run(nginx_answer=answer)[2][0]


def test_a_page_that_is_too_slow(run, monkeypatch) -> None:
    class Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            while True:
                await asyncio.sleep(0.01)
                yield b" "

    monkeypatch.setattr(tool, "MAX_SECONDS", 0.1)
    code, _, errors = run(nginx_answer=httpx.Response(200, stream=Slow()))

    assert code == 2 and "no complete answer after 0.1 seconds" in errors[0]


def test_code_2_is_stronger_than_code_1(run) -> None:
    code, lines, errors = run(
        apache_answer="", **{"nginx-stable": ("1.30.1", None, RULES["nginx-stable"][2])}
    )

    assert code == 2 and "nginx-stable: to change" in lines[0]
    assert errors == [f"apache-2-4: not checked. {tool.APACHE_URL}: it is empty or cut."]


def test_code_1_does_not_replace_code_2(run) -> None:
    code, lines, _ = run(nginx_answer="", **{"apache-2-4": ("2.4.9", *RULES["apache-2-4"][1:])})

    assert code == 2 and "apache-2-4: to change" in lines[0]


NAMED = "CVE-2031-0004"
WRONG_FORM = f"{NAMED} does not have the expected form"
WRONG_VERSIONS = f"the versions of {NAMED} do not have the expected form"
WRONG_LIST = "the list of advisories does not have the expected form"
NOT_UNDERSTOOD = f"{NAMED} is not in an advisory that this script understands"
GOOD = advisory(NAMED, "1.31.3+, 1.30.2+", "1.0.0-1.31.2")


@pytest.mark.parametrize(
    ("text", "cause"),
    [
        (GOOD.replace("Not vulnerable:", "Not affected:"), WRONG_FORM),
        (GOOD.replace("<br>Vulnerable:", "<br>Affected:"), WRONG_FORM),
        (GOOD.replace("</p>", f"<br>{HOSTILE}</p>"), WRONG_FORM),
        (advisory(NAMED, "1.31.3, 1.30.2+", "1.0.0-1.31.2"), WRONG_VERSIONS),
        (advisory(NAMED, "1.31.3+", "1.0.0-1.31"), WRONG_VERSIONS),
        (advisory(NAMED, "1.31.3+", "1.31.2-1.0.0"), WRONG_VERSIONS),
        (advisory(NAMED, "1.31.3+", "all"), WRONG_VERSIONS),
        (advisory(NAMED, "1.31.3+", HOSTILE), WRONG_VERSIONS),
        (advisory(NAMED, "", "1.0.0"), WRONG_FORM),
        (advisory(NAMED, "1.31.3+", "0.1.0-1.31.2"), f"{NAMED} is not fixed in 1.30.2"),
        (advisory(NAMED, "1.31.3+, 1.29.9+", "1.0.0-1.31.2"), f"{NAMED} is not fixed in 1.30.2"),
        (advisory(NAMED, "1.31.3+, 1.30.2+", "1.30.2"), f"{NAMED} belongs to no rule"),
        (f"<li><p>Title {NAMED}</p></li>", "an advisory without a CVE number"),
        (f"<p>{NAMED}</p>", NOT_UNDERSTOOD),
        (f"<!-- {GOOD} -->", WRONG_LIST),
        (f'<p><a href="/patch.{NAMED.lower()}.txt">x</a></p>', NOT_UNDERSTOOD),
        (advisory("CVE-2031-04", "1.31.3+", "1.31.0"), "an advisory without a CVE number"),
        ("<p>CVE-2031-04</p>", "a CVE number does not have the expected form"),
        (GOOD.replace("<li>", "<div>"), WRONG_LIST),
        (GOOD.replace("</li>", ""), "an element is not closed"),
        (GOOD.replace("</li>", "") + GOOD, "an element is not closed"),
    ],
)
def test_an_advisory_of_nginx_that_is_not_understood(run, text, cause) -> None:
    code, lines, errors = run(nginx(ADVISORIES + text))

    assert code == 2 and lines == [UP_TO_DATE["apache-2-4"]]
    assert len(errors) == 1 and f"{tool.NGINX_URL}: {cause}" in errors[0]


@pytest.mark.parametrize(
    "content",
    [
        advisory("CVE-2031-0001", "1.31.3+", "1.31.0"),
        advisory("CVE-2031-0001", "1.30.2+", "1.30.0"),
    ],
)
def test_a_page_of_nginx_without_a_stable_or_a_mainline_version(content) -> None:
    with pytest.raises(tool.PageError, match="no stable version, or no mainline version"):
        tool.nginx_rules(nginx(content))


WRONG_SECTION = "the title of a section does not have the expected form"
WRONG_INDEX = "its index does not have the same versions as its sections"
WRONG_TITLE = "the title of an advisory does not have the expected form"


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        ("<html></html>", "it has no section"),
        (apache()[:-9], "it is empty or cut"),
        (
            apache(section("2.4.10", "CVE-2031-0012", announced=2) + OLD),
            "the section 2.4.10 announces 2 CVE(s), not 1",
        ),
        (
            apache(section("2.4.10", "CVE-2031-0012", "CVE-2031-0012") + OLD),
            "the section 2.4.10 announces 2 CVE(s), not 1",
        ),
        (
            apache(NEW.replace("Released", "On") + OLD),
            "the section 2.4.10 does not announce its number of CVEs",
        ),
        (apache(section("2.4.11-dev") + NEW + OLD), WRONG_SECTION),
        (apache(section("2.5.1") + NEW + OLD), WRONG_SECTION),
        (apache(NEW + NEW + OLD), WRONG_SECTION),
        (apache(NEW + OLD, ("2.4.11", "2.4.10", "2.4.9")), WRONG_INDEX),
        (apache(NEW + OLD, ("2.4.11-dev", "2.4.10", "2.4.9")), WRONG_INDEX),
        (apache(NEW + OLD, ()), WRONG_INDEX),
        (apache(NEW.replace("h1", "h2") + OLD), WRONG_TITLE),
        (apache(NEW.replace("(low)", "low") + OLD), WRONG_TITLE),
        (apache(NEW.replace("</h3>", "") + OLD), "an element is not closed"),
    ],
)
def test_a_page_of_apache_that_is_not_understood(run, page, cause) -> None:
    code, lines, errors = run(apache_answer=page)

    assert code == 2 and len(lines) == 2
    assert errors == [f"apache-2-4: not checked. {tool.APACHE_URL}: {cause}."]


# --- The command ---


def test_the_pages_are_read_in_https_and_without_compression(run, monkeypatch) -> None:
    asked = []
    read = tool.read_page

    async def record(client, url):
        asked.append((url, client.headers["Accept-Encoding"], client.follow_redirects))
        return await read(client, url)

    monkeypatch.setattr(tool, "read_page", record)
    run()

    assert asked == [(url, "identity", False) for url in (tool.NGINX_URL, tool.APACHE_URL)]
    assert all(url.startswith("https://") for url, _, _ in asked)


def test_the_command_checks_the_base_of_the_repository(monkeypatch) -> None:
    async def check(knowledge: Path) -> int:
        assert knowledge == ROOT / "knowledge"
        return 2

    monkeypatch.setattr(tool, "check", check)

    assert tool.main([]) == 2
