"""The tool that compares the rules with the official advisories: invented pages, no network."""

import asyncio
import importlib.util
import json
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


def version(name: str, *sentences: str, title: str | None = None, tag: str = "section") -> str:
    """A section of a changelog of PHP. Its lists are nested."""
    items = "".join(f"\n  <li>{sentence}</li>" for sentence in sentences)
    return (
        f'<{tag} class="version" id="{name}"><!-- {{{{{{ {name} -->\n'
        f"<h3>{title or f'Version {name}'}</h3>\n<b><time class='releasedate' "
        f"datetime='2031-01-02'>02 Jan 2031</time></b>\n<ul><li>Core:\n<ul>{items}\n</ul></li>\n"
        f"</ul>\n<!-- }}}}}} --></{tag}>\n\n"
    )


def changelog(*sections: str) -> str:
    return (
        '<!DOCTYPE html><html><body><section id="layout-content"><h1>ChangeLog</h1>'
        f"{''.join(sections)}</section></body></html>\n"
    )


def fixes(*cves: str) -> str:
    return f"Fixed a bug in parse(). ({', '.join(cves)}) (Someone)"


PHP_5 = [
    version("5.3.12", fixes("CVE-2031-0101")),
    version("5.0.0RC1", "Something about CVE-2031-0199.", title="Version 5.0.0 RC 1"),
]
PHP_7 = [version("7.4.2", fixes("CVE-2031-0102"))]
PHP_8 = [
    version("8.4.3", fixes("CVE-2031-0103")),
    version("8.4.1", "New branch."),  # its first release is not 8.4.0
    version("8.3.7", fixes("CVE-2031-0103", "CVE-2031-0106")),
    version("8.3.0", fixes("CVE-2031-0105")),  # it never affected the 8.3 branch
    version("8.2.5", "Fixed a bug."),
    version("8.2.4", fixes("CVE-2031-0103"), fixes("CVE-2031-0104")),
    version("8.2.0", "New branch."),
    version("8.1.5", "Fixed a bug."),
]
END = "2030-12-31T00:00:00+00:00"  # of the 8.2 branch
BEFORE, AFTER = "2030-12-17T14:13:25Z", "2031-01-20T14:13:25Z"


def php_advisory(
    cve: str | None, *products: tuple[str, str | None], published: str = BEFORE, **changes: object
) -> dict[str, object]:
    return {
        "ghsa_id": f"GHSA-{cve}",
        "cve_id": cve,
        "state": "published",
        "published_at": published,
        "withdrawn_at": None,
        "summary": HOSTILE,
        "vulnerabilities": [
            {"vulnerable_version_range": affected, "patched_versions": fixed}
            for affected, fixed in products
        ],
        **changes,
    }


ONLY_IN_AN_ADVISORY = php_advisory(
    "CVE-2031-0107", ("< 8.2.4", " 8.2.4"), ("< 8.3.7", "8.3.7"), ("< 8.4.3", "8.4.3")
)
PHP_LIST = [ONLY_IN_AN_ADVISORY, php_advisory(None, ("everything", "soon"))]


def states(**changes: str | None) -> str:
    names = {"8.4": "stable", "8.3": "security", "8.2": "eol", "8.1": "eol"}
    names |= {"7.4": "eol", "5.4": "eol", "5.3": "eol", "3.0": None}
    majors: dict[str, dict[str, object]] = {}
    for name, state in {
        **names,
        **{key[1:].replace("_", "."): changes[key] for key in changes},
    }.items():
        item = {"state": state, "initial_release": None, "security_support_end": END}
        majors.setdefault(name.split(".")[0], {})[name] = item
    return json.dumps(majors)


def php(**pages: object) -> dict[str, object]:
    """The five answers, except those of ``pages``."""
    answers = {
        "five": changelog(*PHP_5),
        "seven": changelog(*PHP_7),
        "eight": changelog(*PHP_8),
        "advisories": json.dumps(PHP_LIST),
        "states": states(),
        **pages,
    }
    return dict(zip(PHP_URLS, answers.values(), strict=True))


# WordPress: its versions, its advisories and the NVD.
WP_STATES = {
    "1.5.1": "insecure",
    "1.5.1.1": "insecure",
    "4.6.9": "insecure",
    "4.7": "insecure",
    "4.7.2": "outdated",
    "4.7.10": "outdated",
    "4.8.1": "insecure",
    "5.0": "outdated",
    "5.0.1": "insecure",
    "5.0.2": "outdated",
    "5.1": "insecure",
    "5.1.3": "outdated",
    "5.2": "latest",
}


def wp_states(**changes: object) -> str:
    """The list of versions, with ``_5_1_3="insecure"`` to change one. None removes it."""
    changed = {name[1:].replace("_", "."): state for name, state in changes.items()}
    return json.dumps(
        {name: state for name, state in {**WP_STATES, **changed}.items() if state is not None}
    )


def wp_advisory(cve: str | None, *fixed: object, **changes: object) -> dict[str, object]:
    products = [("every form, which is not read", item) for item in fixed]
    return php_advisory(cve, *products, **changes)


WP_LIST = [
    wp_advisory("CVE-2031-0201", "5.1.3", "5.0.2"),
    wp_advisory("CVE-2031-0202", "5.1.3 ", " 4.7.2, 5.0.2,5.1"),
    wp_advisory("CVE-2031-0203", None, ""),  # no version fixes it
    wp_advisory(None, "5.1.3"),
]


def cpe(
    excluded: str | None = None,
    included: str | None = None,
    *,
    version: str = "*",
    product: str = "wordpress:wordpress",
    vulnerable: object = True,
) -> dict[str, object]:
    item = {"vulnerable": vulnerable, "criteria": f"cpe:2.3:a:{product}:{version}:*:*:*:*:*:*:*"}
    if excluded is not None:
        item["versionEndExcluding"] = excluded
    if included is not None:
        item["versionEndIncluding"] = included
    return item


def nvd_item(cve: str, *matches: dict[str, object], **node: object) -> dict[str, object]:
    """Each range has its own node."""
    nodes = [{"operator": "OR", "negate": False, "cpeMatch": [item], **node} for item in matches]
    text = [{"lang": "en", "value": HOSTILE}]
    return {"cve": {"id": cve, "descriptions": text, "configurations": [{"nodes": nodes}]}}


def nvd(*items: object, total: object = None) -> str:
    number = len(items) if total is None else total
    return json.dumps({"totalResults": number, "vulnerabilities": items})


PLUGIN = cpe("9.9", product="someone:plugin", version="*")
WP_NVD = [
    nvd_item("CVE-2031-0201", cpe("5.0.2"), cpe("5.1.3")),
    nvd_item("CVE-2031-0204", cpe("5.1.3")),
    nvd_item("CVE-2031-0205", cpe(included="5.1")),
    nvd_item("CVE-2031-0206", PLUGIN, cpe(vulnerable=False)),
]


def wordpress(**pages: object) -> dict[str, object]:
    """The three answers, except those of ``pages``."""
    answers = {"states": wp_states(), "list": json.dumps(WP_LIST), "nvd": nvd(*WP_NVD), **pages}
    return dict(zip(WP_URLS, answers.values(), strict=True))


WP_URLS = (tool.WORDPRESS_VERSIONS, tool.WORDPRESS_ADVISORIES, tool.WORDPRESS_NVD)
PHP_URLS = (*tool.PHP_CHANGELOGS.values(), tool.PHP_ADVISORIES, tool.PHP_STATES)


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
# Checked only by the tests that give the answers of PHP. The last value is the end of the range.
PHP_RULES = {
    "php-8-3": ("8.3.7", "8.3.0", [f"CVE-2031-010{number}" for number in (3, 6, 7)]),
    "php-8-4": ("8.4.3", "8.4.0", [f"CVE-2031-010{number}" for number in (3, 7)]),
    "php-old-branches": (
        "8.3.7",
        None,
        [f"CVE-2031-010{number}" for number in range(1, 8)],
        "8.2.4",
    ),
}
PHP_UP_TO_DATE = [
    "php-8-3: up to date (8.3.7, 3 CVEs).",
    "php-8-4: up to date (8.4.3, 2 CVEs).",
    "php-old-branches: up to date (8.3.7, 7 CVEs).",
]
# Checked only by the tests that give the answers of WordPress. The last value is also_fixed_in.
WP_CVES = ["CVE-2031-0201", "CVE-2031-0202", "CVE-2031-0204"]
WP_RULES = {"wordpress-core": ("5.1.3", None, WP_CVES, "5.1.3", ["4.7.2", "5.0.2"])}
WP_UP_TO_DATE = "wordpress-core: up to date (5.1.3, 3 CVEs)."


@pytest.fixture
def run(tmp_path, capsys, monkeypatch):
    """Runs the check on the answers, with the rules above except ``changes`` (None: no rule)."""

    def start(nginx_answer=None, apache_answer=None, php_answers=None, wp_answers=None, **changes):
        folder = tmp_path / "components"
        folder.mkdir()
        php_rules = {} if php_answers is None else PHP_RULES
        absent = {"php": php_answers is None, "wordpress": wp_answers is None}
        sources = {name: read for name, read in tool.SOURCES.items() if not absent.get(name)}
        monkeypatch.setattr(tool, "SOURCES", sources)
        wp_rules = {} if wp_answers is None else WP_RULES
        for name, content in {**RULES, **php_rules, **wp_rules, **changes}.items():
            if content is None:
                continue
            fixed_in, first, cves, *end = content
            affected = {"version_end_excluding": end[0] if end else fixed_in}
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
            if len(end) > 1:
                rule["also_fixed_in"] = end[1]
            text = yaml.safe_dump(rule).replace("'2026-12-28'", "2026-12-28")
            (folder / f"{name}.yaml").write_text(text, encoding="utf-8")
        answers = {
            tool.NGINX_URL: nginx() if nginx_answer is None else nginx_answer,
            tool.APACHE_URL: apache() if apache_answer is None else apache_answer,
            **(php_answers or {}),
            **(wp_answers or {}),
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


def test_a_missing_rule_is_to_add(run) -> None:
    code, lines, errors = run(**{"apache-2-4": None})

    assert (code, errors) == (1, [])
    assert lines[2] == (
        "apache-2-4: to add. fixed_in 2.4.10; affected: from 2.4.0 to before 2.4.10; "
        "CVEs to add: CVE-2031-0011, CVE-2031-0012, CVE-2031-0013."
    )


def test_an_invalid_rule_gives_code_2(run) -> None:
    code, lines, errors = run(**{"apache-2-4": ("2.4.10", "2.4.0", ["CVE-2031-04"])})

    assert code == 2 and len(lines) == 2
    assert errors == ["apache-2-4: not checked. The rule is missing or invalid."]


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
    assert errors == [f"nginx-mainline, nginx-stable: not checked. {tool.NGINX_URL}: {cause}."]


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


# --- PHP ---


def php_rules(**pages: object) -> dict[str, tool.Expected]:
    """The rules that these pages give, without the network."""
    answers = php(**pages)
    return asyncio.run(
        tool._php(
            httpx.AsyncClient(
                transport=httpx.MockTransport(lambda request: _php_answer(answers, request))
            )
        )
    )


def _php_answer(answers: dict[str, object], request: httpx.Request) -> httpx.Response:
    item = answers[str(request.url)]
    return item if isinstance(item, httpx.Response) else page_of(str(item).encode())


def with_section(*sections: str) -> str:
    return changelog(*sections, *PHP_8)


def with_advisory(*advisories: dict[str, object]) -> str:
    return json.dumps([*advisories, *PHP_LIST])


def test_the_rules_of_php_are_up_to_date(run) -> None:
    assert run(php_answers=php()) == (0, [*UP_TO_DATE.values(), *PHP_UP_TO_DATE], [])


def test_a_new_version_of_php(run) -> None:
    eight = with_section(
        version("8.4.10", fixes("CVE-2031-0110")), version("8.3.10", fixes("CVE-2031-0110"))
    )
    code, lines, errors = run(php_answers=php(eight=eight))

    assert (code, errors) == (1, [])
    assert lines[3:] == [
        "php-8-3: to change. fixed_in 8.3.10 instead of 8.3.7; affected: from 8.3.0 to before "
        "8.3.10; CVEs to add: CVE-2031-0110.",
        "php-8-4: to change. fixed_in 8.4.10 instead of 8.4.3; affected: from 8.4.0 to before "
        "8.4.10; CVEs to add: CVE-2031-0110.",
        "php-old-branches: to change. fixed_in 8.3.10 instead of 8.3.7; CVEs to add: "
        "CVE-2031-0110.",
    ]


@pytest.mark.parametrize("name", PHP_RULES)
def test_a_cve_to_add_or_to_remove_in_a_rule_of_php(run, name) -> None:
    fixed_in, first, cves, *end = PHP_RULES[name]
    rule = (fixed_in, first, [*cves[1:], "CVE-2031-7777"], *end)
    code, lines, _ = run(php_answers=php(), **{name: rule})

    assert code == 1
    assert f"{name}: to change. CVEs to add: {cves[0]}; CVEs to remove: CVE-2031-7777." in lines


def test_a_version_without_a_cve_changes_no_rule_of_php() -> None:
    newer = with_section(version("8.3.99", "Fixed a bug."), version("8.2.99", "Fixed a bug."))

    assert php_rules(eight=newer) == php_rules()


@pytest.mark.parametrize(
    "sentence",
    [
        "Fixed a bug. (CVE-2031-0110)",
        "Fixed a bug (CVE-2031-0111, CVE-2031-0110). (Someone)",
        "Fixed CVE-2031-0110.",
        "Fixes CVE-2031-0110",
        "Fixed<br>CVE-2031-0110",
        "<a href='https://bugs.php.net/1'>Fixed</a>\n   CVE-2031-0110 <strong>now</strong>",
        "Parser:\n<ul><li>Fixed a bug.\n<ul><li>Deep (CVE-2031-0110)</li></ul></li></ul>",
        "A bug, fixed.<br>(CVE-2031-0110)",
    ],
)
def test_the_sentences_that_say_that_a_version_fixes_a_cve(sentence) -> None:
    rules = php_rules(eight=with_section(version("8.3.8", sentence)))

    assert "CVE-2031-0110" in rules["php-8-3"].cves
    assert rules["php-8-3"].fixed_in == "8.3.8"


@pytest.mark.parametrize(
    "sentence",
    [
        "Hardening after CVE-2031-0110.",
        "Fixed a bug (bypass of CVE-2031-0110).",
        "Fixed a bug (CVE-2031-0110 by Someone).",
        "Fixed a bug (CVE-2031-0110 and CVE-2031-0111).",
        "NotFixed CVE-2031-0110.",
        "Not fixed: CVE-2031-0110.",
        "Fixed a bug, see CVE 2031-0110.",
        "Fixed </li><li> CVE-2031-0110",
        "Fixed CVE-2031-0111 and CVE-2031-0110.",
    ],
)
def test_an_unknown_sentence_needs_a_person(run, sentence) -> None:
    code, lines, errors = run(php_answers=php(eight=with_section(version("8.3.8", sentence))))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert errors == [
        f"php-8-3, php-8-4, php-old-branches: not checked. {PHP_URLS[2]}: an unknown sentence of "
        "the section 8.3.8 names CVE-2031-0110."
    ]


def test_the_sentences_that_a_person_read_count_for_one_version_only(run) -> None:
    sentence = "Something about CVE-2012-1823."
    fixed = php_rules(five=changelog(version("5.4.2", sentence), *PHP_5))
    cited = php_rules(eight=with_section(version("8.3.8", sentence)))

    assert "CVE-2012-1823" in fixed["php-old-branches"].cves - fixed["php-8-3"].cves
    assert all("CVE-2012-1823" not in rule.cves for rule in cited.values())
    with pytest.raises(tool.PageError, match=r"of the section 8\.3\.9 names CVE-2012-1823"):
        php_rules(eight=with_section(version("8.3.9", sentence)))


def test_the_lists_of_the_sentences_that_a_person_read_are_coherent() -> None:
    fixed, cited = (
        {(name, cve) for name, cves in known.items() for cve in cves.split()}
        for known in (tool.PHP_READ_AS_FIXED, tool.PHP_READ_AS_CITED)
    )

    assert not fixed & cited
    assert all(tool._CVE.fullmatch(cve) for _, cve in fixed | cited)
    only_cited = {cve for _, cve in cited} - {cve for _, cve in fixed}
    assert {
        "CVE-2006-7243",
        "CVE-2007-1887",
        "CVE-2007-4783",
        "CVE-2007-4840",
        "CVE-2015-0235",
    } <= only_cited


def test_a_test_version_of_php_fixes_nothing() -> None:
    page = changelog(version("5.0.0b4", fixes("CVE-2031-0110"), title="Version 5.0.0 Beta 4"))

    with pytest.raises(tool.PageError, match="it has no section"):
        tool.php_changelog(page, 5)


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        ("", "it is empty or cut"),
        (changelog(*PHP_8)[:-9], "it is empty or cut"),
        (changelog(), "it has no section"),
        (changelog(*PHP_8).replace('class="version"', 'class="release"'), "it has no section"),
        (
            with_section(version("8.3.8-dev")),
            "the name of a section does not have the expected form",
        ),
        (with_section(version("7.4.3")), "the name of a section does not have the expected form"),
        (with_section(version("")), "the name of a section does not have the expected form"),
        (with_section(version("8.3.7")), "a section is not closed, or is there twice"),
        (with_section(version("8.3.8").replace("</section>", "")), "a section is not closed, or"),
        (
            f"{changelog()[:-25]}{PHP_8[0].replace('</section>', '')}</body></html>",
            "a section is not closed",
        ),
        (
            with_section(version("8.3.8", title="Version 8.3.9")),
            "the section 8.3.8 does not have the expected title",
        ),
        (with_section("<p>(CVE-2031-0110)</p>"), "CVE-2031-0110 is not in a section that this"),
        (
            with_section(version("8.3.8", "<!-- (CVE-2031-0110) -->")),
            "CVE-2031-0110 is not in a section that this",
        ),
        (with_section(version("8.3.8", "(CVE-2031-01)")), "a CVE number does not have the exp"),
    ],
)
def test_a_changelog_that_is_not_understood(run, page, cause) -> None:
    code, lines, errors = run(php_answers=php(eight=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1 and f"not checked. {PHP_URLS[2]}: {cause}" in errors[0]


@pytest.mark.parametrize("url", PHP_URLS)
@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (lambda: page_of(b"", 403), "the server answered HTTP 403"),
        (lambda: httpx.ConnectError(HOSTILE), "it cannot be read (ConnectError)"),
        (lambda: "", "it is"),
    ],
)
def test_one_missing_page_of_php_stops_its_rules_only(run, url, answer, cause) -> None:
    code, lines, errors = run(php_answers={**php(), url: answer()})

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1
    assert errors[0].startswith(f"php-8-3, php-8-4, php-old-branches: not checked. {url}: {cause}")


# --- PHP: the advisories ---


@pytest.mark.parametrize(
    ("fixed", "branches"),
    [
        (" 8.3.7", ["php-8-3", "php-old-branches"]),
        ("8.2.4, 8.3.7, 8.4.3.", ["php-8-3", "php-8-4", "php-old-branches"]),
        ("8.2.4, 8.3.7, 8.4.3", ["php-8-3", "php-8-4", "php-old-branches"]),
        ("8.4.3", ["php-8-4"]),  # the 8.3 branch has no fix
        ("8.3.0", ["php-old-branches"]),
        ("None", []),
        ("", []),
        (None, []),
    ],
)
def test_the_fixed_versions_of_an_advisory(fixed, branches) -> None:
    rules = php_rules(advisories=with_advisory(php_advisory("CVE-2031-0110", ("< 8.4.3", fixed))))

    assert [name for name, rule in rules.items() if "CVE-2031-0110" in rule.cves] == branches


@pytest.mark.parametrize(
    ("text", "inside", "outside"),
    [
        ("< 8.3.7", ["5.0.0", "8.3.6"], ["8.3.7"]),
        ("<8.3.7", ["8.3.6"], ["8.3.7"]),
        ("<=8.3.7", ["8.3.7"], ["8.3.8"]),
        ("> 8.1.2, < 8.3.7", ["8.1.3", "8.3.6"], ["8.1.2", "8.3.7"]),
        (">= 8.1.2, < 8.3.7", ["8.1.2", "8.3.6"], ["8.1.1", "8.3.7"]),
        (">= 8.1.2, <= 8.3.7", ["8.1.2", "8.3.7"], ["8.1.1", "8.3.8"]),
        (">=8.1.2, <=8.3.7", ["8.1.2", "8.3.7"], ["8.1.1", "8.3.8"]),
        ("8.3.7", ["8.3.7"], ["8.3.6", "8.3.8"]),
        ("8.1.0 - 8.1.9, 8.3.0 - 8.3.7", ["8.1.0", "8.1.9", "8.3.7"], ["8.1.10", "8.3.8"]),
        ("< 8.3.10", ["8.3.9"], ["8.3.10"]),
    ],
)
def test_the_forms_of_an_affected_range(text, inside, outside) -> None:
    item = php_advisory("CVE-2031-0110", (text, "8.3.7"))
    (advisory,) = tool.php_advisories(json.dumps([item]), set())

    def affected(name: str) -> bool:
        return any(affects(tool._version(name)) for affects in advisory.affected)

    assert all(affected(name) for name in inside)
    assert not any(affected(name) for name in outside)


VERSIONS = "the versions of CVE-2031-0110 do not have the expected form"
ITEM = php_advisory("CVE-2031-0110", ("< 8.3.7", "8.3.7"))


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        (json.dumps(PHP_LIST)[:-5], "it is not valid JSON"),
        ("[" * 100_000, "it is not valid JSON"),
        ("{}", "it is not a list"),
        ("[]", "it has no advisory"),
        ("[1]", 'the field "ghsa_id" is missing'),
        (with_advisory(ONLY_IN_AN_ADVISORY), "an advisory is there twice"),
        (with_advisory({**ITEM, "state": "draft"}), "an advisory is not published, or is withdra"),
        (with_advisory({**ITEM, "withdrawn_at": AFTER}), "an advisory is not published, or is wit"),
        (with_advisory({**ITEM, "cve_id": "CVE-2031-01"}), "a CVE number does not have the exp"),
        (with_advisory({**ITEM, "cve_id": HOSTILE}), "a CVE number does not have the expected"),
        (
            with_advisory({key: item for key, item in ITEM.items() if key != "cve_id"}),
            'the field "cve_id" is missing',
        ),
        (with_advisory({**ITEM, "vulnerabilities": []}), "CVE-2031-0110 has no affected version"),
        (with_advisory({**ITEM, "vulnerabilities": [1]}), VERSIONS),
        (with_advisory({**ITEM, "published_at": "soon"}), 'the field "published_at" is not a date'),
        (
            with_advisory({**ITEM, "published_at": "2031-01-20"}),
            'the field "published_at" is not a date',
        ),
        *(
            (with_advisory(php_advisory("CVE-2031-0110", (affected, fixed))), VERSIONS)
            for affected, fixed in [
                ("< 8.3.7", "8.3.7+"),
                ("< 8.3.7", "8.3"),
                ("< 8.3.7", "8.3.7 and 8.4.3"),
                ("< 8.3.7", HOSTILE),
                ("< 8.3", "8.3.7"),
                ("", "8.3.7"),
                ("all", "8.3.7"),
                ("> 8.3.1", "8.3.7"),
                (">= 8.3.7, < 8.3.1", "8.3.7"),
                ("< 8.3.7, < 8.4.3", "8.3.7"),
                ("8.3.0 - 8.3.6, 8.4.0", "8.3.7"),
            ]
        ),
    ],
)
def test_an_advisory_of_php_that_is_not_understood(run, page, cause) -> None:
    code, lines, errors = run(php_answers=php(advisories=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1 and f"not checked. {PHP_URLS[3]}: {cause}" in errors[0]


def test_a_fixed_version_that_is_not_released_yet(run) -> None:
    page = with_advisory(php_advisory("CVE-2031-0110", ("< 8.3.8", "8.3.8")))
    code, _, errors = run(php_answers=php(advisories=page))

    assert code == 2
    assert "CVE-2031-0110 is fixed in PHP 8.3.8, which has no changelog." in errors[0]


NEXT = "https://api.github.com/repositories/1/security-advisories?per_page=100&after=abc"


def test_the_next_page_of_the_advisories(run) -> None:
    link = f'<{NEXT}>; rel="next", <https://api.github.com/first>; rel="first"'
    first = page_of(json.dumps(PHP_LIST[1:]).encode(), Link=link)
    second = json.dumps([ONLY_IN_AN_ADVISORY])

    assert run(php_answers={**php(advisories=first), NEXT: second})[0] == 0


def test_a_cve_of_the_next_page_is_not_forgotten(run) -> None:
    first = page_of(json.dumps(PHP_LIST).encode(), Link=f'<{NEXT}>; rel="next"')
    code, lines, _ = run(php_answers={**php(advisories=first), NEXT: json.dumps([ITEM])})

    assert code == 1 and lines[3] == "php-8-3: to change. CVEs to add: CVE-2031-0110."


@pytest.mark.parametrize(
    ("link", "cause"),
    [
        ('<http://api.github.com/x>; rel="next"', "its next page is on another site"),
        ('<https://example.com/x>; rel="next"', "its next page is on another site"),
        ('<https://api.github.com.example.com/x>; rel="next"', "its next page is on another site"),
        ('<https://api.github.com@example.com/x>; rel="next"', "its next page is on another site"),
        ('<https://api.github.com:444/x>; rel="next"', "its next page is on another site"),
        ('</x>; rel="next"', "its next page is on another site"),
        ('<https://api.github.com/x>; rel="last next"', "the address of its next page does not"),
    ],
)
def test_a_next_page_that_is_refused(run, link, cause) -> None:
    first = page_of(json.dumps(PHP_LIST).encode(), Link=link)
    code, _, errors = run(php_answers=php(advisories=first))

    assert code == 2 and f"{PHP_URLS[3]}: {cause}" in errors[0]


def test_a_list_of_advisories_that_never_ends() -> None:
    def answer(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url in PHP_URLS and url != tool.PHP_ADVISORIES:
            return page_of(str(php()[url]).encode())
        return page_of(b"[]", Link=f'<{NEXT}>; rel="next"')

    client = httpx.AsyncClient(transport=httpx.MockTransport(answer))
    with pytest.raises(tool.PageError, match="it has too many pages"):
        asyncio.run(tool._php(client))


# --- PHP: the branches ---


@pytest.mark.parametrize(
    ("published", "affected", "end"),
    [
        (BEFORE, "< 8.3.7", "8.2.4"),  # published before the end of 8.2: it says nothing about it
        (AFTER, "< 8.3.7", "8.3.0"),
        (AFTER, ">= 8.2.0, <= 8.2.4", "8.3.0"),
        (AFTER, "8.2.5", "8.3.0"),  # a release without a CVE, after the last fix
        (AFTER, "< 8.2.4", "8.2.4"),
        (AFTER, ">= 8.3.0, < 8.3.7", "8.2.4"),
    ],
)
def test_the_end_of_the_rule_of_the_old_branches(published, affected, end) -> None:
    item = php_advisory("CVE-2031-0110", (affected, "8.3.7"), published=published)
    rules = php_rules(advisories=with_advisory(item))

    assert rules["php-old-branches"].end == end
    assert rules["php-old-branches"].fixed_in == "8.3.7"


def test_an_advisory_that_the_rule_does_not_fix_does_not_move_its_end() -> None:
    """ "< 8.4.3" also contains 8.2.5, but the flaw came with the 8.4 branch."""
    item = php_advisory("CVE-2031-0110", ("< 8.4.3", "8.4.3"), published=AFTER)
    rules = php_rules(advisories=with_advisory(item))

    assert "CVE-2031-0110" in rules["php-8-4"].cves
    assert rules["php-old-branches"] == php_rules()["php-old-branches"]


def test_the_end_of_the_old_branches_is_a_change_to_make(run) -> None:
    item = php_advisory("CVE-2031-0106", ("< 8.3.7", "8.3.7"), published=AFTER)
    code, lines, _ = run(php_answers=php(advisories=with_advisory(item)))

    assert code == 1
    assert lines[5] == "php-old-branches: to change. affected: everything before 8.3.0."


def test_a_new_branch_needs_a_rule(run) -> None:
    eight = with_section(version("8.5.1", fixes("CVE-2031-0110")), version("8.5.0"))
    code, lines, _ = run(php_answers=php(eight=eight, states=states(_8_5="stable")))

    assert code == 1
    assert lines[5] == (
        "php-8-5: to add. fixed_in 8.5.1; affected: from 8.5.0 to before 8.5.1; "
        "CVEs to add: CVE-2031-0110."
    )


def test_a_new_branch_that_fixes_nothing_yet_is_only_named(run) -> None:
    eight = with_section(version("8.5.0", fixes("CVE-2031-0110")))
    code, lines, errors = run(php_answers=php(eight=eight, states=states(_8_5="stable")))

    assert (code, errors) == (0, [])
    assert "php-8-5: supported branch without a rule. No version of it fixes a CVE yet." in lines


def test_a_branch_that_ends_has_no_rule_any_more(run) -> None:
    code, lines, _ = run(php_answers=php(states=states(_8_3="eol")))

    assert code == 1
    assert lines[-1] == "php-8-3: to remove. The official pages have no supported branch for it."
    assert lines[4].startswith(
        "php-old-branches: to change. fixed_in 8.4.3 instead of 8.3.7; affected: everything before "
        "8.3.7"
    )


def test_a_rule_for_an_ended_branch_is_enough_to_refuse_code_0(run) -> None:
    code, lines, errors = run(
        php_answers=php(), **{"php-8-1": ("8.1.5", "8.1.0", ["CVE-2031-0103"])}
    )

    assert (code, errors) == (1, [])
    assert lines[3:] == [
        *PHP_UP_TO_DATE,
        "php-8-1: to remove. The official pages have no supported branch for it.",
    ]


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        ("[]", "it does not have the expected form"),
        ('{"8": []}', "it does not have the expected form"),
        (states()[:-2], "it is not valid JSON"),
        (states(_8_5="future"), "the state of the branch 8.5 is unknown"),
        (states(_8_5=None), 'the field "state" is missing'),
        (states().replace('"8.4"', '"8.4.1"'), "the name of a branch does not have the expected"),
        (states().replace('"8.4"', '"9.4"'), "the name of a branch does not have the expected"),
        (states().replace(END, "soon"), 'the field "security_support_end" is not a date'),
    ],
)
def test_states_that_are_not_understood(run, page, cause) -> None:
    code, lines, errors = run(php_answers=php(states=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1 and f"not checked. {PHP_URLS[4]}: {cause}" in errors[0]


@pytest.mark.parametrize(
    ("changes", "cause"),
    [
        ({"_8_5": "stable"}, "the branch 8.5 of PHP has no changelog"),
        ({"_9_0": "stable"}, "the branch 9.0 of PHP has no changelog"),
        ({"_8_5": "eol"}, "the supported branches of PHP do not follow the other ones"),
        ({"_8_3": "eol", "_8_4": "eol"}, "the supported branches of PHP do not follow"),
        ({"_8_2": "stable", "_7_4": "stable"}, "the supported branches of PHP do not follow"),
    ],
)
def test_branches_that_do_not_go_with_the_changelogs(run, changes, cause) -> None:
    code, _, errors = run(php_answers=php(states=states(**changes)))

    assert code == 2 and f"not checked. {cause}" in errors[0]


@pytest.mark.parametrize("name", ["8.5", "8.3", "8.1", "5.3"])
def test_a_branch_with_a_changelog_and_no_state(run, name) -> None:
    eight = with_section(version("8.5.0", "New branch."))
    content = json.loads(states(_8_5="stable"))
    del content[name[0]][name]
    code, lines, errors = run(php_answers=php(eight=eight, states=json.dumps(content)))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert f"not checked. the branch {name} of PHP has a changelog, but no state." in errors[0]


def test_a_test_version_needs_no_state(run) -> None:
    eight = with_section(version("8.5.0RC1", "New branch.", title="Version 8.5.0 RC 1"))

    assert run(php_answers=php(eight=eight))[0] == 0


def test_an_old_branch_without_a_fix_has_no_end() -> None:
    with pytest.raises(tool.PageError, match="a branch of PHP has no version that fixes a CVE"):
        php_rules(
            eight=changelog(*PHP_8[:4], version("8.2.4", "Fixed a bug.")),
            advisories=json.dumps([ITEM]),
        )


# --- WordPress ---


def wp_expected(**pages: object) -> tool.Expected:
    """The rule that these pages give, without the network."""
    answers = wordpress(**pages)
    transport = httpx.MockTransport(lambda request: _php_answer(answers, request))
    rules = asyncio.run(tool._wordpress(httpx.AsyncClient(transport=transport)))
    assert list(rules) == ["wordpress-core"]
    return rules["wordpress-core"]


def with_nvd(*items: dict[str, object]) -> str:
    return nvd(*items, *WP_NVD)


def test_the_rule_of_wordpress_is_up_to_date(run) -> None:
    assert run(wp_answers=wordpress()) == (0, [*UP_TO_DATE.values(), WP_UP_TO_DATE], [])


def test_a_new_security_version_of_wordpress(run) -> None:
    states = wp_states(
        _5_2="insecure", _5_2_1="latest", _5_1_3="insecure", _5_1_10="outdated", _5_0_2="insecure"
    )
    page = json.dumps([*WP_LIST, wp_advisory("CVE-2031-0210", "5.2.1", "5.1.10")])
    code, lines, errors = run(wp_answers=wordpress(states=states, list=page))

    assert (code, errors) == (1, [])
    assert lines[3:] == [
        "wordpress-core: to change. fixed_in 5.2.1 instead of 5.1.3; affected: everything before "
        "5.2.1; also_fixed_in to add: 5.1.10; also_fixed_in to remove: 5.0.2; CVEs to add: "
        "CVE-2031-0210."
    ]


def test_only_an_older_branch_of_wordpress_has_a_new_version(run) -> None:
    states = wp_states(_4_7_2="insecure")
    code, lines, _ = run(wp_answers=wordpress(states=states))

    assert code == 1
    assert lines[3] == (
        "wordpress-core: to change. also_fixed_in to add: 4.7.10; also_fixed_in to remove: 4.7.2."
    )


def test_a_cve_to_add_or_to_remove_in_the_rule_of_wordpress(run) -> None:
    fixed_in, first, cves, *rest = WP_RULES["wordpress-core"]
    rule = (fixed_in, first, [*cves[1:], "CVE-2031-7777"], *rest)
    code, lines, _ = run(wp_answers=wordpress(), **{"wordpress-core": rule})

    assert code == 1
    assert lines[3] == (
        "wordpress-core: to change. CVEs to add: CVE-2031-0201; CVEs to remove: CVE-2031-7777."
    )


def test_the_rule_of_wordpress_is_to_add(run) -> None:
    code, lines, _ = run(wp_answers=wordpress(), **{"wordpress-core": None})

    assert code == 1
    assert lines[3] == (
        "wordpress-core: to add. fixed_in 5.1.3; affected: everything before 5.1.3; also_fixed_in "
        "to add: 4.7.2, 5.0.2; CVEs to add: CVE-2031-0201, CVE-2031-0202, CVE-2031-0204."
    )


@pytest.mark.parametrize(
    ("changes", "fixed_in", "also"),
    [
        (
            {"_5_1": "outdated", "_5_0_2": "insecure"},
            "5.1",
            ["4.7.2"],
        ),  # two numbers are a complete version
        ({"_5_1_3": "insecure"}, "5.2", ["4.7.2", "5.0.2"]),  # the last version of 5.1 is insecure
        ({"_5_0_1": "outdated", "_5_1": "outdated"}, "5.0", ["4.7.2"]),
        ({"_4_7_10": "insecure"}, "5.1.3", ["5.0.2"]),
        ({"_4_7": "outdated"}, "5.1.3", ["4.7", "5.0.2"]),
        ({"_5_10": "latest", "_5_2": "insecure"}, "5.10", ["4.7.2", "5.0.2", "5.1.3"]),
        ({"_1_5_1_1": "outdated"}, "5.1.3", ["1.5.1.1", "4.7.2", "5.0.2"]),
    ],
)
def test_the_versions_of_wordpress_without_a_known_flaw(changes, fixed_in, also) -> None:
    versions = tool.wordpress_versions(wp_states(**changes))

    assert (versions.fixed_in, list(versions.also_fixed_in)) == (fixed_in, also)


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        ("", "it is not valid JSON"),
        (wp_states()[:-5], "it is not valid JSON"),
        ("[]", "it does not have the expected form"),
        ("{}", "it does not have the expected form"),
        (wp_states(_5_3="future"), "the state of the version 5.3 is unknown"),
        (wp_states(_5_3=["latest"]), "the state of the version 5.3 is unknown"),
        (wp_states().replace('"5.1.3"', '"5.1.3-RC1"'), "a version does not have the expected"),
        (wp_states().replace('"5.1.3"', '"5"'), "a version does not have the expected form"),
        (wp_states().replace('"5.1.3"', '"1.5.1.1.1"'), "a version does not have the expected"),
        (wp_states(_5_2_0="outdated"), "the version 5.2.0 is there twice"),
        (wp_states(_5_2="outdated"), 'its "latest" version is missing, is not alone, or is not'),
        (wp_states(_5_1_3="latest"), 'its "latest" version is missing, is not alone, or is not'),
        (wp_states(_5_3="outdated"), 'its "latest" version is missing, is not alone, or is not'),
    ],
)
def test_versions_of_wordpress_that_are_not_understood(run, page, cause) -> None:
    code, lines, errors = run(wp_answers=wordpress(states=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1
    assert errors[0].startswith(f"wordpress-core: not checked. {WP_URLS[0]}: {cause}")


@pytest.mark.parametrize(
    ("item", "cause"),
    [
        (WP_LIST[0], "an advisory is there twice"),
        (wp_advisory("CVE-2031-0210", "5.1.3", state="draft"), "an advisory is not published"),
        (wp_advisory("CVE-2031-0210", "5.1.3", withdrawn_at=BEFORE), "an advisory is not publis"),
        (wp_advisory("CVE-31-1", "5.1.3"), "a CVE number does not have the expected form"),
        (wp_advisory("CVE-2031-0210"), "CVE-2031-0210 has no affected version"),
        (wp_advisory("CVE-2031-0210", "soon"), "the versions of CVE-2031-0210 do not have the"),
        (wp_advisory("CVE-2031-0210", "5.0.2 5.1.3"), "the versions of CVE-2031-0210 do not"),
        (wp_advisory("CVE-2031-0210", 5.1), "the versions of CVE-2031-0210 do not have the"),
        (wp_advisory("CVE-2031-0210", vulnerabilities=[{}]), "the versions of CVE-2031-0210 do"),
        (wp_advisory("CVE-2031-0210", vulnerabilities=["x"]), "the versions of CVE-2031-0210 do"),
        (
            wp_advisory(None, "soon", ghsa_id="GHSA-2"),
            "the versions of an advisory without a CVE number do not",
        ),
    ],
)
def test_an_advisory_of_wordpress_that_is_not_understood(run, item, cause) -> None:
    code, lines, errors = run(wp_answers=wordpress(list=json.dumps([*WP_LIST, item])))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1 and f"not checked. {WP_URLS[1]}: {cause}" in errors[0]


def test_a_list_of_advisories_of_wordpress_is_never_empty(run) -> None:
    code, _, errors = run(wp_answers=wordpress(list="[]"))

    assert code == 2 and f"{WP_URLS[1]}: it has no advisory." in errors[0]


def test_every_page_of_the_advisories_of_wordpress_is_read() -> None:
    first = page_of(json.dumps(WP_LIST).encode(), Link=f'<{NEXT}>; rel="next"')
    answers = {
        **wordpress(list=first),
        NEXT: json.dumps([wp_advisory("CVE-2031-0210", "5.1.3")]),
    }
    transport = httpx.MockTransport(lambda request: _php_answer(answers, request))
    rules = asyncio.run(tool._wordpress(httpx.AsyncClient(transport=transport)))

    assert "CVE-2031-0210" in rules["wordpress-core"].cves


@pytest.mark.parametrize("cve", ["CVE-2031-0210", None])
@pytest.mark.parametrize(
    ("fixed", "cause"),
    [
        ("5.1.4", "5.1.4, which is not in the list of versions"),
        ("5.2", "5.2.0, but the list of versions has no insecure version since 5.1.3"),
    ],
)
def test_an_advisory_that_does_not_go_with_the_list_of_versions(run, cve, fixed, cause) -> None:
    page = json.dumps([*WP_LIST, wp_advisory(cve, "5.0.2", fixed, ghsa_id="GHSA-2")])
    code, lines, errors = run(wp_answers=wordpress(list=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    name = cve or "an advisory without a CVE number"
    assert errors == [f"wordpress-core: not checked. {name} is fixed in WordPress {cause}."]


@pytest.mark.parametrize(
    ("matches", "fixed"),
    [
        ([cpe("5.1.3")], True),
        ([cpe("5.0")], True),
        ([{**cpe("5.1.3"), "versionStartIncluding": "5.0"}], True),
        ([{**cpe("5.1.3"), "versionStartExcluding": "5.0"}], True),
        ([cpe("4.4.0")], True),  # the same version as 4.4, and it can be absent from the list
        ([cpe("5.0.2"), cpe("5.1.3"), cpe("4.7.2")], True),
        ([cpe("4.7.2"), cpe(included="5.1")], False),
        ([cpe(included="5.0.1"), cpe("5.1.3")], True),  # the highest end counts
        ([cpe("5.1.3"), cpe(included="5.1.3")], False),
        ([cpe("5.1.3"), cpe()], False),  # one range has no end
        ([cpe()], False),
        ([cpe(version="5.1")], False),  # exact versions are not the end of a range
        ([cpe("5.0.2"), cpe(version="5.1"), cpe(version="-")], True),
        ([cpe("5.1.3", vulnerable=False)], False),
        ([cpe("5.0.2"), cpe(included="5.1", vulnerable=False)], True),
        ([cpe("5.1.3", product="wordpress:wordpress_mu"), cpe(vulnerable=False)], False),
        ([cpe("5.0.2"), cpe(included="9.9", product="wordpress:wordpress_mu")], True),
    ],
)
def test_the_cves_that_the_nvd_gives_as_fixed(matches, fixed) -> None:
    rule = wp_expected(nvd=with_nvd(nvd_item("CVE-2031-0210", *matches)))

    assert rule.cves - set(WP_CVES) == ({"CVE-2031-0210"} if fixed else set())
    assert not rule.later


def test_a_cve_of_the_nvd_that_is_fixed_later_is_only_named(run) -> None:
    """Except if an advisory says that fixed_in already fixes it."""
    later = [nvd_item(f"CVE-2031-02{number}", cpe("5.0.2"), cpe("5.2")) for number in (11, 10)]
    page = nvd(*later, nvd_item("CVE-2031-0202", cpe("5.2")), *WP_NVD)
    code, lines, errors = run(wp_answers=wordpress(nvd=page))

    assert (code, errors) == (0, [])
    assert lines[3:] == [
        WP_UP_TO_DATE,
        "wordpress-core: not in the rule, because the NVD says that they are fixed after 5.1.3: "
        "CVE-2031-0210, CVE-2031-0211.",
    ]


def test_a_fixed_version_of_wordpress_with_two_numbers_is_complete() -> None:
    states = wp_states(_5_1="outdated", _5_0_2="insecure")
    page = json.dumps([wp_advisory("CVE-2031-0210", "5.1")])
    items = [
        nvd_item(f"CVE-2031-02{number}", cpe(end)) for number, end in ((11, "5.1.0"), (12, "5.1"))
    ]
    rule = wp_expected(states=states, list=page, nvd=nvd(*items))

    assert rule.fixed_in == "5.1" and not rule.later
    assert rule.cves == {"CVE-2031-0210", "CVE-2031-0211", "CVE-2031-0212"}


def broken(**changes: object) -> dict[str, object]:
    return nvd_item("CVE-2031-0210", {**cpe("5.1.3"), **changes})


@pytest.mark.parametrize(
    ("page", "cause"),
    [
        ("", "it is not valid JSON"),
        ("[]", "it does not have the expected form"),
        ('{"totalResults": 0}', "it does not have the expected form"),
        (nvd(), "its number of CVEs is not the one that it announces"),
        (nvd(*WP_NVD, total=5), "its number of CVEs is not the one that it announces"),
        (nvd(*WP_NVD, total=3), "its number of CVEs is not the one that it announces"),
        (nvd(*WP_NVD, total="4"), "its number of CVEs is not the one that it announces"),
        (nvd(*WP_NVD, WP_NVD[0]), "its number of CVEs is not the one that it announces"),
        (nvd(*WP_NVD, WP_NVD[0], total=4), "its number of CVEs is not the one that it announces"),
        (with_nvd({}), 'the field "id" is missing'),
        (with_nvd({"cve": {"id": "CVE-31"}}), "a CVE number does not have the expected form"),
        (with_nvd({"cve": {"id": "CVE-2031-0210"}}), "the versions of CVE-2031-0210 do not have"),
        (with_nvd(nvd_item("CVE-2031-0210", PLUGIN)), "the versions of CVE-2031-0210 do not hav"),
        (with_nvd(nvd_item("CVE-2031-0210", cpe("5.1.3"), negate=True)), "the versions of CVE-20"),
        (with_nvd(broken(versionEndExcluding="5.1.3-RC1")), "the versions of CVE-2031-0210 do no"),
        (with_nvd(broken(versionEndExcluding=5.1)), "the versions of CVE-2031-0210 do not have"),
        (with_nvd(broken(versionEndIncluding="5.1")), "the versions of CVE-2031-0210 do not have"),
        (with_nvd(broken(versionEnd="5.1.3")), "the versions of CVE-2031-0210 do not have the ex"),
        (with_nvd(broken(vulnerable="yes")), "the versions of CVE-2031-0210 do not have the exp"),
        (with_nvd(broken(criteria=None)), "the versions of CVE-2031-0210 do not have the expecte"),
    ],
)
def test_an_answer_of_the_nvd_that_is_not_understood(run, page, cause) -> None:
    code, lines, errors = run(wp_answers=wordpress(nvd=page))

    assert code == 2 and lines == list(UP_TO_DATE.values())
    assert len(errors) == 1 and f"not checked. {WP_URLS[2]}: {cause}" in errors[0]


def test_a_negated_configuration_of_the_nvd_is_not_understood() -> None:
    item = nvd_item("CVE-2031-0210", cpe("5.1.3"))
    item["cve"]["configurations"][0]["negate"] = True

    with pytest.raises(tool.PageError, match="the versions of CVE-2031-0210 do not have the"):
        tool.wordpress_nvd(with_nvd(item))


@pytest.mark.parametrize("url", WP_URLS)
@pytest.mark.parametrize(
    ("answer", "cause"),
    [
        (lambda: page_of(b"", 403), "the server answered HTTP 403"),
        (lambda: httpx.ConnectError(HOSTILE), "it cannot be read (ConnectError)"),
        (lambda: "{", "it is not valid JSON"),
    ],
)
def test_one_missing_page_of_wordpress_stops_its_rule_only(run, url, answer, cause) -> None:
    code, lines, errors = run(php_answers=php(), wp_answers={**wordpress(), url: answer()})

    assert code == 2 and lines == [*UP_TO_DATE.values(), *PHP_UP_TO_DATE]
    assert errors == [f"wordpress-core: not checked. {url}: {cause}."]


def test_only_the_nvd_has_higher_limits(run, monkeypatch) -> None:
    """Its answer is longer and slower than the other ones."""
    asked = {}
    answer = httpx.MockTransport.handle_async_request

    async def record(self, request):
        asked[str(request.url)] = request.extensions["timeout"]["read"]
        return await answer(self, request)

    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", record)
    spaces = " " * 4_000_000

    assert run(wp_answers=wordpress(nvd=nvd(*WP_NVD) + spaces))[0] == 0
    assert asked == {
        **dict.fromkeys((tool.NGINX_URL, tool.APACHE_URL, *WP_URLS[:2]), 30.0),
        WP_URLS[2]: 120.0,
    }


@pytest.mark.parametrize(
    ("url", "size"), [(WP_URLS[0], 2_000_001), (WP_URLS[1], 2_000_001), (WP_URLS[2], 12_000_001)]
)
def test_an_answer_about_wordpress_that_is_too_long(run, url, size) -> None:
    code, _, errors = run(wp_answers={**wordpress(), url: page_of(b" " * size)})

    assert code == 2
    assert errors == [f"wordpress-core: not checked. {url}: it is too long."]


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


def test_php_and_wordpress_are_read_at_their_addresses_without_a_token(run, monkeypatch) -> None:
    for name in ("GITHUB_TOKEN", "GH_TOKEN", "NVD_API_KEY", "PATCHWORK_NVD_API_KEY"):
        monkeypatch.setenv(name, "fake-key-for-tests")
    asked = []
    answer = httpx.MockTransport.handle_async_request

    async def record(self, request):
        asked.append(str(request.url))
        assert not {"authorization", "apikey"} & set(request.headers)
        assert "fake-key-for-tests" not in str(request.headers.raw)
        return await answer(self, request)

    monkeypatch.setattr(httpx.MockTransport, "handle_async_request", record)

    assert run(php_answers=php(), wp_answers=wordpress())[0] == 0
    assert asked == [tool.NGINX_URL, tool.APACHE_URL, *PHP_URLS, *WP_URLS]


def test_the_command_checks_the_base_of_the_repository(monkeypatch) -> None:
    async def check(knowledge: Path) -> int:
        assert knowledge == ROOT / "knowledge"
        return 2

    monkeypatch.setattr(tool, "check", check)

    assert tool.main([]) == 2
