"""The demo lab stays local, hardened and not exploitable: offline checks of its files.

The lab runs images that are outdated and vulnerable on purpose. Nothing here starts Docker: the
compose file, the Dockerfiles and the configuration files are read and checked, so that a mistake
(a port published on every interface, a CGI module, a base image that is not pinned) is caught by
the tests and not by an incident. ``lab_problems`` lists every way in which a lab folder breaks
the rules; the tests show it on the real lab (no problem) and on copies with one mistake each.
"""

import hashlib
import re
import shutil
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parent.parent.parent
DEMO = ROOT / "demo"

LOOPBACK_PORT = re.compile(r"^127\.0\.0\.1:\d{1,5}:\d{1,5}(/tcp)?$")
PINNED_IMAGE = re.compile(r"@sha256:[0-9a-f]{64}$")
SECRET_NAME = re.compile(r"KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL", re.IGNORECASE)
# No capability is added back: the lab runs as an unprivileged user on ports above 1024.
ALLOWED_CAPABILITIES: frozenset[str] = frozenset()

APACHE_ROOT = '"/usr/local/apache2/htdocs"'
ALLOWED_BLOCKS = {("Directory", APACHE_ROOT), ("Location", '"/server-status"')}
JQUERY = DEMO / "targets" / "shared" / "site" / "js" / "jquery-3.4.1.min.js"
# SHA-256 of the original jQuery 3.4.1 file (code.jquery.com, identical to the npm package).
JQUERY_SHA256 = "0925e8ad7bd971391a8b1e98be8e87a6971919eb5b60c196485941c3c1df089a"
JQUERY_HEADER = (
    "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */"
)


def _text(path: Path) -> str:
    return path.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _code(text: str) -> str:
    """The text without its comment lines."""
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))


# --- compose.yaml ---------------------------------------------------------------------------


def _port_problems(name: str, ports: object) -> list[str]:
    problems: list[str] = []
    for port in ports if isinstance(ports, list) else []:
        if isinstance(port, str):
            if not LOOPBACK_PORT.match(port):
                problems.append(f"{name}: port {port!r} is not published on 127.0.0.1 only")
        elif isinstance(port, dict):
            if port.get("host_ip") != "127.0.0.1":
                problems.append(f"{name}: port {port.get('published')!r} has no host_ip 127.0.0.1")
        else:
            problems.append(f"{name}: unreadable port {port!r}")
    return problems


def _volume_problems(name: str, volumes: object) -> list[str]:
    problems: list[str] = []
    for volume in volumes if isinstance(volumes, list) else []:
        text = volume if isinstance(volume, str) else str(volume.get("source", ""))
        if "docker.sock" in text:
            problems.append(f"{name}: the Docker socket must never be mounted")
        elif isinstance(volume, str) and not volume.endswith(":ro"):
            problems.append(f"{name}: volume {volume!r} is not read-only")
    return problems


def compose_problems(compose: dict[str, object]) -> list[str]:
    services = compose.get("services")
    if not isinstance(services, dict) or not services:
        return ["compose.yaml: no service"]
    problems: list[str] = []
    for name, service in services.items():
        if not isinstance(service, dict):
            problems.append(f"{name}: unreadable service")
            continue
        problems += _port_problems(name, service.get("ports"))
        problems += _volume_problems(name, service.get("volumes"))
        if service.get("privileged"):
            problems.append(f"{name}: privileged mode")
        for key in ("network_mode", "pid", "ipc", "userns_mode"):
            if service.get(key) == "host":
                problems.append(f"{name}: {key} host")
        if service.get("devices"):
            problems.append(f"{name}: devices are mapped")
        if "ALL" not in [str(item).upper() for item in service.get("cap_drop") or []]:
            problems.append(f"{name}: cap_drop must contain ALL")
        added = {str(item).upper() for item in service.get("cap_add") or []}
        if added - ALLOWED_CAPABILITIES:
            problems.append(f"{name}: capabilities added: {sorted(added - ALLOWED_CAPABILITIES)}")
        if service.get("read_only") is not True:
            problems.append(f"{name}: the root file system must be read-only")
        if "no-new-privileges:true" not in (service.get("security_opt") or []):
            problems.append(f"{name}: security_opt must contain no-new-privileges:true")
        if not service.get("mem_limit"):
            problems.append(f"{name}: no memory limit")
        if not service.get("pids_limit"):
            problems.append(f"{name}: no process limit")
        if str(service.get("user", "0")).split(":")[0] in {"0", "root", ""}:
            problems.append(f"{name}: the container must run as an unprivileged user")
        if "build" not in service and not PINNED_IMAGE.search(str(service.get("image", ""))):
            problems.append(f"{name}: image not pinned by digest")
        environment = service.get("environment") or {}
        names = (
            environment if isinstance(environment, dict) else [str(item) for item in environment]
        )
        problems += [
            f"{name}: {item!r} looks like a secret" for item in names if SECRET_NAME.search(item)
        ]
    return problems


# --- Dockerfiles and configuration files ----------------------------------------------------


def dockerfile_problems(name: str, text: str) -> list[str]:
    problems: list[str] = []
    code = _code(text)
    sources = re.findall(r"^FROM\s+(\S+)", code, re.MULTILINE)
    if not sources:
        problems.append(f"{name}: no FROM")
    problems += [
        f"{name}: base image {source!r} is not pinned by digest"
        for source in sources
        if not PINNED_IMAGE.search(source)
    ]
    if re.search(r"\b(curl|wget|git clone|pip install|apk add|apt-get)\b|\bADD\s+https?://", code):
        problems.append(f"{name}: the build must not download anything")
    if ".git/HEAD" not in code:
        problems.append(f"{name}: the synthetic .git/HEAD is not created")
    return problems


def apache_problems(conf: str, dockerfile: str) -> list[str]:
    problems: list[str] = []
    code = _code(conf)
    if re.search(r"^\s*LoadModule\b", code + "\n" + _code(dockerfile), re.MULTILINE):
        problems.append("apache: a module is loaded (lab.conf and the Dockerfile load none)")
    if re.search(r"cgi|ScriptAlias|ExecCGI", code + "\n" + _code(dockerfile), re.IGNORECASE):
        problems.append("apache: CGI is configured (no mod_cgi, no mod_cgid, no ScriptAlias)")
    listens = re.findall(r"^\s*Listen\s+(\S+)", code, re.MULTILINE)
    if listens != ["8081"]:
        problems.append(f"apache: lab.conf must contain exactly 'Listen 8081', found {listens}")
    outside = code
    for kind, target in re.findall(r"<(\w+)\s+([^>]+)>", code):
        if target.strip() in {'"/"', "/"}:
            problems.append("apache: lab.conf redefines the root directory block")
        elif (kind, target.strip()) not in ALLOWED_BLOCKS:
            problems.append(f"apache: unexpected block <{kind} {target.strip()}>")
    outside = re.sub(r"<(\w+)\s+[^>]+>.*?</\1>", "", outside, flags=re.DOTALL)
    if re.search(r"^\s*Require\b", outside, re.MULTILINE):
        problems.append("apache: a Require directive is outside of the two allowed blocks")
    if re.search(r"\bRequire\b|<Directory", _code(dockerfile)):
        problems.append("apache: the Dockerfile must not edit the access rules of httpd.conf")
    if _code(dockerfile).count("Include conf/lab.conf") != 1:
        problems.append("apache: the Dockerfile must include conf/lab.conf exactly once")
    return problems


def nginx_problems(conf: str) -> list[str]:
    code = _code(conf)
    listens = re.findall(r"^\s*listen\s+([^;]+);", code, re.MULTILINE)
    problems = []
    if listens != ["8082"]:
        problems.append(f"nginx: nginx.conf must contain exactly 'listen 8082', found {listens}")
    if re.search(r"^\s*user\s+root\b", code, re.MULTILINE):
        problems.append("nginx: the workers must not run as root")
    return problems


# --- The lab folder -------------------------------------------------------------------------


def _dockerfile(root: Path, build: object) -> Path:
    if isinstance(build, dict):
        return root / str(build.get("context", ".")) / str(build.get("dockerfile", "Dockerfile"))
    return root / str(build) / "Dockerfile"


def lab_problems(root: Path) -> list[str]:
    """Every way in which the lab folder ``root`` breaks the rules; empty if it holds."""
    try:
        compose = yaml.safe_load(_text(root / "compose.yaml"))
    except (OSError, yaml.YAMLError) as error:
        return [f"compose.yaml: {error}"]
    problems = compose_problems(compose)
    for name, service in (compose.get("services") or {}).items():
        if isinstance(service, dict) and "build" in service:
            dockerfile = _dockerfile(root, service["build"])
            if not dockerfile.is_file():
                problems.append(f"{name}: {dockerfile.name} not found")
                continue
            problems += dockerfile_problems(name, _text(dockerfile))
    apache, nginx = root / "targets" / "apache", root / "targets" / "nginx"
    problems += apache_problems(_text(apache / "lab.conf"), _text(apache / "Dockerfile"))
    problems += nginx_problems(_text(nginx / "nginx.conf"))
    problems += [
        f"{path.relative_to(root)}: a .git entry cannot be versioned" for path in root.rglob(".git")
    ]
    return problems


# --- The real lab ---------------------------------------------------------------------------


def test_the_demo_lab_follows_every_rule() -> None:
    assert lab_problems(DEMO) == []


def test_the_published_jquery_is_the_original_file() -> None:
    raw = JQUERY.read_bytes()  # the exact bytes: demo/.gitattributes keeps Git from touching them

    assert raw.decode("utf-8").startswith(JQUERY_HEADER)
    assert hashlib.sha256(raw).hexdigest() == JQUERY_SHA256


def test_the_two_targets_share_one_page_and_one_jquery_file() -> None:
    compose = yaml.safe_load(_text(DEMO / "compose.yaml"))
    contexts = {name: service["build"]["context"] for name, service in compose["services"].items()}

    assert contexts == {"apache-lab": "./targets", "nginx-lab": "./targets"}
    for name in ("apache", "nginx"):
        assert "COPY shared/site/" in _text(DEMO / "targets" / name / "Dockerfile")
    assert sorted(DEMO.rglob("jquery*.js")) == [JQUERY]


def test_the_lab_files_keep_lf_line_endings_whatever_the_git_settings() -> None:
    attributes = _text(DEMO / ".gitattributes")

    assert "* text eol=lf" in attributes.splitlines()
    assert "*.js -text" in attributes.splitlines()
    crlf = [
        str(path.relative_to(DEMO))
        for path in DEMO.rglob("*")
        if path.is_file() and path.suffix != ".js" and b"\r\n" in path.read_bytes()
    ]
    assert crlf == []


def test_the_site_page_loads_jquery_by_its_versioned_name() -> None:
    page = _text(JQUERY.parent.parent / "index.html")

    assert 'src="js/jquery-3.4.1.min.js"' in page


@pytest.mark.parametrize("name", ["README.md", "README.fr.md"])
def test_each_readme_starts_with_the_warning_and_names_the_only_address(name: str) -> None:
    lines = _text(DEMO / name).splitlines()
    head = "\n".join(lines[:12])

    assert ("WARNING" in head) or ("AVERTISSEMENT" in head)
    assert "127.0.0.1" in head
    assert lines[2] == (
        "English | [Français](README.fr.md)"
        if name == "README.md"
        else "[English](README.md) | Français"
    )


def test_no_file_of_the_lab_assigns_an_api_key() -> None:
    assignment = re.compile(r"NVD_API_KEY\s*[=:]\s*\S|apiKey\s*[=:]\s*\S", re.IGNORECASE)
    files = [path for path in DEMO.rglob("*") if path.is_file() and path.suffix != ".js"]

    assert files
    assert [str(path) for path in files if assignment.search(_text(path))] == []


def test_the_lab_is_left_out_of_the_source_distribution() -> None:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    excluded = config["tool"]["hatch"]["build"]["targets"]["sdist"]["exclude"]

    assert {"/demo", "/docs/demo"} <= set(excluded)


# --- The checks themselves: each mistake is caught -------------------------------------------


def broken_copy(tmp_path: Path, name: str, old: str, new: str) -> Path:
    """A copy of the real lab where ``old`` is replaced by ``new`` in the file ``name``."""
    lab = tmp_path / "demo"
    shutil.copytree(DEMO, lab, ignore=shutil.ignore_patterns("*.js"))
    path = lab / name
    text = _text(path)
    assert old in text, f"{old!r} not found in {name}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8", newline="\n")
    return lab


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (
            '"127.0.0.1:8081:8081"',
            '"0.0.0.0:8081:8081"',
            "port '0.0.0.0:8081:8081' is not published",
        ),
        (
            '"127.0.0.1:8081:8081"',
            '"8081:8081"',
            "port '8081:8081' is not published on 127.0.0.1 only",
        ),
        ('"127.0.0.1:8082:8082"', '"[::]:8082:8082"', "port '[::]:8082:8082' is not published"),
        ("    read_only: true\n", "", "the root file system must be read-only"),
        ("    cap_drop:\n      - ALL\n", "", "cap_drop must contain ALL"),
        ("    security_opt:\n      - no-new-privileges:true\n", "", "no-new-privileges:true"),
        ("    mem_limit: 128m\n", "", "no memory limit"),
        ('    user: "65534:65534"\n', '    user: "0:0"\n', "unprivileged user"),
        ("    read_only: true\n", "    read_only: true\n    privileged: true\n", "privileged mode"),
        (
            "    read_only: true\n",
            "    read_only: true\n    network_mode: host\n",
            "network_mode host",
        ),
        (
            "    read_only: true\n",
            "    read_only: true\n    cap_add: [SYS_ADMIN]\n",
            "capabilities added",
        ),
        (
            "    read_only: true\n",
            "    read_only: true\n    volumes: ['/var/run/docker.sock:/var/run/docker.sock']\n",
            "Docker socket",
        ),
        (
            "    read_only: true\n",
            "    read_only: true\n    environment:\n      NVD_API_KEY: x\n",
            "looks like a secret",
        ),
    ],
)
def test_a_mistake_in_the_compose_file_is_caught(
    tmp_path: Path, old: str, new: str, expected: str
) -> None:
    problems = lab_problems(broken_copy(tmp_path, "compose.yaml", old, new))

    assert any(expected in problem for problem in problems), problems


@pytest.mark.parametrize(
    ("old", "new", "expected"),
    [
        (
            "Listen 8081\n",
            "Listen 8081\nLoadModule cgi_module modules/mod_cgi.so\n",
            "a module is loaded",
        ),
        (
            "Listen 8081\n",
            "Listen 8081\nLoadModule cgid_module modules/mod_cgid.so\n",
            "CGI is configured",
        ),
        (
            "Listen 8081\n",
            "Listen 8081\nScriptAlias /cgi-bin/ /usr/local/apache2/cgi-bin/\n",
            "CGI is configured",
        ),
        ("    Options Indexes\n", "    Options Indexes ExecCGI\n", "CGI is configured"),
        ("Listen 8081\n", "Listen 8081\nListen 80\n", "exactly 'Listen 8081'"),
        (
            "Listen 8081\n",
            'Listen 8081\n<Directory "/">\n    Require all granted\n</Directory>\n',
            "redefines the root directory block",
        ),
        (
            "Listen 8081\n",
            "Listen 8081\nRequire all granted\n",
            "outside of the two allowed blocks",
        ),
        ("Listen 8081\n", "Listen 8081\n<Directory /etc>\n</Directory>\n", "unexpected block"),
    ],
)
def test_a_mistake_in_the_apache_configuration_is_caught(
    tmp_path: Path, old: str, new: str, expected: str
) -> None:
    problems = lab_problems(broken_copy(tmp_path, "targets/apache/lab.conf", old, new))

    assert any(expected in problem for problem in problems), problems


@pytest.mark.parametrize(
    ("file", "old", "new", "expected"),
    [
        (
            "targets/apache/Dockerfile",
            "FROM httpd:2.4.49-alpine@sha256:",
            "FROM httpd:2.4.49-alpine@sha256-unpinned:",
            "is not pinned by digest",
        ),
        (
            "targets/nginx/Dockerfile",
            "FROM nginx:1.18.0-alpine@sha256:",
            "FROM nginx:latest@sha256-unpinned:",
            "is not pinned by digest",
        ),
        (
            "targets/apache/Dockerfile",
            "RUN set -eu; \\\n",
            "RUN wget -q https://example.invalid/x; \\\n",
            "must not download anything",
        ),
        (
            "targets/apache/Dockerfile",
            "echo 'Include conf/lab.conf' >> /usr/local/apache2/conf/httpd.conf; \\\n",
            "echo 'Require all granted' >> /usr/local/apache2/conf/httpd.conf; \\\n",
            "must not edit the access rules",
        ),
        ("targets/nginx/nginx.conf", "listen 8082;", "listen 80;", "exactly 'listen 8082'"),
    ],
)
def test_a_mistake_in_a_dockerfile_or_in_nginx_is_caught(
    tmp_path: Path, file: str, old: str, new: str, expected: str
) -> None:
    problems = lab_problems(broken_copy(tmp_path, file, old, new))

    assert any(expected in problem for problem in problems), problems


def test_a_git_folder_in_the_lab_is_caught(tmp_path: Path) -> None:
    lab = broken_copy(tmp_path, "compose.yaml", "name: patchwork-demo", "name: patchwork-demo")
    (lab / "targets" / "nginx" / "html" / ".git").mkdir()

    assert any("a .git entry cannot be versioned" in problem for problem in lab_problems(lab))


def test_a_mistake_is_reported_once_per_rule_and_the_real_lab_has_none(tmp_path: Path) -> None:
    lab = broken_copy(tmp_path, "compose.yaml", '"127.0.0.1:8081:8081"', '"0.0.0.0:8081:8081"')

    assert lab_problems(lab) == [
        "apache-lab: port '0.0.0.0:8081:8081' is not published on 127.0.0.1 only"
    ]
