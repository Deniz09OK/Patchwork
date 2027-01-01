# Patchwork

English | [Français](README.fr.md)

[![Status of the CI](https://github.com/Deniz09OK/Patchwork/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Deniz09OK/Patchwork/actions/workflows/ci.yml)
[![Version on PyPI](https://img.shields.io/pypi/v/patchwork-scan)](https://pypi.org/project/patchwork-scan/)
[![Supported Python versions](https://img.shields.io/pypi/pyversions/patchwork-scan)](https://pypi.org/project/patchwork-scan/)
[![License of the project](https://img.shields.io/pypi/l/patchwork-scan)](LICENSE)

> Detect the known vulnerabilities in a website's stack, then explain precisely how to fix them.

Patchwork is an open source command-line tool that inspects a website **that you own or that you have permission to
test**. It detects the technologies and versions in use, compares them with public vulnerability data, and produces a
prioritized report. This data is CVE (the public list of known flaws), CISA KEV (the flaws that attackers already use)
and EPSS (the probability that a flaw is used soon). For the flaws covered by its knowledge base, the report gives a
**concrete, validated remediation**. The base is still small: when it has no entry for a flaw, the report says so and
never invents a fix.

Most scanners stop at "here is a list of CVEs". Patchwork's goal is the next step: *what should I change, and where?*

> **Status: pre-alpha.** Patchwork is a young project: it is usable and tested, but its options and its reports can
> still change.

Versions follow semantic versioning; see [`CHANGELOG.md`](CHANGELOG.md) and
[`docs/versioning.md`](docs/versioning.md).

## Demo

![Terminal recording: Patchwork scans the local demo lab, lists the exposures, components and CVEs it finds, then writes its reports](docs/demo/demo.gif)

A real scan of a local lab that is vulnerable on purpose, recorded with Patchwork 0.7.1. The cache of NVD (the US
database that describes the CVEs) was filled off camera, so a first scan is slower.

- Sample report: in [Markdown](docs/demo/report/patchwork-report.md), readable on GitHub, or in
  [HTML](docs/demo/report/patchwork-report.html), to download and open in a browser.
- All the files of the recording are in [`docs/demo/`](docs/demo/). To run the lab yourself, see
  [`demo/README.md`](demo/README.md).

A CVE found by version is to be verified: it is not a proof.

## What the tool does today

- Passive reconnaissance: HTTP headers, cookies, detection of technologies and their versions.
- CVE correlation: technology + version -> CPE (the names that NVD gives to products) -> NVD, enriched with CISA KEV and
  EPSS for prioritization.
- Misconfiguration checks. Available: exposure of `/.git/HEAD`, of `/server-status` and of directory listing
  (`active-safe` mode). Planned, not yet implemented: missing security headers, weak cookie flags, TLS checks.
- Remediation: a versioned, validated knowledge base (YAML) maps the flaws it covers to a fix (target version,
  configuration snippet).
- Report: Markdown / HTML / JSON with severity, priority, evidence, confidence level and, when the knowledge base has
  one, the fix.
- Optional AI, off by default, on your computer or online: it explains each problem in simple words, and never writes
  the steps of the fix. See [`docs/ai-setup.md`](docs/ai-setup.md).

## What the tool deliberately does not do

- No exploitation, no brute force, no denial of service, no scan without authorization.
- No search for flaws in the code of your own application (XSS, SQL injection, IDOR).

Details in [`docs/scope.md`](docs/scope.md).

## Legal notice

Only scan systems that you own or for which you have **explicit written authorization**. An unauthorized scan may be
illegal. The authors accept no liability for misuse. Read [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md).

## Installation

Patchwork is tested on Windows and Linux, not on macOS.

**Without Python**, the simplest way is [`uv`](https://docs.astral.sh/uv/), which downloads Python itself. On Windows:

```
winget install --id=astral-sh.uv -e
```

On macOS and Linux:

```
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Then, in a new terminal:

```
uv tool install patchwork-scan
```

**With Python 3.12 or later and [pipx](https://pipx.pypa.io/)**, which installs a Python command apart from your other
programs:

```
pipx install patchwork-scan
```

Then check the installation:

```
patchwork --version
```

If the terminal does not find `patchwork`, run `uv tool update-shell` (`pipx ensurepath` with pipx), then open a new
terminal. The package is called `patchwork-scan` because the name `patchwork` belongs to another PyPI project. The
command and the Python package keep their name, `patchwork`.

- **Update**: `pipx upgrade patchwork-scan`, or `uv tool upgrade patchwork-scan`.
- **Uninstall**: `pipx uninstall patchwork-scan`, or `uv tool uninstall patchwork-scan`. The folder `~/.patchwork`
  stays, with the cache, the ownership challenges and the settings file, which can contain your keys: delete it by hand.
- **Without installing it**: with `uv`, write `uvx patchwork-scan` instead of `patchwork` in any command.

## First scan

This example scans an old version of nginx on your own computer. It needs
[Docker](https://docs.docker.com/get-started/get-docker/):

```
docker run --rm -d --name patchwork-nginx -p 127.0.0.1:8080:80 nginx:1.18.0
patchwork scan http://127.0.0.1:8080 --i-am-authorized --allow-private --check-cve --format html
docker stop patchwork-nginx
```

The first command starts the server, which only your computer can reach. The second one scans it: the terminal shows
`nginx - 1.18.0`, then the CVEs of this version, the most urgent first. The third one stops the server and removes it.

**Then open `patchwork-report.html` in your browser: this is where the fixes are.** The file is in the folder where you
ran the command.

No key is needed. This first scan takes about 15 seconds: NVD is asked twice, with 6 seconds between the two requests.
The answers are kept for 24 hours, so the next scan takes 5 to 10 seconds. To scan again, add `--force`, which replaces
the report: without it, Patchwork does not overwrite the file and stops with the exit code `2`.

## Scan your own site

```
patchwork scan https://your-site.example --i-am-authorized --check-cve --format html
```

Replace `https://your-site.example` with the address of your site. `--i-am-authorized` means "this site is mine, or I
have a written authorization". The scan reads at most 25 pages, slowly (2 requests per second at most), and changes
nothing on the site.

## Understand the report

| In the report | What it means |
|---|---|
| "What to do first" | The top of the report, as soon as there is a CVE or a confirmed exposure: start there. It gives the exposures, then the components with CVEs, the most urgent first, and the fixed version if Patchwork knows it. |
| CVE | The number of a public flaw. |
| CVSS | Its severity, from 0 to 10. |
| KEV | "yes" means that attackers already use the flaw: fix it first. |
| EPSS | The probability, from 0 to 1, that the flaw is used in the next 30 days. |
| Priority | A number that only sorts the flaws: 10,000 if the flaw is in KEV, plus EPSS × 1,000, plus CVSS × 10. |
| Confidence "probable" | The flaw was found from the version number: it is to be verified. |
| Green badge, "Remediation that covers this CVE" | The fix covers this CVE. |
| Orange badge, "Indirect remediation" | It is the update of the component, but the rule does not cite this CVE: to be verified. |
| Red badge, "No validated remediation yet" | The knowledge base has no fix yet: see the advisories of the vendor. |
| Grey badge, "No CVE found for this version", "Not compared with the CVEs" or "CVEs not checked" | No CVE was found for this version, the component was not compared, or this scan did not check the CVEs. |

One update often fixes many CVEs: the CVEs of a component that have the same fix are in one card, and its badge then
says "these CVEs".

NVD can take weeks or months to link a recent CVE to a product: the most recent ones can be missing.

## Explain the problems with an AI (optional)

An AI can explain each problem in one or two simple sentences. It never writes the steps of the fix. The simplest way is
[Ollama](https://ollama.com): it is free, and nothing leaves your computer.

```
ollama pull llama3.2:3b
patchwork scan https://your-site.example --i-am-authorized --check-cve --ai local --format html
```

The [step-by-step guide](docs/ai-setup.md) explains everything, with the other programs and the online services.

## What Patchwork can fix today

Patchwork detects 100 technologies, but only 8 technologies are compared with the CVEs: nginx, Apache, PHP, Python,
Express, WordPress, Drupal and jQuery. This is what the knowledge base covers:

| Detected | Fix in the knowledge base |
|---|---|
| nginx | before 1.30.9, and from 1.31.0 to 1.31.10 |
| Apache HTTP Server | from 2.4.0 to 2.4.71 |
| jQuery | from 1.0.3 to 3.4.1 |
| Express | before 4.20.0 |
| Drupal | only for CVE-2018-7600 |
| PHP | only for CVE-2024-4577 |
| WordPress and Python | none yet: Patchwork only looks for their CVEs |
| The 92 other technologies | none: they are detected, but not compared with the CVEs |
| Exposures of the `active-safe` mode | one for each of the three: `/.git/HEAD`, `/server-status` and directory listing |

## Usage

The most common commands:

```
patchwork scan https://your-site.example --i-am-authorized --check-cve
patchwork scan https://your-site.example --i-am-authorized --check-cve --format html --output reports/ --force
patchwork scan https://your-site.example --i-am-authorized --check-cve --fail-on high
patchwork scan --help
```

The first one only writes in the terminal. The second one replaces the report of the folder `reports/`. The third one
gives the exit code `1` if a CVE has a high or critical score, for example to stop a CI. The last one lists every
option.

The exit code is `0` for a complete scan, `1` if a threshold such as `--fail-on` is reached, `2` if the command is
refused before the scan, `3` after an error or if the result is partial, and `130` after `Ctrl+C`.

[`docs/usage.md`](docs/usage.md) has the rest: every exit code in detail, the limits of the CVE search, the proof of
ownership and the `active-safe` mode, the files of the reports, the scan without a network and the AI.

## Documentation

| Document | Contents |
|---|---|
| [`docs/usage.md`](docs/usage.md) | Commands, options and exit codes in detail |
| [`docs/ai-setup.md`](docs/ai-setup.md) | Choose and set up an AI, step by step |
| [`docs/scope.md`](docs/scope.md) | What is in or out of scope, limits, roadmap |
| [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md) | Authorization model and security safeguards |
| [`docs/architecture.md`](docs/architecture.md) | Pipeline, directory layout, data models, stack |
| [`docs/testing.md`](docs/testing.md) | Test strategy and legal test targets |
| [`docs/ai.md`](docs/ai.md) | How the AI layer works, for developers |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Workflow, commit and PR conventions |
| [`SECURITY.md`](SECURITY.md) | Reporting a vulnerability in Patchwork itself |

A bug or an idea? Open an [issue](https://github.com/Deniz09OK/Patchwork/issues/new/choose) with the appropriate form,
with no real target, IP address or API key. A vulnerability in Patchwork itself is never reported in a public issue: see
[`SECURITY.md`](SECURITY.md).

## Development

To work on Patchwork itself, from the sources. Prerequisites: Python 3.12+ and [`uv`](https://docs.astral.sh/uv/).

```
uv sync
uv run pre-commit install
uv run pytest
uv run ruff check .
uv run mypy --strict src/
uv run python -m patchwork.remediation.validate knowledge
```

`uv run pytest` runs the whole suite, which takes about 20 minutes on a laptop. For a small change, only run the tests
that it concerns, for example `uv run pytest tests/unit/test_cli.py`.

After `uv sync`, the command is `uv run patchwork`, for example `uv run patchwork --help`. The workflow and the
conventions of the project are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

[MIT](LICENSE)
