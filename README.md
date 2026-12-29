# Patchwork

English | [Français](README.fr.md)

> Detect the known vulnerabilities in a website's stack, then explain precisely how to fix them.

Patchwork is an open source command-line tool that inspects a website **that you own or that you have permission to
test**. It detects the technologies and versions in use, compares them with public vulnerability data, and produces a
prioritized report. This data is CVE (the public list of known flaws), CISA KEV (the flaws that attackers already use)
and EPSS (the probability that a flaw is used soon). For the flaws covered by its knowledge base, the report gives a
**concrete, validated remediation**. The base is still small: when it has no entry for a flaw, the report says so and
never invents a fix.

Most scanners stop at "here is a list of CVEs". Patchwork's goal is the next step: *what should I change, and where?*

> **Status: pre-alpha, milestone M6 (optional local AI, experimental) implemented.** Passive reconnaissance, CVE
> correlation, remediation knowledge base, JSON, Markdown and HTML reports, `active-safe` mode (proof of ownership and
> three read-only probes) and optional adaptation of remediations by a local Ollama model (disabled by default) are
> available. The design is in [`docs/`](docs/).

Versions follow semantic versioning; see [`CHANGELOG.md`](CHANGELOG.md) and
[`docs/versioning.md`](docs/versioning.md).

## Demo

![Terminal recording: Patchwork scans the local demo lab, lists the exposures, components and CVEs it finds, then writes its reports](docs/demo/demo.gif)

A real scan of a local lab that is vulnerable on purpose, recorded with Patchwork 0.7.0. The cache of NVD (the US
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
- Optional AI layer (disabled by default, local first) to adapt a validated fix to the user's context. See
  [`docs/ai.md`](docs/ai.md).

## What the tool deliberately does not do

- No exploitation, no brute force, no denial of service, no scan without authorization.
- No discovery of flaws in custom application code (XSS, SQLi, IDOR) in the MVP.

Details in [`docs/scope.md`](docs/scope.md).

## Legal notice

Only scan systems that you own or for which you have **explicit written authorization**. An unauthorized scan may be
illegal. The authors accept no liability for misuse. Read [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md).

## Installation

Patchwork is published on PyPI as **`patchwork-scan`**: the name `patchwork` belongs to another PyPI project. The
command and the Python package keep their name, `patchwork`. Python 3.12+ is required.

With [pipx](https://pipx.pypa.io/), which installs a Python command apart from your other programs:

```
pipx install patchwork-scan
```

or with [`uv`](https://docs.astral.sh/uv/), which can also download Python:

```
uv tool install patchwork-scan
```

Then check the installation:

```
patchwork --version
```

If the terminal does not find `patchwork`, run `pipx ensurepath` (`uv tool update-shell` with `uv`), then open a new
terminal.

- **Update**: `pipx upgrade patchwork-scan`, or `uv tool upgrade patchwork-scan`.
- **Uninstall**: `pipx uninstall patchwork-scan`, or `uv tool uninstall patchwork-scan`. The folder `~/.patchwork`
  stays, with the cache and the ownership challenges: delete it by hand.
- **Without installing it**: with `uv`, write `uvx patchwork-scan` instead of `patchwork` in any command.

## First scan

This example scans an old version of nginx on your own computer. It needs
[Docker](https://docs.docker.com/get-started/get-docker/):

```
docker run --rm -d --name patchwork-nginx -p 127.0.0.1:8080:80 nginx:1.18.0
patchwork scan http://127.0.0.1:8080 --i-am-authorized --allow-private --check-cve
docker stop patchwork-nginx
```

The first command starts the server, which only your computer can reach. The second one scans it: Patchwork shows
`nginx - 1.18.0`, then the CVEs of this version, the most urgent first. The third one stops the server and removes it.

Without an NVD key, this first scan takes about 15 seconds: NVD is asked twice, with 6 seconds between the two requests.
The answers are kept for 24 hours, so the next scan takes about 5 seconds.

## Usage

The `patchwork scan` command requires `--i-am-authorized`, explores the target within the configured limits and prints
the detected components with their version and confidence level. Local targets require `--allow-private`:

```
patchwork scan http://127.0.0.1:8080 --i-am-authorized --allow-private --max-pages 25 --max-depth 2
```

The address must be complete, with `http://` or `https://`. A mistyped address gives the exit code `2`, before any
request, with the reason and an example. So does a private address, or a name that leads to one such as `localhost`,
without `--allow-private`: the message names the option.

A page that fails (redirect to another origin, response too large or too slow, network error) only stops its own branch
of the crawl: it is reported with a warning and the pages already explored are kept. If the exploration is interrupted
by a scan error (target unreachable or rate-limiting, certificate refused, maximum duration exceeded), the partial
results are displayed and the exit code is `3`. The code is `3` too when a page cannot be read whole (compressed more
than once, or with br, zstd or compress, or cut before the end of its compressed data), when it has so many links that
some were ignored, and when the site uses more than 10 versions of one technology.

If the start page answers with an error (HTTP 400 or more), the scan is partial: the exit code is `3`. The page is still
analyzed, the exploration goes on and the reports are written. The message gives the HTTP number and what to do, such as
scanning the address of a page that exists. A broken link to another page changes nothing. Only 429 and 503 are an
exception, because the site asks to slow down: Patchwork tries three times, or once if the site asks to wait more than
10 seconds, then the scan fails (code `3`, without a report). Scan the site again later.

If the start page cannot be read at all, the scan fails too (code `3`, without a report). If no page can be explored
because of `robots.txt` or of a redirect to another origin, the code is `3` too, but the reports are still written: the
message gives the reason and, for a redirect, the origin to scan.

The `--check-cve` option adds the correlation of recognized versions with NVD, CISA KEV and FIRST EPSS. It only contacts
these public services (never the target) and uses the local cache `~/.patchwork/cache.sqlite3`, valid for 24 h. An
optional NVD key can be provided with the `NVD_API_KEY` environment variable. A match remains **probable**: it does not
prove exploitability and must be confirmed on a target that you are authorized to test. NVD knows nginx under two names:
without a key, each version of nginx takes about 6 seconds more.

Patchwork detects 100 technologies, but only 8 technologies are compared with the CVEs: nginx, Apache, PHP, Python,
Express, WordPress, Drupal and jQuery. The terminal and the reports name each component that was not compared, with the
reason: a technology that Patchwork does not compare, an unknown version, a partial version such as `Apache/2.4`, which
does not say which release is installed, or missing NVD data. Only missing NVD data changes the exit code, to `3`.

This comparison has two limits, which the reports repeat:

- NVD can take weeks or months to link a recent CVE to a product: the most recent ones can be missing.
- A distribution, such as Debian or Ubuntu, often fixes a CVE without changing the version number. When a component
  comes from the package of a distribution, a warning says that some of its CVEs can already be fixed. These CVEs stay
  "probable" and count in `--fail-on`.

Each result shows its confidence, capped at "probable". A CVE is "possible (to be verified manually)" in two cases: NVD
limits it to an operating system, which Patchwork does not detect, or NVD does not say which versions it affects. These
CVEs come after all the others, and the terminal and the reports give the reason.

### Ownership challenge (preparation for active-safe mode)

`patchwork verify https://lab.example` creates a local 24 h challenge and shows how to publish the token (file
`/.well-known/patchwork-verify.txt` or `<meta name="patchwork-verify">` tag). The command makes **no request**: it only
prepares the challenge. The token is shown only once and only its SHA-256 is kept in `~/.patchwork/challenges.json`; on
Windows, restrictive file permissions are not guaranteed.

Once the token is published, `patchwork verify https://lab.example --check --i-am-authorized` verifies the publication
(**at most two requests**: the file, then the meta tag in the `<head>` of `/`). The file is the surest method: the tag
is refused if the `<head>` is badly written or if `/` is not an HTML page. Without `--i-am-authorized`, nothing is sent.
HTTPS is required for a public host; a private target requires `--allow-private`. Only loopback (your own computer, such
as `127.0.0.1` or `localhost`) is exempt: the command says `loopback_exempt` and sends no request. Redirects are never
followed. The command confirms the proof and the pinned addresses. `patchwork scan --mode active-safe` repeats this
verification on every scan.

### Active mode (`--mode active-safe`)

`--mode passive` (default) only sends ordinary GET and HEAD requests and never contacts the probe catalog.
`--mode active-safe` adds **three read-only probes**: `GET /.git/HEAD`, `GET /server-status` and `GET /` (directory
listing), with no parameter and no redirect followed. It requires `--i-am-authorized` and a proof of ownership.

Below, the first command creates the challenge and shows the token, to be published on the target. The second one is
optional: it verifies the publication. The third one runs the active scan and writes the reports.

```
patchwork verify https://lab.example
patchwork verify https://lab.example --check --i-am-authorized
patchwork scan https://lab.example --i-am-authorized --mode active-safe --fail-on-exposure --format json --format markdown --format html --output reports/
```

How an active scan runs: ownership verification (at most two requests, **before** any reconnaissance), passive
reconnaissance, active probes, CVE correlation if `--check-cve`, reports. Without a valid proof, the command exits with
`2`: no reconnaissance, no probe. Reconnaissance and probes only connect to the addresses pinned by the proof (no new
DNS resolution). Loopback targets are exempt from the proof, but keep `--allow-private`; a private address that is not
loopback is never exempt; with `--allow-private`, HTTP is accepted for a private address, while a public host requires
HTTPS. Probes are limited to 12 requests in total, bodies are read up to 4 KiB, and they stop at the first rate limit
(429/503), series of errors, proof expiry or exceeded duration: the remaining probes are noted "not run" in the report,
never "not exposed".

The report contains the proof (method, dates, short challenge identifier; never the token nor its full hash), the
results of the three probes (`exposed`, `not_exposed`, `inconclusive`, `error`), their remediation and the data quality.
A home page that redirects to another page of the site is not a listing: the probe gives `not_exposed`, and the redirect
is not followed. `--fail-on-exposure` makes the command exit with `1` if at least one exposure is confirmed; without it,
an exposure never changes the exit code. An observed exposure does not prove that it was exploited.

### Reports and failure threshold

Without `--format`, nothing is written to disk: only the console output exists. `--format` is repeatable (`markdown`,
`html`, `json`) and `--output` chooses the folder (created if necessary, current folder by default):

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format json --format markdown --format html --output reports/
```

The files have fixed names, unrelated to the target: `patchwork-report.json`, `patchwork-report.md` and
`patchwork-report.html`. The JSON uses the `schema_version: 4` format and follows the published schema
`src/patchwork/report/schemas/report-v4.schema.json` (the v1, v2 and v3 schemas remain published, unchanged, for older
reports); the HTML is a standalone page with no script or external resource. No file is overwritten without `--force`
(the check is done before the scan, for all the requested formats). Each file is written atomically: a report is never
half-written and no temporary file remains after a failure. `--output` refuses a folder located inside Patchwork's code
or its remediation knowledge base (`knowledge/`). It accepts `~` for your home folder. If the folder exists, Patchwork
checks before the scan that it can write there: otherwise, the exit code is `2` and nothing is sent. A folder that does
not exist is created with the reports: if this fails, the exit code is `3`.

`--fail-on low|medium|high|critical` (with `--check-cve`) makes the command exit with code `1` if a result has a CVSS
base score whose level reaches the threshold (order: `low` < `medium` < `high` < `critical`). A result with no CVSS
score is never counted, and is never treated as critical. A "possible" result, to be verified manually, is never counted
either. The score is the one of CVSS v3.1, else v3.0, v4.0 or v2.

| Code | Meaning |
|---|---|
| `0` | complete scan, no `--fail-on` threshold reached, no exposure with `--fail-on-exposure` |
| `1` | complete scan, `--fail-on` threshold reached or exposure confirmed with `--fail-on-exposure` |
| `2` | usage or authorization: incompatible options, **mistyped address, private address without `--allow-private`**, destination refused or protected, existing file without `--force`, `--fail-on` without `--check-cve`, `--fail-on-exposure` without `--mode active-safe`, **proof of ownership missing, expired or refused** (detected before any reconnaissance and any probe) |
| `3` | runtime error, **expected or not**, **or partial result**: reconnaissance impossible, **start page in error (HTTP 400 or more)**, no page explored, exploration interrupted or partial, NVD data missing or incomplete, unreadable cache, report could not be written, **target unreachable during verification, probe interrupted, not run, in error or inconclusive** |
| `130` | stopped with `Ctrl+C`: one line says so |

The codes are resolved in this order: `2` before the scan, then `3` takes precedence over `1`, then `1`, then `0`. A
partial scan therefore exits with `3` even if a threshold is reached. The reports are still written in that case (they
document the degraded state: unavailable or stale sources, components not evaluated, pages not explored), unless
reconnaissance failed or the CVE step crashed. Status messages are printed on the error output; the standard output is
unchanged.

An unexpected error exits with `3` in every command, and the reports may then be missing. The error output gives the
type of the error and where it happened (file, line, function), but not its message, which can quote a response of the
target. The environment variable `PATCHWORK_DEBUG=1` shows the full trace, without the local variables and with the
control characters escaped: read it before you share it. Any other value has no effect.

Robustness of `--check-cve`:

- A request that meets a transient error (HTTP 429, 5xx, network error) is tried at most 4 times, with exponential
  backoff and jitter capped at 30 s; `Retry-After` is honored, and a value above the cap stops the attempts. Other
  client errors (4xx) are never retried.
- Requests are spaced according to the limits published by NVD: 6 s without an API key, 0.6 s with a key.
- If KEV or EPSS is unavailable, the NVD correlations are kept: the missing enrichment is marked "unavailable", the
  priority is flagged "incomplete" and a warning is displayed. The exit code does not change.
- If NVD is unavailable for a component, the others are still evaluated; the components not evaluated are listed and the
  exit code is `3`. With no NVD data at all, the code is `3` too, and neither the terminal nor the reports announce
  `No applicable CVE was found`.
- Offline, a cache that is still fresh is enough. A stale cache is only used if you request it with
  `--allow-stale-cache`; it is then flagged by a warning and by a marker on each result.
- A corrupted cache file produces a clear message and exit code `3`; delete `~/.patchwork/cache.sqlite3` to recreate
  it. If another program is using the cache, the message says to try again later: do not delete it.
- A cached response dated in the future, for example after the clock of the computer was wrong, counts as stale.

### Adaptation by local AI (optional)

AI is **disabled by default**: with no option, the behavior and outputs do not change (`ai: not_requested` in the JSON).
To have the text of CVE and component remediations adapted by a local model (Ollama on a loopback address, never a
remote provider):

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format markdown --format html --ai local
patchwork scan https://lab.example --i-am-authorized --format json --ai local --ai-model qwen3.5:2b-q4_K_M --no-ai-cache
patchwork ai status
```

- **Without a graphics card, expect no adapted text**: each answer is limited to 60 seconds, and a processor alone
  usually needs more. The scan then keeps the text of the knowledge base.
- Patchwork never downloads or installs a model: install it yourself (`ollama pull qwen3.5:4b-q4_K_M`, about 3.3 GB).
- `--ai local` requires `--format` (the adapted text only appears in the reports). `--ai-model` (default
  `qwen3.5:4b-q4_K_M`) and `--no-ai-cache` (neither reads nor writes the 30-day cache) only make sense with `--ai`.
- The text from the knowledge base remains unchanged and is displayed first; the adapted text is separate, flagged as
  **generated and to be verified before applying**.
- **Degradation with no effect on the exit code**: AI unavailable, slow or response rejected -> the text from the
  knowledge base is kept, with a fixed warning (never the prompt, the response or a message from the server); cache
  failure (locked file, disk) -> warning, the cache is no longer used and the scan continues. Codes `0`, `1`, `2` and `3`
  keep their meaning.
- `patchwork ai status` describes the configuration (provider, default model, cache, limits) **without sending any
  request**: it verifies neither that Ollama is running nor that the model is installed.

## Documentation

| Document | Contents |
|---|---|
| [`docs/scope.md`](docs/scope.md) | What is in or out of scope, limits, roadmap |
| [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md) | Authorization model and security safeguards |
| [`docs/architecture.md`](docs/architecture.md) | Pipeline, directory layout, data models, stack |
| [`docs/testing.md`](docs/testing.md) | Test strategy and legal test targets |
| [`docs/ai.md`](docs/ai.md) | Optional AI layer and privacy policy |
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

After `uv sync`, the command is `uv run patchwork`, for example `uv run patchwork --help`. The workflow and the
conventions of the project are in [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

[MIT](LICENSE)
