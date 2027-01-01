# Usage

English | [Français](fr/usage.md)

The commands, options and exit codes of Patchwork in detail. To install it and run a first scan, start with the
[README](../README.md). `patchwork scan --help` lists every option in the terminal.

## Scan a site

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

## Look for the CVEs (`--check-cve`)

The `--check-cve` option adds the correlation of recognized versions with NVD, CISA KEV and FIRST EPSS. It only contacts
these public services (never the target) and uses the local cache `~/.patchwork/cache.sqlite3`, valid for 24 h. An
optional NVD key can be provided with `NVD_API_KEY`, in the environment or in the settings file that
`patchwork ai setup` creates. A match remains **probable**: it does not prove exploitability and must be confirmed on a
target that you are authorized to test. NVD knows nginx under two names: without a key, each version of nginx takes
about 6 seconds more.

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

## Ownership challenge (preparation for active-safe mode)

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

## Active mode (`--mode active-safe`)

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

## Reports and failure threshold

Without `--format`, nothing is written to disk: only the console output exists. `--format` is repeatable (`markdown`,
`html`, `json`) and `--output` chooses the folder (created if necessary, current folder by default):

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format json --format markdown --format html --output reports/
```

The files have fixed names, unrelated to the target: `patchwork-report.json`, `patchwork-report.md` and
`patchwork-report.html`. The JSON uses the `schema_version: 5` format and follows the published schema
`src/patchwork/report/schemas/report-v5.schema.json` (the schemas v1 to v4 remain published, unchanged, for older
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

## Exit codes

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

If the program that reads the output stops before the end, for example `head`, the scan still goes to its end: the
reports are written, and the exit code is the same. There is one exception: in Windows PowerShell 5.1,
`| Select-Object -First` stops Patchwork itself, and the reports are not written. PowerShell 7 lets it finish.

An unexpected error exits with `3` in every command, and the reports may then be missing. The error output gives the
type of the error and where it happened (file, line, function), but not its message, which can quote a response of the
target. The environment variable `PATCHWORK_DEBUG=1` shows the full trace, without the local variables and with the
control characters escaped: read it before you share it. Any other value has no effect.

## Robustness of `--check-cve`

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

## Explain the problems with an AI (optional)

To choose an AI and set it up step by step, read the [guide](ai-setup.md). This part is the reference of the options.

The AI is **off by default**: without an option, no AI is called and the JSON says `ai: not_requested`. With it, the
Markdown and HTML reports show a short explanation just above the steps of each fix, and the JSON has it too. The steps
always come from the knowledge base.

```
patchwork scan https://lab.example --i-am-authorized --check-cve --format html --ai local
patchwork scan https://lab.example --i-am-authorized --check-cve --format html --ai online
patchwork scan https://lab.example --i-am-authorized --format json --ai local --ai-model qwen3.5:2b --no-ai-cache
```

| Option of `scan` | Effect |
|---|---|
| `--ai local` | uses the program of this computer that `PATCHWORK_AI_PROVIDER` names, Ollama by default. Nothing leaves the computer |
| `--ai online` | uses the online service that `PATCHWORK_AI_PROVIDER` names. It needs `PATCHWORK_AI_ONLINE=yes`, a model and a key |
| `--ai-model NAME` | the model, for this scan only. Without it: `PATCHWORK_AI_MODEL`, then `llama3.2:3b` for Ollama. The other programs and services have no default model |
| `--no-ai-cache` | neither reads nor writes the explanations kept for 30 days in `~/.patchwork/cache.sqlite3` |

`--ai` needs `--format`, because the explanations are only in the reports. `--ai-model` and `--no-ai-cache` need `--ai`.
Patchwork never downloads a model.

| Command | What it does | Exit code |
|---|---|---|
| `patchwork ai setup` | creates the settings file `~/.patchwork/.env`, and never changes one that exists | `0`, or `3` if the file cannot be written |
| `patchwork ai status` | shows the settings in use and where each one comes from, never a key. Sends no request | `0`, or `2` if a setting is wrong |
| `patchwork ai test` | asks the AI for the explanation of an example, never about a site. Also accepts `--ai-model` | `0` if it works, `2` if something is to be changed in the settings, `3` if the AI does not answer or its text is refused |

A setting can be in the settings file or in an environment variable with the same name, which wins over the file.

**The AI never changes the exit code of a scan.** A wrong setting gives the code `2`, before the scan. After that, if
the AI is missing, too slow or refused by the checks, the scan goes on: the report keeps the text of the knowledge base,
with a warning, and the codes `0`, `1`, `2` and `3` keep their meaning. An AI of this computer has 180 seconds for each
text, an online one 60. An AI of this computer that is late once, or any AI after two errors in a row, is not called
again during the scan.
