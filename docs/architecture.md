# Architecture

English | [Français](fr/architecture.md)

## 1. Overview

Patchwork is a pipeline of small independent steps. Each step receives typed data and produces typed data, which makes
the steps testable in isolation and replaceable.

```
            +---------+    +-------------+    +-------------+    +--------------+    +----------+
   URL  --> | safety  | -> |    recon    | -> | fingerprint | -> |  correlate   | -> | remediate| --> report
  target    | (guard) |    | HTTP/TLS/   |    | techs +     |    | CPE -> CVE   |    | knowledge|    md/html/json
            +---------+    | cookies/crawl|   | versions    |    | KEV, EPSS    |    | base     |
                 |         +-------------+    +-------------+    +--------------+    | (+ AI ?) |
                 |                                                                   +----------+
                 +--> exposure (active-safe probes, structural signatures) --------------^
```

- **safety** controls all the traffic destined for the target: authorization flags, IP validation, rate limiting. No
  other module contacts the target directly (see [`ethics-and-legal.md`](ethics-and-legal.md)).
- **recon** collects the raw observations (responses, headers, certificates, bounded crawl). `ReconCollector` uses
  exclusively `TargetClient` and the existing GET connection to produce the HTTP and TLS observations, without any
  additional request. Cookies are limited to their names and security attributes, without keeping their values.
  `BoundedCrawler` applies `robots.txt`, the same origin, and the configured depth and maximum number of pages. It reads
  each page only once: the links and the technologies come from the same pass. This reading and the detection of the
  technologies count in the maximum duration of the scan. An error specific to one page (redirect to another origin or
  to a non-public address, response too large, too slow or with a compression that is not read, transport error,
  redirect loop) only stops that branch: the destination is refused and never followed, the page is reported and the
  observations already collected are kept. An error that concerns the scan (target unreachable or rate-limiting after
  three attempts, or asking for a wait of more than 10 seconds, TLS connection refused at the first one, maximum
  duration exceeded) stops the crawl and keeps its observations: the result is partial. It is partial too, without
  stopping the crawl, when the start page answers with an error (HTTP 400 or more, except 429 and 503: it is analyzed
  like the others), when a page has a compression that is not read, when its compressed data stops before the end (what
  was read is analyzed), and when links or versions were ignored. A start page that cannot be read makes the scan fail,
  for lack of an observation to keep, except a refused redirect: it is reported, with no page explored. The message of
  an error is a fixed sentence for its type (`describe_error`), or for the cause of a refused TLS connection
  (`tls_refusal`): the text of the HTTP library is never shown, because it quotes the response. When the home page or
  `robots.txt` redirects to another origin, the message only adds the origin to scan; for a linked page, it does not
  name this origin.
- **safety/ownership** creates the local ownership challenges of the active-safe mode (random token, only the hash on
  disk, one origin = one 24 h challenge) and defines `OwnershipProof`, the capability that only the verification can
  produce; it makes no network request.
- **safety/verification** (`verify_ownership`) verifies the publication of the token (`.well-known` file then meta tag,
  at most two requests through `TargetClient`, with no redirect or retry), pins the validated addresses and issues the
  `OwnershipProof`. It reads the `<head>` as a browser does, and refuses the tag at the slightest doubt. It is called by
  `cli.py` for `patchwork verify` and for `scan --mode active-safe`.
- **safety/probes** (`ActiveProbeClient`) is the client of the active probes: it can only be built from a valid
  `OwnershipProof` and is only used by `ProbeId` (a closed catalog of three probes). It sends the probes and returns raw
  `ProbeResponse` objects, without interpreting them: that is the role of **exposure/interpret** (see below). Only
  `active.py`, the executor of the active-safe mode, imports it: the passive crawler cannot reach it. The catalog and the
  shape of the responses live in `safety/catalog`, with no network code.
- **exposure/interpret** locally interprets `ProbeResponse` objects that were already obtained (`exposed`,
  `not_exposed`, `inconclusive`, `error`). It imports no client, no network module and no `logging` (checked by static
  analysis) and only produces `ProbeResult` objects without any excerpt of the body.
- **fingerprint** turns the observations into `Component(name, version, evidence, confidence)`. The engine covers 100
  technologies: servers/proxies, languages, back-end and JS frameworks, CMSs, WordPress plugins, exposed tools and
  infrastructure components. The evidence comes from headers, meta generator tags, script URLs, style sheet and image
  URLs, attributes of the html tag and cookie names: never from the visible text of the page. The engine ignores an
  address that cannot be read or that has more than 8,000 characters, a script that a browser does not run
  (`type="text/plain"`), and what is inside `<template>` or `<textarea>`. The path of a file only reveals WordPress, one
  of its plugins, Drupal, Magento, OpenCart, Bitrix or Odoo if this file is on the site: the host of the page, with or
  without `www.`, or one of its subdomains. A JavaScript library counts wherever it comes from. Each version found gives
  its own component (see "Reading of the versions" in section 6). For one version on one page, at most 10 different
  pieces of evidence are kept, and 10 without a version. Each technology has a positive and a negative fixture. Only the
  technologies with a reviewed CPE table take part in the CVE correlation; a signature alone is not enough to invent an
  NVD match. These 8 technologies have one: nginx, Apache, PHP, Python, Express, WordPress, Drupal and jQuery.
- **exposure** produces the only configuration results of today, and only in `active-safe` mode: the exposure of
  `/.git/HEAD`, of `/server-status` and of the directory listing (the three probes of `safety/catalog`). An exposure is
  only declared on an observed structural signature, never on a mere 200 status, and no excerpt of the body is kept. The
  checks of security headers, cookie flags and TLS are not implemented yet: `recon` only keeps the observations. See
  [`scope.md`](scope.md#3-in-scope-mvp) for the planned scope.
- **correlate** associates the components with CVEs and enriches them (CVSS, KEV, EPSS).
- **remediate** attaches a fix from the knowledge base to each result; the optional AI layer can
  explain the problem in simple words, never the steps.
- **report** produces the results in Markdown, HTML and JSON.

## 2. Tech stack

| Need | Choice | Why |
|---|---|---|
| Language | Python 3.12+ | Fast iteration; rich ecosystem; accessible to contributors |
| Packages / environment | `uv` + `pyproject.toml` | A single fast tool for dependencies, the venv and the lockfile |
| CLI | `typer` | Typed, self-documenting CLI |
| HTTP | `httpx` (async) | Timeouts, easy to simulate; HTTP/1.1 only |
| Models / validation | standard dataclasses, `pydantic` v2 | Dataclasses between the steps; `pydantic` for the report and the knowledge base, whose content is validated |
| HTML parsing | `html.parser.HTMLParser` (standard library, adapted in `markup.py`) | Parsing with no extra dependency for detection |
| Version handling | `packaging` (+ in-house range logic) | Version comparison for CVE ranges |
| Templates | `jinja2` | HTML/Markdown reports |
| Cache | SQLite (`sqlite3` from the standard library) | Local cache with no dependency for NVD/KEV/EPSS |
| Tests | `pytest`, `pytest-asyncio`, `trustme` | Fake `httpx` transports, a fake DNS resolver and local HTTP servers; ephemeral TLS certificates for the local tests |
| Lint / format | `ruff` | A single tool |
| Types | `mypy --strict` on `src/` | Catch interface errors early |
| Hooks | `pre-commit` | Lint, format and types before each commit; the tests are left to the CI |
| CI | GitHub Actions | Lint, types, tests on Linux + Windows with Python 3.12; tests on Linux with Python 3.13, 3.14 and 3.15 |

Everything above is free, and open source except GitHub Actions. The exact versions are pinned in `uv.lock`.

## 3. Repository layout

```
Patchwork/
├── README.md
├── README.fr.md
├── LICENSE
├── CONTRIBUTING.md
├── CONTRIBUTING.fr.md
├── CODE_OF_CONDUCT.md
├── CODE_OF_CONDUCT.fr.md
├── SECURITY.md
├── SECURITY.fr.md
├── CHANGELOG.md               # changelog, maintained by the Changelog develop workflow
├── pyproject.toml
├── uv.lock
├── .python-version
├── .gitignore
├── .pre-commit-config.yaml
├── .github/
│   ├── workflows/             # GitHub Actions workflows
│   │   ├── ci.yml             # lint, types, tests on every PR and every push to develop or main
│   │   ├── changelog.yml      # changelog entry added after every merge into develop
│   │   ├── publish.yml        # build and checks of the PyPI package; publication on a GitHub release
│   │   ├── release.yml        # preparation of a version: release branch and PR (manual trigger)
│   │   └── tag.yml            # annotated tag vX.Y.Z and draft release, created at the promotion to main
│   ├── dependabot.yml         # weekly updates of the actions and uv dependencies, to develop
│   ├── CODEOWNERS             # code owner of the repository
│   ├── ISSUE_TEMPLATE/        # issue forms (bug, feature) and disabling of blank issues
│   └── pull_request_template.md  # PR description template
├── demo/                      # local lab that is vulnerable on purpose, and recording of the demo
├── docs/                      # usage guide and design documents, in English (this folder)
│   ├── demo/                  # recorded demo and its sample report
│   └── fr/                    # French versions of these documents
├── tools/                     # tooling scripts, outside the installed package
│   ├── changelog.py           # automatic changelog entry
│   ├── check_advisories.py    # comparison of the rules of nginx, Apache, PHP and WordPress with the official advisories
│   ├── check_dist.py          # checks of the built wheel and sdist before PyPI
│   ├── release.py             # computation and application of a version (SemVer)
│   └── ai_eval.py             # offline evaluation of the AI layer
├── src/patchwork/
│   ├── __init__.py
│   ├── __main__.py            # entry point of the command: terminal, Ctrl+C, unexpected errors (code 3)
│   ├── active.py              # execution of the active-safe mode probes
│   ├── addresses.py           # limits of the addresses of the target, for recon/, fingerprint/ and report/
│   ├── adapt.py               # AI explanations of the remediations, before the report is built
│   ├── check_ai.py            # one try of the chosen AI on a fixed example: patchwork ai test
│   ├── cli.py                 # typer application: commands, options, exit codes
│   ├── config.py              # settings, default values, strict ceilings
│   ├── distributions.py       # versions that come from the package of a Linux distribution, and their warning
│   ├── local_files.py         # temporary files, private files and folder, for settings.py, safety/, cve/ and report/
│   ├── markup.py              # HTML parser class shared by recon/, exposure/ and safety/
│   ├── models.py              # types shared by the steps: Component, Evidence, CVEFinding... (dataclasses)
│   ├── response_body.py       # body of a response, decompressed within a limit, for safety/ and cve/
│   ├── retry_after.py         # Retry-After header, read the same way by safety/ and cve/
│   ├── settings.py            # settings of the user: environment, then the private file ~/.patchwork/.env
│   ├── safety/                # authorization, IP validation, rate limiter, HTTP gateway
│   ├── recon/                 # HTTP/TLS collection, crawler
│   ├── fingerprint/           # technology detection rules + engine
│   ├── exposure/              # local interpretation of probe responses (exposed, not exposed, inconclusive)
│   ├── cve/                   # NVD / KEV / EPSS clients, cache, CPE matching
│   ├── remediation/           # knowledge base loader, schema, matcher, validation
│   ├── ai/                    # provider abstraction (disabled, programs of this computer, online services)
│   └── report/                # model of the report (pydantic), renderers + templates
├── knowledge/                 # remediation knowledge base (YAML), reviewed through PRs
│   ├── cves/
│   ├── config/
│   └── components/
└── tests/
    ├── unit/
    ├── integration/
    └── fixtures/              # recorded NVD responses, sample HTTP responses
```

Basic rules: one responsibility per module; the steps exchange typed data (see section 4); all the traffic destined for
the target goes through `safety/`.

The `cve/` clients only contact the fixed, declared HTTPS origins of NVD, CISA KEV and FIRST EPSS. The `ai/` providers
are disabled by default and limited to the chosen provider; the local programs are limited to loopback. A URL discovered in
a response from the target can never become the origin of an external request.

## 4. Main data models

The code is the reference for the fields. The data that the steps exchange is in three places:

- [`models.py`](../src/patchwork/models.py) has the shared types, all frozen dataclasses: the observations of the
  reconnaissance (`ReconObservation`), a detected technology (`Component`, with its `Evidence` and its `Confidence`), a
  CVE that applies to it (`CVEFinding`, with its `Severity`) and a fix (`Remediation`).
- Four results are defined by the step that gives them: `CrawlResult`
  ([`recon/crawler.py`](../src/patchwork/recon/crawler.py)), `CVEAssessment`
  ([`cve/service.py`](../src/patchwork/cve/service.py)), `ProbeResult`
  ([`exposure/interpret.py`](../src/patchwork/exposure/interpret.py)) and `AdaptationOutcome`
  ([`ai/service.py`](../src/patchwork/ai/service.py)).
- [`report/model.py`](../src/patchwork/report/model.py) has `Report`, the content of the three report formats, in
  `pydantic` models: see section 6 bis.

## 5. Remediation knowledge base

The knowledge base is the heart of the project. It is **data, not code**: YAML files validated by a pydantic schema in
CI. The identifiers, the keys and the user-facing text are in English.

```yaml
# knowledge/config/exp-git-head.yaml (excerpt: some steps, snippets and references are left out)
kind: config
id: EXP-GIT-HEAD
title: "Exposed Git repository: the .git/HEAD file is readable from the web"
severity: info
summary: >-
  The probe obtained /.git/HEAD, a file of the Git repository folder. The Git documentation describes HEAD as the
  reference to the active branch (or, in "detached HEAD", to a commit); the same folder also contains the references
  and the object database of the repository. This observation shows that the .git folder can be served by the site;
  it does not prove that the source code or secrets were read, nor that an exploitation took place: Patchwork never
  reads another .git file. The severity is not established by the source: the "info" level is not a CVSS score. The
  snippets cover nginx, Apache httpd and IIS, the only servers for which the official documentation provides the
  directives used; for another server, no remediation is validated in this knowledge base.
steps:
  - "Fix: remove the .git folder (and any repository copy or backup) from the directory served by the web server; publish only the necessary files, for example produced by a build step."
  # ... (five more steps)
snippets:
  - platform: nginx
    code: |
      # In the server block concerned. "location ~" syntax (regular expression) and "deny all"
      # from the nginx documentation. A "^~" prefix location covering this path would take precedence.
      location ~ /\.git(/|$) {
          deny all;
      }
  # ... (the Apache and IIS snippets)
references:
  - https://git-scm.com/docs/gitrepository-layout
  # ... (four more references)
last_reviewed: 2026-12-05
cwe:
  - CWE-527
```

An entry can also carry an optional `owasp` field (for example `A05:2021`); no entry of the current base uses it.

Each file declares its type with `kind` (`cve`, `component` or `config`) and is located in the matching folder
(`knowledge/cves/`, `knowledge/components/`, `knowledge/config/`), under the name `<lowercase identifier>.yaml`. A
component rule adds `component`, `affected` (`version_start_*` / `version_end_*` bounds), `fixed_in`, `cves` (the CVEs
that this version fixes: a sorted list, each one once) and `backport_risk` (an explicit choice: the version number
announced by software packaged by a distribution does not prove the state of the fixes). Its optional field
`also_fixed_in` has, for each older branch that still receives fixes, the first version without a known flaw: this
version and the next ones of the branch are not affected, and the report only shows `fixed_in`. The loader is deliberately
strict: hardened `yaml.safe_load` (duplicate keys, anchors and aliases refused, 64 KiB per file, UTF-8), unknown fields
refused, `https://` references only, control characters forbidden, component names limited to those that have a CPE
table. The command `python -m patchwork.remediation.validate [folder]` validates the whole base (exit code 1 if an entry
is invalid); it is run by the CI on Linux and Windows. An entry not reviewed for more than 365 days produces a
non-blocking warning. The `knowledge/` folder is embedded in the installed package (`patchwork/knowledge`).

Lookup order for a result: exact identifier (`CVE-...`) -> component rule (name + version range -> "upgrade to X") ->
generic advice at the CWE level (not implemented) -> « No validated remediation yet » (explicit, never invented).
Identifiers in `HDR-...` are planned, with the checks of the security headers.

The engine (`remediation/engine.py`, `RemediationEngine`) applies this order **without the CWE fallback**, which is not
implemented (the `cwe` field of an entry is only metadata), and **without the AI**: the optional AI explanation exists,
but outside the engine, in `adapt.py` (see section 6 quater). The engine looks for the exact CVE entry first, then the
rule of the component that affects the detected version (`affected`, without `also_fixed_in`), otherwise « No validated remediation yet » (no
component or CVE is completed by deduction). A partial version, such as `3` for jQuery, is in no range. It loads the
embedded base with `importlib.resources` (or the repository's one in development) and validates it on loading.
`remediate_config(probe_id)` resolves an exposure observed by an active probe: the `ProbeId` is associated by a fixed
table with a `config` entry (`EXP-GIT-HEAD`, `EXP-SERVER-STATUS`, `EXP-DIR-LISTING`), with no approximate matching;
without a validated entry, the result is « No validated remediation yet ». Guaranteed behaviors:

- **Overlaps**: if two rules of the same component have overlapping ranges, the engine refuses the base with
  `AmbiguousRulesError` (rule identifiers and component), without ever depending on the order of the files; disjoint
  ranges are accepted (for example two branches of the same software).
- **Confidence**: that of the result is propagated as is, never increased; a "possible" result is presented as « to be
  verified manually ».
- **Caveats** (`Remediation.caveats`): review date and entry not reviewed for more than 365 days; « Patchwork does not
  check the installed fixes » as soon as a fixed version is proposed;
  possible backporting when `backport_risk` is true; for a component rule, the version fixes the cited advisories and
  does not guarantee the absence of other vulnerabilities. If the `cves` of the rule do not have the CVE of the result,
  a caveat says so, with the CVEs of the rule, or only their number if there are more than 5.
- The `config` entries are not used by the lookup for a CVE or a component: the engine loads them (a duplicate
  identifier is refused) and only `remediate_config(probe_id)` resolves them, for the exposures observed by the active
  probes. The knowledge base has three of them (`EXP-GIT-HEAD`, `EXP-SERVER-STATUS`, `EXP-DIR-LISTING`). Maintenance
  recommendations (end of support) and configuration conditions are not represented by the current schema.

Each entry requires `references` and `last_reviewed`. A CI job flags the entries older than a threshold.

## 6. CVE correlation

1. Normalize the component name into CPE vendor/product pairs (mapping table `_CPE_NAMES` in
   `src/patchwork/cve/correlate.py`). NVD files the CVEs of nginx under two products, `f5:nginx` and
   `f5:nginx_open_source`: both are requested, and a CVE that is in both answers counts once. If one of the answers is
   missing, nginx is not assessed.
2. Query the local cache; refresh from NVD if it is stale (respect the rate limits, use the API key if provided).
3. Evaluate the NVD configurations against the detected version (see "Evaluation rules" below).
4. Assign the confidence: that of the detected component, capped at `probable`, or `possible` if the CVE is to be
   verified manually (see the same rules). It is never increased by the correlation.
5. Enrich with KEV and EPSS and compute a **priority**: KEV first, then EPSS, then CVSS.

`severity` represents the technical severity and `priority` the recommended order of handling. The priority is `10000`
if the CVE is in KEV, plus `EPSS × 1000` rounded, plus `CVSS × 10` rounded. The results are sorted by decreasing
priority then by identifier, but the `possible` ones come after all the others, whatever their priority, and never count
in `--fail-on`. An unknown or non-standard version, or one outside the CPE table, does not produce a speculative match.
The public responses are kept 24 h in a SQLite cache; the optional NVD key never enters the cache key.

**Score.** The base score is the one of CVSS v3.1, else v3.0, v4.0 or v2. If NVD gives several scores for this version
of CVSS, the one that it marks as primary is kept, else the highest.

**Reading of the versions.**

- A version has one to four numbers and is read whole. What follows them (`-4ubuntu2`, `RC1`) never shortens it, and the
  evidence keeps it, with the comments in parentheses: `Apache/2.4.38-3+deb10u3 (Debian)`. With more than four numbers
  or more than 64 characters, the version is unknown: a cut version would be another one, with other CVEs. The letters
  of OpenSSL and the update number of Java belong to the version (`1.1.1c`, `1.8.0_221`).
- A version is complete with three numbers for Apache, nginx, PHP, Python, Express and Drupal 8 or later, and with two
  for WordPress, jQuery and the older branches of Drupal. A shorter one, such as `Apache/2.4`, can be any release of
  this branch. It is shown as a « partial version », but it is not sent to NVD (`cve_check` is `not_applicable`) and it
  chooses no remediation. This rule only concerns the technologies of the CPE table.
- Several versions of one technology give several components, each one with its own evidence, and all of them are
  compared with the CVEs. Evidence without a version joins the first version found. A scan keeps at most 10 versions of
  one technology: if there are others, it is partial (code 3).
- The version of jQuery comes from the name of its file (`jquery-1.7.js`), else from the folder or the package of a CDN
  if it has three numbers (`/jquery/3.4.1/`, `jquery@3.4.1`), else from the `ver` parameter of the jQuery that WordPress
  provides (`/wp-includes/js/jquery/jquery.min.js?ver=3.7.1`). A CDN answers `/jquery/1.7/` or `jquery@3` with the last
  release of the branch: the version is then unknown.

**Components that are not compared.** The terminal and the reports name each one, with its reason:

- a technology outside the CPE table, an unknown version or a partial version. These three reasons do not change the
  exit code: otherwise, any site with Bootstrap would give the code 3;
- NVD data missing or incomplete: the scan is partial (code 3).

« No applicable CVE was found for the assessed components » is only shown if at least one component was compared.
Otherwise, the sentence says why nothing was.

**Configuration evaluation rules.** The NVD configuration tree is kept (`AND`/`OR` operators). A CVE is sure
(`probable`) if one of its configurations entirely matches. Otherwise, it is to be verified (`possible`) in two cases:

- the version matches, but NVD also requires an operating system, and nothing else. Patchwork does not detect the
  operating system, and does not deduce it from `(Debian)` or `(Win64)`;
- NVD does not say which versions of the product are affected.

The terminal and the first caveat of the remediation (`remediation.caveats`) give the reason. Are unknown, hence never
kept: another product or a module ("running on"), a negation, an unhandled operator, a CPE edition, language or platform
field, except two values: the `open_source` software edition, used by NVD for nginx, and the `node.js` platform, used
for Express. The CPE version `-` means "not applicable" and never "all versions". A detected stable version does not
match a pre-release or an update (`8.1.0:rc1`, `beta`, `sp1`).

**Robustness of the public sources (NVD, KEV, EPSS).**

- Bounded retries: at most 4 attempts, exponential backoff with jitter capped at 30 s, `Retry-After` honored (a value
  above the cap abandons the source), no retry for client errors other than 429. A source that has exhausted its
  attempts is no longer queried during the scan.
- Rate: NVD is spaced by 6 s without an API key and by 0.6 s with a key (5 and 50 requests per 30 s); EPSS by 1 s between
  two batches of 100 CVEs. Because of its two products, each version of nginx takes about 6 s more without a key.
- Response size: each response is read as a stream and refused as soon as it exceeds the ceiling of its source
  (`max_response_bytes`, in decoded bytes: a compressed response does not bypass it). Ceilings: NVD 16 MiB, KEV 8 MiB,
  EPSS 1 MiB, i.e. 4 to 100 times the sizes measured on 2026-12-17 (heaviest NVD response 2.06 MB for 225 CVEs, KEV feed
  1.98 MB for 1850 entries, EPSS batch of 100 CVEs 9.3 KB). A `Content-Length` already above the ceiling is refused
  without reading the body. The refusal behaves like an outage of the source: stale data possible with
  `--allow-stale-cache`, never cached, never retried, without blocking the other requests.
- NVD pagination: all the pages of a CPE are requested (`startIndex`), at most `MAX_PAGES` (10, i.e. 20,000 CVEs), each
  one spaced like the other requests and cached under its own key. The envelope of each page (`totalResults`,
  `startIndex`, `resultsPerPage`) must be present and consistent with the requested page, its content and the previous
  pages. Otherwise (page ceiling reached, empty page while some are missing, negative or changing `totalResults`,
  missing field), the component is not assessed (code 3) and the CLI prints the warning
  `NVD: incomplete result for: <components>`, followed by `These components were not assessed, no partial CVE is shown`;
  the inconsistent page is not cached.
- EPSS values: only a finite probability between 0 and 1 inclusive is kept; any other value (`nan`, `inf`, negative,
  greater than 1, unreadable) is ignored for that CVE only.
- Read order: fresh data from the cache, otherwise the network. The fallback to stale data only happens with
  `--allow-stale-cache` and when the source is unavailable; the data is then always flagged as stale (retrieval date,
  marker on each result).
- Degradation: an outage of KEV or EPSS keeps the NVD correlations with the enrichment marked « UNAVAILABLE »;
  an NVD outage (or an incomplete NVD result) on a component leaves it « not assessed » without preventing
  the others. With no NVD data at all, the code is 3, and neither the terminal nor the reports announce the absence of
  CVEs.
- Isolation: the public clients have a fixed HTTPS origin, follow no redirect and import neither `safety` nor `recon`.
  Only the detected product and version leave the machine, never the URL of the target.

**Known limits.** The reports state them instead of hiding them.

- *Delay of NVD.* NVD can take weeks or months to link a recent CVE to a product. The part of the reports on the CVEs
  begins with this sentence, whether there are CVEs or not.
- *Packages of a distribution.* A distribution often fixes a CVE without changing the version number: the version-based
  matching then gives false positives. `patchwork/distributions.py` recognizes a closed list in the headers: Debian,
  Ubuntu, Red Hat, CentOS, Rocky Linux, AlmaLinux, Oracle Linux, Amazon Linux and SUSE. The warning gives the component
  and the name of this list, never the text of the header. It is in the `remediation.caveats` of the component and, if a
  CVE concerns this component, on the terminal and before the first CVE of the reports. Only the evidence of the
  component counts: `Apache/2.4.38 (Debian)` says nothing about the PHP that runs next to it, which is often compiled
  separately. These CVEs stay `probable` and count in `--fail-on`.

## 6 bis. Report model and JSON export

The report is a Pydantic model (`report/model.py`, `schema_version: 5`) built by `report/build.py`, the only boundary
between the dataclasses of the pipeline and the report. `report/export.py` produces the JSON (sorted keys, 2-space
indentation, UTF-8 without BOM, a single LF line ending) and the published JSON schemas
`src/patchwork/report/schemas/report-v1.schema.json`, `report-v2.schema.json`, `report-v3.schema.json` and `report-v4.schema.json` (frozen),
and `report-v5.schema.json` (embedded in the package; v5 is regenerated with `uv run python -m patchwork.report.export`). The active mode is
integrated in the CLI (`scan --mode active-safe`): see section 6 ter.

**Version 2** (frozen, model `report/model_v2.py`). The passive reports were already part of it. It adds:

- `scan.mode`: `passive` or `active-safe`;
- `ownership`: `status` (`not_requested`, `verified` or `loopback_exempt`), `method` (`well-known`, `meta` or
  `loopback`), normalized `origin`, `verified_at`, `expires_at` and `challenge_fingerprint` (12 characters, `null` for
  loopback). Never the token, its full hash or the published content;
- `probes`: `status` (`not_requested`, `completed`, `partial`), `max_requests` (global budget) and `results`, the three
  probes of the catalog in the order of the catalog. Each result carries `id`, fixed `path`, `status_code`, `outcome`
  (`exposed`, `not_exposed`, `inconclusive`, `error`), `confidence`, `signature`, `reason`, `truncated`,
  `editorial_severity` and `remediation`. No response body, branch name, host or listed file name;
- `data_quality`: `crawl_complete`, `cve_complete` and, for the probes, `requested`, `complete`, `budget_exhausted`,
  `halted`, `not_run`, `errors` and `inconclusive`;
- remediations of type `config` (`match: config`, `relation: direct`).

In passive mode, `ownership` and `probes` are `not_requested` (`results` empty, `budget` and fields null): the absence of
a probe is never a `not_exposed`. A probe that was not run or was stopped is an `error` with the reason `not_run`,
`probes_halted`, `budget_exhausted` or `probe_failed` and a `null` status.

The **editorial severity** (`editorial_severity`) is a field distinct from CVSS: `{level, basis: knowledge-base,
entry_id}`, taken from the entry of the remediation knowledge base, non-null only for an exposure whose entry exists. The
probes have no `cvss`, no `priority`, no `epss` and no `kev`. Consistency rules (checked by the model and, apart from
derived computations, by the schema): `exposed` if and only if a signature of this probe is present, with the confidence
`confirmed` and the reason `signature_observed`; `remediation` non-null if and only if `exposed`; `confidence` null for
`inconclusive` and `error`; `status_code` null if and only if no response was obtained.

**Version 3.** It adds to v2, without changing any existing field, an
`ai` block and, in each remediation, an `adaptation` block and a `source` of `kb` or `kb+ai`. The statuses and fields are
described in [`docs/ai.md`](ai.md), section 11. Without AI, `ai.status` is `not_requested` and every remediation has
`adaptation.status: not_requested`: the CLI only requests AI with `scan --ai local` or `--ai online` (see section 6 quater), and it is off
by default. The Markdown and HTML renderings read these blocks
(« AI explanations » section and block just before the steps of the remediation); without AI, their
output does not change.

**Version 4** (frozen, model `report/model_v4.py`), written by the versions 0.6.0 to 0.7.1. Version 4 has the structure and the rules of version 3:
the same blocks, the same fields, the same types and the same constraints. Its number changes, and the texts that
Patchwork writes itself are in English. The two published schemas therefore differ by the constant of `schema_version`,
the title, the descriptions and the five fallback warnings of the AI layer, which are fixed values of the schema
(`AI adaptation skipped: <cause>; the knowledge-base text is kept.`); the validation messages of the model are in
English too. Each version refuses the warnings of the other: a v3 report with its number changed to 4 is a valid v4
report only if it contains no fallback warning. A consumer that requires `schema_version` 3 must accept 4.

**Version 5** (current). All the reports produced today are v5. The AI only explains the problem, so three things change:

- `adaptation.text` only has `summary`, the explanation (600 characters at most); `steps` and `notes` no longer exist;
- `ai.model` accepts the names of models that contain `@` or `~`, even at the start;
- the five fallback warnings say `AI explanation skipped: <cause>; the knowledge-base text is kept.`

The other fields keep their names. Without AI, only the number changes. A consumer that requires `schema_version` 4 must
accept 5, and must no longer read the steps and the notes of the AI.

**Choosing the schema.** A reader first reads `schema_version`: `1` -> `report-v1.schema.json`, `2` ->
`report-v2.schema.json`, `3` -> `report-v3.schema.json`, `4` -> `report-v4.schema.json`, `5` -> `report-v5.schema.json`. Any other value (missing, `0`,
`6`, string, boolean, float) is refused; `report.export.load_report` does so and raises `UnsupportedSchemaVersionError`. A report of one version is not
valid against the schema of another. The schemas v1 to v4 and their models (`report/model_v1.py` to
`report/model_v4.py`) are **frozen**: tests check the SHA-256 hash of the published schemas, the
byte-for-byte re-reading of the reference reports (`tests/fixtures/report/v1/` to `v4/`), that a v3 report is a
v2 report plus only the new fields and that a v4 report is a v3 report where only the number and the listed fixed texts
change. The differences between the v4 and v5 schemas are listed in a test, field by field.

**Active mode renderings.** The Markdown and HTML renderings show the mode (`passive` or `active-safe`) and, in the
summary, the state of the proof of ownership and of the probes. In active mode, two sections are added after the
summary:

- *Proof of ownership*: status, method, origin, dates and short identifier of the challenge (12
  characters, absent for loopback); never the token or its full hash;
- *Active probes*: state, budget, data quality, then one card per probe (result, request, response,
  confidence, signature, reason, truncation, editorial severity and direct remediation or explicit absence).

Each state has a distinct label: `EXPOSED`, `not exposed`, `inconclusive`, `SERVER ERROR`, `PROBE INTERRUPTED`,
`PROBE NOT RUN` (with the cause: probes halted or budget exhausted). A probe that was not run is never presented as
« not exposed », and the warnings at the top of the report flag the partial probes, the exhausted budget and
the halted probes. The editorial severity is always accompanied by « it is not a CVSS score ». Any text coming from the base or from the target stays escaped as before (the probe catalog passes on no response
content).

Contents: tool and version, scan (target, mode, limits, pages crawled, pages not crawled, interrupted crawl), components
with evidence, confidence and remediation (one for each version: a name can appear several times), CVE correlation
(requested or not, complete or not, components not compared, state of each source: `fresh`, `stale` with its date,
`unavailable` or `not_queried`), CVE findings and `generated_at` (injectable clock, UTC, `YYYY-MM-DDThh:mm:ssZ`; the
review dates are `YYYY-MM-DD`).

Meaning of the fields that say what is missing:

- `cve_correlation.unassessed_components` names every component that was not compared with the CVEs, whatever the reason.
  `components[].cve_check` gives the kind of reason: `not_applicable` (technology outside the CPE table, unknown or
  partial version) or `unassessed` (NVD data missing or incomplete).
- `cve_correlation.complete` only speaks of the answers of NVD: it stays `true` when all the components of this list are
  `not_applicable`.
- `scan.crawl_interrupted` means that the results of the crawl are partial, even if it went on until the end.
  `scan.pages_not_explored` also names a start page in error and the pages that were only read in part.

**Markdown and HTML renderings.** `report/view.py` computes the common view only once, in English (top warnings, source
states, incomplete priorities, labels for direct, indirect, component or absent remediation, backporting and limits of
the fixed versions, pages not crawled); `report/markdown.py` and `report/html.py` only format it with Jinja2 templates
embedded in the package (`report/templates/`). A component without a remediation and without any CVE has a neutral badge:
no CVE found for this version, not compared with the CVEs, or CVEs not checked. It never says that the component is
safe, and the JSON keeps `none`.

When there is a CVE or a confirmed exposure, both renderings have a summary right after the warnings, "What to do
first": the confirmed exposures, then one line for each component that has a CVE, in the order of its most urgent one.
It only repeats the data of the report: the JSON does not have it. The fixed version is the one of the component rule,
alone: "or later" would include the vulnerable versions of another branch. If KEV is unavailable, the summary says so
instead of 0.

Security rules: any data coming from the target, the CVEs or the base is external data and is escaped.

- HTML: automatic escaping explicitly enabled, never `safe` or `Markup`, self-contained page (inline CSS, no script or
  external resource), CSP `default-src 'none'` with the only style sheet allowed by its SHA-256 hash, `referrer`
  disabled; only the validated HTTPS links are clickable (references of the base, without parenthesis, quote, space or
  credentials) and the NVD links built from a valid `CVE-YYYY-NNNN` identifier, with `rel="noopener noreferrer"`. URLs
  coming from the target are never links.
- Markdown: any text is escaped by default (Jinja's `finalize`); it is reduced to one line (no heading, list, table or
  separator injected), URLs and addresses are displayed as code (no automatic link), a vertical bar never ends the cell
  of a table, and the code fences are longer than any run of backticks in the content. A text that begins with a list
  marker (`-`, `+`, `1.`, `1)`) or a separator (`---`) is escaped: it creates neither a nested list nor a horizontal
  rule.
- The CVEs that have the same fix, for the same component, the same version and the same confidence, share one card in the
  HTML and in the Markdown: the fix is written once, then each CVE has its scores, its description and its own caveats.
- The three formats share one cleaning, applied to every text when the report is rendered
  (`report.sanitize.remove_controls`): a control, direction or invisible character becomes a space. The ends of lines
  and the tabulations stay in the JSON, in the HTML and in the code blocks of the Markdown.
- Explanation by AI: displayed just before the steps of the base (unchanged), under the title "In simple words (written by
  an AI, to be verified)", and followed by a line that says that the steps do not come from the AI; put on a single line and
  without invisible or direction characters before escaping. Without an explanation, a closed label says why, at the same
  place.

Guarantees:

- `kev` and `epss` are `null` when the information is unknown or the source is unavailable, never `false` or `0` by
  default; `priority.complete` is false, with `missing_inputs`, when KEV or EPSS was missing.
- `cvss` (base score and qualitative level) is `null` without a score: no severity is displayed as if it came from one.
  The editorial severity of the remediation knowledge base only appears for the probes, under `editorial_severity`,
  never mixed with a CVSS.
- The URLs of the evidence, of the scan and of the errors lose credentials, query parameters and fragment, and keep
  their path: without it, the page could not be found again. Only one parameter is kept, because it is the evidence
  itself: the version of the jQuery that WordPress provides (`?ver=1.12.4-wp`). Cookie values are never collected.
  Outside the URLs, a run of 32 characters or more (letters, digits, `_`, `-`, `+` and `=`) is masked (`[masked]`). The
  detail of a piece of evidence is then cut to 200 characters. Only its first 8,000 characters are read: a run that this
  limit splits is masked too.
- `remediation.relation`: `direct` (CVE entry, or rule that has it in its `cves`), `indirect` (component rule that does
  not have the CVE: to be verified, never presented as a remediation that covers it), `component` or `none`
  (« No validated remediation yet »). `manual_verification_required` is true for a "possible" confidence or an indirect
  remediation. The caveats (reason why a CVE is to be verified, backporting, scope of the advisories, old entry) are
  carried over into `caveats`.
- **Schema version**: any change of the structure (addition, removal, renaming, change of type or of semantics)
  increments `schema_version` and publishes a new `report-vN.schema.json` file; the old schemas stay published and a
  report of version N stays valid against schema N. A reader refuses an unknown version.

## 6 ter. Active scan (`scan --mode active-safe`)

`cli.scan` chains: (1) validation of the options, of the origin of the target and of the destination of the reports,
**before any request**; (2) ownership verification (`safety/verification`, at most two requests, none for loopback); (3)
passive reconnaissance, with a resolver that only returns the addresses pinned by the proof; (4) probes
(`active.run_probes` -> `safety/probes.ActiveProbeClient`); (5) optional CVE correlation; (6) reports (v4, with the `ownership`, `probes` and `data_quality` blocks of the active
mode filled).

- `active.py` is the only module outside `safety/` that knows the probe client; `cli.py` does not import it, and no path
  of the catalog can be reached from the passive scan (static analysis and a test with a booby-trapped client).
- `active.run_probes` translates each incident into a result: rate limiting, repeated errors, duration exceeded ->
  `probe_failed` then `probes_halted` for the following probes; budget -> `budget_exhausted`; expired proof or refused
  address -> `not_run` / `probes_halted`. No error text from the target is kept.
- A probe without a conclusion (`inconclusive`, `error`) makes the scan partial: code `3`, report still written.
- If `/` redirects to another path of the same origin, the listing probe is `not_exposed`, with the reason
  `signature_absent` and the confidence `possible`: the site answers something else than a listing at this address. The
  redirect is not followed. Every other redirect is `inconclusive`: for `/.git/HEAD` or `/server-status`, to another
  origin, from `/` to itself, or to an address that cannot be read.

## 6 quater. AI explanations in the CLI

`scan --ai local` or `scan --ai online` (with `--format`) adds a step between the CVE correlation and the writing of the reports: `adapt.py`
(with `check_ai.py` and `report/build.py`, the only modules that import `patchwork.ai`; `cli.py` does not import it) asks for the
explanation of each CVE and component remediation, one after the other, then provides the results to `build_report`
(`AIReportContext`). The settings (model, `--no-ai-cache`) are validated **before the scan** (code `2` if the model name
is invalid). Details, degradation and limits: [`docs/ai.md`](ai.md), section 13.

The AI receives the text of the base, steps included, and answers with one key, `summary`: the explanation of the problem.
The steps of the report always come from the base. `ai/validate.py` refuses an answer with another key, and every text that
adds a technical element to the data. `ai/claims.py` holds two more checks, which refuse a sentence even if the base has the
same words: a sentence that reassures (not affected, no update needed, already fixed) and the advice to install an older
version. The number of the installed version is known: the text never says that this version is fixed, recent or the one to
install. These checks read English, the only language that a scan asks for. In doubt they refuse: the report then has the text
of the base. No list can know every sentence, so each explanation ends with a fixed line of the report: the steps come from the
base, and they are what to follow if the text says something else.

In a scan, a same text is asked for only once, whatever the answer is and even with `--no-ai-cache`: an accepted, refused or
failed text serves all the places that have the same data.

The settings say which AI to use, and the option must agree with them (code `2` otherwise):

- `--ai local`: a program of this computer. `ai/loopback.py` only opens connections to a loopback address, in HTTP, and
  sends no key.
- `--ai online`: a service on the Internet, with the key of the user. `ai/online.py` is the only module of `ai/` that can
  leave this computer: `https` only, certificate and name always verified, fixed address for each known service. All the
  services have the format of OpenAI, except Claude: `ai/anthropic_format.py` writes its request and reads its answer, and
  opens no connection. A text that Claude refuses to explain keeps the text of the base, and the scan goes on with the others.
- `ai/exchange.py` holds what both share: last check of each request, no redirect, no proxy, limits of size and time,
  reading of the answers. It opens no connection itself.

Nothing goes online without `PATCHWORK_AI_ONLINE=yes`, a key and a model, checked before any connection, DNS included.
The service receives the name and the version of a component and the text of its fix, never the address of the site, its
pages or the report. Only the key of the chosen service is kept in memory; it goes to this service only, in the
`Authorization` header, and is never displayed or written. The text of an error of a service is never read. A refused key,
an account without credit or a reached limit stops the calls for the rest of the scan; a short wait that the service asks
for (`Retry-After`) is respected, 60 seconds at most for a text and 5 minutes in total.

An AI of this computer has 180 seconds for each text, an online one 60, in a scan as in `patchwork ai test`
(`time_limit` in `ai/provider.py`). An AI of this computer that exceeds its limit once is not called again during the scan;
otherwise the calls stop after two consecutive errors. Before each real call, `stderr` says which text is asked for. If
the AI fails, the scan displays the cause and names `patchwork ai test`; its exit code does not change. `patchwork ai test`
accepts `--ai-model`, with the same rules as a scan, and the scan then names it with this option.

The default model of Ollama is written in one place, `DEFAULT_MODEL` in `ai/ollama.py`. The help of `--ai-model` reads it.

## 7. Error handling and logging

- Network errors are results of the scan, not crashes: the report lists what could not be verified.
- Planned, not yet in place: structured logging (`logging`), without secrets or response bodies, with a `--verbose`
  option that increases the detail but never leaks the keys. Today, the CLI has no `--verbose` option and does not
  configure `logging`; the only use of the module is in `ai/redact.py`, where a filter masks the secrets in the records
  of the `patchwork.ai` logger (no code emits records on it yet).
- Exit codes, usable in CI pipelines. In order of priority: `2` usage or authorization error, detected **before any
  request** (incompatible options, mistyped address, private address without `--allow-private`, reports destination
  refused or protected, existing file without `--force`, `--fail-on` without `--check-cve`); `3` runtime error or
  incomplete result (reconnaissance impossible, start page in error, no page explored, exploration interrupted or
  partial, incomplete CVE correlation or without NVD data, unreadable cache, invalid remediation knowledge base, report
  could not be written, unexpected error); `1` `--fail-on` threshold reached or, with `--fail-on-exposure`, exposure
  confirmed by a probe, only if the scan is complete; `0` otherwise. A partial scan (code `3`) therefore always takes
  precedence over the threshold, because an incomplete result does not prove the absence of a more serious
  vulnerability. `Ctrl+C` gives `130` and one line.
- Terminal: the lines that Patchwork writes are in ASCII, because a console of Windows often does not use UTF-8. A
  character that the encoding does not have, for example in an address, is replaced instead of stopping the command.
  Under 72 columns, the help has no tables, because they would cut the names of the options.
- Reports (`--format`, `--output`, `--force`): without `--format`, no file is written. The files have fixed names
  (`patchwork-report.json`, `.md`, `.html`), independent of the target. Each file is written to a temporary file in the
  same folder then replaced atomically; if a write fails, the files created by the call are removed and no temporary file
  remains. Nothing is overwritten without `--force`, even with several formats (the check is done before the scan). In a
  folder that exists, a temporary file is also created then removed before the scan: this is the only sure way to know
  that it accepts the reports. The reports are also written for a partial scan or a reached threshold, since they
  document the degraded state; they are not written if the reconnaissance failed or if the CVE step crashed (unreadable
  cache, unhandled network error), for lack of a reliable result. The code and remediation knowledge base folders are
  refused as a destination.

## 8. Extensibility (post-MVP)

Planned, not yet implemented: the checks would be small classes registered through an entry point, to add some without
touching the core. The plugins would always go through `safety/`, without opening their own connections.

## 9. Decision log

| Date | Decision | Reason |
|---|---|---|
| 2026-12-04 | Python 3.12+, MIT license | Fast MVP, large contributor base, simple license |
| 2026-12-04 | No model training; deterministic base, optional AI | The correctness of the fixes matters more than fluency; budget of 0 euros |
| 2026-12-04 | Passive by default, mandatory authorization flag | Legal and ethical safety |
| 2026-12-04 | Documentation and commits in French, code in English | Author's choice |
| 2026-12-04 | Ollama with `qwen3.5:4b-q4_K_M` as the initial local model | Apache 2.0, no API cost, multilingual; validation on a machine planned in M6 |
| 2026-12-17 | Documentation in English and French; commits, PRs, CLI messages and reports in English (CLI and reports: migration planned) | French and international audience; replaces the language line of 2026-12-04 |
| 2026-12-19 | Changelog in English (entries up to 0.5.0 stay in French) | The changelog is written from the PR titles, which are in English; replaces the language line of 2026-12-04 |
| 2026-12-19 | Package published on PyPI as `patchwork-scan`; the command, the import and the tool name stay `patchwork` | The name `patchwork` is taken on PyPI by another project; publication by Trusted Publishing from a GitHub release, with no secret |
| 2026-12-21 | The tool, its reports and its knowledge base in English only; report `schema_version: 4` | Carries out the migration planned on 2026-12-17; the frozen versions 1 to 3 keep their French texts, and a test keeps the shipped files in English (`docs/testing.md`, section 7) |
| 2026-12-21 | Whole changelog in English, entries up to 0.5.0 included | A single language in the file; replaces the changelog line of 2026-12-19 |
| 2026-12-31 | The AI only explains the problem, the steps always come from the knowledge base; report `schema_version: 5`; `llama3.2:3b` as the default local model | A short text is easier to check and to read, and a wrong step can no longer come from the AI; the model is smaller (2 GB); replaces the model line of 2026-12-04 |
