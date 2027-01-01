# Scope and limits

English | [Français](fr/scope.md)

This document defines what Patchwork does, what it refuses to do and the strict limits applied to every scan.
Anything that is not listed as in scope is out of scope until this document is changed through a PR.

## 1. Objective

From a target URL that the user is authorized to test, produce a prioritized list of **known** security problems in the
site's stack, each with a validated remediation.

MVP success criterion: scanning a legal, deliberately outdated test target (see [`testing.md`](testing.md)) produces a
report in which every CVE reported is real, correctly matched to the detected version, and accompanied by a fix that a
developer can apply without further research. This is not the case yet: see the [roadmap](#9-roadmap).

## 2. Scan modes

| Mode | Default | What is sent | Authorization required |
|---|---|---|---|
| `passive` | yes | A small number of ordinary GET/HEAD requests, like a browser (home page, bounded crawl, `robots.txt`, TLS handshake). | Explicit confirmation flag |
| `active-safe` | no (opt-in) | Passive requests + non-destructive probes for known misconfigurations (e.g. `/.git/HEAD`, `/server-status`, directory listing). Read-only, no payload. | Confirmation **and** proof of ownership (see [`ethics-and-legal.md`](ethics-and-legal.md)) |

There is no "aggressive" mode and none is planned.

## 3. In scope (MVP)

1. **Fingerprinting** (available) of the web server, language/runtime, CMS, JS frameworks and libraries, from headers,
   cookies, HTML, static asset paths and version strings.
2. **CVE correlation** (available) of the detected components (technology + version -> CPE -> NVD), enriched with:
   - CISA KEV (actively exploited),
   - EPSS (probability of exploitation),
   - CVSS base score.
3. **Configuration checks** (partly available):
   - exposure of `/.git/HEAD`, `/server-status` and directory listing, in `active-safe` mode (available);
   - security headers (CSP, HSTS, X-Content-Type-Options, framing protections, Referrer-Policy, Permissions-Policy)
     (planned, not yet implemented): the response headers are collected during reconnaissance, but no check evaluates
     them;
   - cookie flags (Secure, HttpOnly, SameSite) (planned, not yet implemented): the flags of each cookie are collected,
     but no check evaluates them;
   - TLS (protocol versions, certificate validity and expiry) (planned, not yet implemented): the protocol version, the
     cipher suite, the result of the certificate verification and the validity dates of the certificate are collected,
     but no check evaluates them;
   - information leaks (verbose `Server` / `X-Powered-By`, stack traces) (planned, not yet implemented): `Server` and
     `X-Powered-By` are only read to detect technologies and versions; nothing reports them as a leak, and stack traces
     are not looked for;
   - CORS misconfigurations (planned, not yet implemented): no check exists.
4. **Remediation** (available) from a validated knowledge base (see
   [`architecture.md`](architecture.md#5-remediation-knowledge-base)).
5. **Reports** (available) in Markdown, HTML and JSON.

## 4. Out of scope (MVP)

- Any form of exploitation, including proofs of concept (PoC).
- Brute force, credential stuffing, password guessing, authentication bypass.
- Denial of service or load testing.
- Fuzzing and payload injection (XSS, SQLi, SSRF, XXE, command injection...).
- Discovery of flaws in **custom application** logic (no CVE exists for them).
- Authenticated scanning (login flows, sessions).
- Scanning of networks, IP ranges or several domains in one run.
- Anything that requires a privileged position (MITM, DNS manipulation).

Some of these points (e.g. authenticated scanning, basic reflected XSS detection) may become post-MVP features, but only
after a dedicated design document and an update of the authorization model.

## 5. Strict limits (enforced in the code, never configurable above the ceiling)

| Limit | Default | Strict ceiling |
|---|---|---|
| Request rate | 2 requests/second | 10 requests/second |
| Concurrent connections | 2 | 5 |
| Pages crawled | 25 | 100 |
| Crawl depth | 2 | 3 |
| Different links kept per page | 5,000 | 5,000 |
| Length of an address that is followed or analyzed | 8,000 characters | 8,000 characters |
| Different versions kept per technology | 10 | 10 |
| Time without receiving data, per request | 10 s | 30 s |
| Total duration of a request | 30 s | 30 s |
| Wait accepted when the target asks for one | 10 s | 10 s |
| Scan duration | 5 min | 15 min |
| Response body read, once decompressed | 2 MiB per response | 5 MiB |

Only two of these limits can be set: the pages crawled with `--max-pages`, and the crawl depth with `--max-depth`. The
others always have their default value: their ceiling is the highest value that the code accepts.

Behavior rules:

- **Overall scan duration.** All the requests, redirects and delays of the same `TargetClient` instance share the same
  deadline, instead of each receiving a new maximum duration. The reading of the pages and the detection of the
  technologies count in it too. If the time runs out while a page is analyzed, what was already found is kept: the
  partial report says that this page was only partly analyzed, and the exit code is 3. The first 100 files that were
  read (scripts, style sheets, then images) are analyzed in all cases: what was read of an ordinary page is not lost.
- **Duration of a request.** A request ends after 10 seconds without receiving data, and after 30 seconds in total.
  After these 30 seconds, the page is reported as not explored and is not requested again.
- **One compression at most.** A response can be compressed once, with gzip (or `x-gzip`, its old name: RFC 9110,
  §8.4.1.3) or deflate. The limit of size applies while it is decompressed. A response that is compressed more than
  once, or with br, zstd or compress, is not read: the message says so, and the exit code is 3. If the compressed data
  stops before its end, what was read is analyzed, the page is reported as partly read and the exit code is 3. Any other
  word in `Content-Encoding`, such as `utf-8`, has no effect: some servers send it with a page that is not compressed.
- **Start page in error.** If the start page answers HTTP 400 or more, after its redirects, it is analyzed like another
  page and the crawl goes on, but the scan is partial, because this is not the page that was asked for: the exit code
  is 3. The message gives the HTTP number and what to do. A linked page in error changes nothing: broken links are
  common. Only 429 and 503 are an exception, because the site asks to slow down: after three attempts, or a single one
  if it asks to wait more than 10 seconds, the scan stops with the exit code 3 and without a report. The message says to
  scan the site again later.
- **Links.** The crawler keeps the first 5,000 different links of a page (`/a#1` and `/a#2` are the same link). If it
  ignores others while pages are left to request, the scan is partial: the report gives the reason, and the exit code
  is 3.
- **Addresses.** An address of more than 8,000 characters is ignored without a message, like one that cannot be read:
  the link is not followed, and the script, the style sheet or the image is not analyzed. RFC 9110 (§4.1) recommends to
  support at least this length, and servers usually refuse longer addresses. An international host name of more than
  253 characters, the limit of the DNS, is ignored in the same way.
- **Versions.** A site can use several versions of one technology. Patchwork keeps the first 10 of the scan, because NVD
  is asked about each one, every 6 seconds without a key. If it ignores others, the scan is partial: the report gives
  the reason, and the exit code is 3.
- **Same origin only.** The crawler never follows a link to another host. A redirect to another host stops the scan of
  that branch and is reported.
- **`robots.txt` is respected** by the crawler (see "`robots.txt` compliance" below). The active-safe probes are not
  crawling, but are limited to a fixed, documented list of paths.
- **Identifiable User-Agent**: `Patchwork/<version> (+https://github.com/Deniz09OK/Patchwork)`. It is never forged to
  look like a browser or another tool.
- **Non-public addresses blocked by default.** The forbidden ranges listed in the code (`FORBIDDEN_IPV4_NETWORKS`,
  `FORBIDDEN_IPV6_NETWORKS` in `safety/policy.py`) come first: an address that belongs to one of them is refused. For a
  mapped IPv4 (`::ffff:0:0/96`) or a NAT64 address `64:ff9b::/96`, the decision is made on the embedded IPv4, with the
  same IPv4 rules. Otherwise, the address is accepted only if Python considers it global (`is_global`) **and** it is
  outside the forbidden ranges; the decision therefore does not depend on the Python version for the listed ranges. IPv4
  ranges: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10` (CGNAT), `127.0.0.0/8`, `169.254.0.0/16` (link-local, cloud
  metadata `169.254.169.254`), `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `192.168.0.0/16`,
  `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4` (multicast) and `240.0.0.0/4` (including
  `255.255.255.255`). IPv6 ranges: `::/128`, `::1/128`, `::/96` (IPv4-compatible, obsolete), `::ffff:0:0:0/96`
  (translated IPv4, obsolete), `64:ff9b:1::/48` (local-use NAT64), `100::/64`, `2001:db8::/32`, `fc00::/7`, `fe80::/10`,
  `fec0::/10` (site-local), `ff00::/8`, `2001:2::/48` (performance testing), `2001:10::/28` (ORCHID), `3fff::/20`
  (documentation) and `5f00::/16` (SRv6). **6to4** (`2002::/16`, retired by RFC 7526) and **Teredo** (`2001::/32`) are
  refused as a whole, whatever the embedded IPv4: they are obsolete tunnels whose IPv4 designates a relay or a client,
  not the target (Teredo is refused even with `--allow-private`, see below). An IPv6 address with a zone identifier
  (`fe80::1%eth0`) is refused. A NAT64 address that embeds a public IPv4 remains accepted (IPv6-only networks with
  legitimate NAT64). The scan is refused if one of the addresses returned by DNS is not public. The connection then uses
  a validated address, with no uncontrolled new DNS resolution, while keeping the original host name for the `Host`
  header, the SNI and the validation of the TLS certificate. If the connection to the first address fails, the first one
  of the other family is tried: one IPv6 and one IPv4 at most, in the order that the system gives. The one that answers
  is kept for the rest of the scan. A TLS refusal is an answer: no other address is tried. Redirects are not followed
  automatically: each redirect is revalidated and must keep the same origin. Scanning a local test target (e.g. Juice
  Shop in Docker) requires the explicit `--allow-private` flag, which lifts the ranges of a local lab (loopback,
  `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, etc.) but never the ranges below.
- **Ranges never unblocked by `--allow-private`.** The `ALWAYS_BLOCKED` constant (`safety/policy.py`) lists the ranges
  with no legitimate use for a web scan, classic SSRF targets: link-local `169.254.0.0/16` (cloud metadata) and
  `fe80::/10`, unspecified or "this network" `0.0.0.0/8` and `::`, multicast `224.0.0.0/4` and `ff00::/8`, reserved
  `240.0.0.0/4` (including the limited broadcast `255.255.255.255`), Teredo `2001::/32`, translated IPv4
  `::ffff:0:0:0/96` and local-use NAT64 `64:ff9b:1::/48`. It also lists six cloud metadata addresses that are not
  link-local: `fd00:ec2::254` (AWS), `fd20:ce::254` (Google Cloud), `100.100.100.200` (Alibaba Cloud), `192.0.0.192` and
  `fd00:c1::a9fe:a9fe` (Oracle Cloud), and `fd00:42::42` (Scaleway). Only these addresses are blocked, not their ranges,
  which private networks use: `100.64.0.0/10` for Tailscale, for example. IPv4 ranges remain refused when they are
  encapsulated in IPv6: mapped IPv4 (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`) and IPv4-compatible
  (`::/96`, except `::1`). Teredo, translated IPv4 and local-use NAT64 are not revalidated: they are refused as a whole,
  whatever the embedded IPv4, with or without `--allow-private`. A single rule applies them
  (`TargetPolicy.validate_addresses`) to the scan, to `patchwork verify` and to the active-safe probes, with or without
  `--allow-private`; no option, even a hidden one, bypasses it. The error message states that `--allow-private` does not
  lift this block.
- **Backoff**: on HTTP 429 or 503, as well as on connection errors, the scanner applies an exponential delay capped at
  10 seconds and honors the `Retry-After` header when it is valid. If the target asks for a wait of more than
  10 seconds, the scanner does not try again: it stops at once, and the message gives the wait. After three consecutive
  failures, it stops instead of retrying aggressively. It does not try again after a TLS refusal that another attempt
  would not change (certificate refused, no common version, answer that is not valid TLS): the scan and the ownership
  verification give the cause. The verification of the certificate is never disabled.
- **No retention of the target's content** beyond what the report needs (see [`ai.md`](ai.md) for what can leave the
  machine).

### `robots.txt` compliance

The crawler follows RFC 9309. The same behavior applies in passive mode and in `active-safe` mode, but only for the
crawl: the three active-safe probes (`/.git/HEAD`, `/server-status`, listing of `/`) are fixed requests and do not
consult `robots.txt`.

| Response for `/robots.txt` | Behavior |
|---|---|
| 2xx | The rules of the file apply. A rule that cannot be read is ignored alone (RFC 9309, §2.3.1.1). So is a rule of more than 8,000 characters once decoded: it cannot match a link that the crawler follows. |
| 401, 403 | Everything is forbidden. Cautious choice, stricter than the RFC (which allows crawling). The message says that the site asks for a password (401) or refuses access (403). |
| Other 4xx (404, 410, etc.) | File unavailable: everything is allowed (RFC 9309, §2.3.1.3). |
| 5xx | Everything is forbidden (RFC 9309, §2.3.1.4). |
| Unreachable: transport error, file too large or too slow, with a compression that is not read or cut before the end of its compressed data, redirect outside the origin or refused, rate-limited (repeated 429/503, or a wait of more than 10 s) | Everything is forbidden. |
| Target unreachable, TLS connection refused, host not resolved or non-public address, maximum duration exceeded | Scan error, as for any request. |

The `Crawl-delay` and `Request-rate` lines are not in the RFC and are not used: the rate of the requests has its own
limit, and these lines never end a group of rules (§2.2.4).

The redirects of `robots.txt` are followed within the limit of the client (at most 5, same origin); the final file is
evaluated with the same rules. When `robots.txt` leads to forbidding everything, or refuses the root page, the scan says
so with a warning ("crawling forbidden: ...") in the CLI output and among the pages not crawled in the report,
instead of producing an empty report with no explanation. The exit code is 3, because nothing was analyzed.

## 6. Results and confidence level

Version-based detection is imperfect by nature (distributions backport fixes without changing the version number; many
sites hide their versions). Each result carries a confidence level:

| Level | Meaning |
|---|---|
| `confirmed` | Directly observed (e.g. an exposed `/.git/HEAD`). |
| `probable` | Version detected through a reliable source and within the range affected by the CVE. |
| `possible` | Technology detected through a weak sign, or CVE that NVD limits to an operating system or gives without a version; requires manual verification. |

The report must never present a `possible` result as certain. A `possible` CVE comes after all the others, with the
reason, and never counts in `--fail-on`.

A version that only names a branch, such as `Apache/2.4` or `Drupal 10`, does not say which release is installed. The
report shows it as a « partial version », without a CVE and without a remediation. What makes a version complete is
described in [`architecture.md`](architecture.md#6-cve-correlation).

The terminal and the reports never give more than what was compared: they name each component that was not compared with
the CVEs, with the reason. They also state two limits of the comparison: NVD can take weeks or months to link a recent
CVE to a product, and the package of a distribution can already contain the fix of a CVE.

## 7. Data sources

| Source | Use | Notes |
|---|---|---|
| NVD API 2.0 | CVE records, CVSS, CPE applicability | Free API key recommended; respect the rate limits; local cache; all pages (10 at most) or result declared incomplete; response capped at 16 MiB. |
| CISA KEV catalog | "Actively exploited" indicator | Public JSON feed; cached; response capped at 8 MiB. |
| FIRST EPSS | Probability of exploitation | Public API / daily CSV; cached; response capped at 1 MiB; only values from 0 to 1 are kept. |
| Validated remediation knowledge base | Fixes | Lives in this repository; reviewed through PRs. |

Everything must work with free sources and **no paid service** (project constraint: 0 euros).

## 8. Non-functional constraints

- Python 3.12+, works on Windows and Linux, where the CI runs the tests. macOS is not tested.
- The correlation and the remediation work offline for 24 hours after a scan with `--check-cve`, with the data of its
  cache. After that, this data is only used with `--allow-stale-cache`, and a warning gives its date.
- No telemetry. The tool contacts nothing other than the target and the data sources above (plus an AI provider only if
  the user explicitly enables it).
- No secret is ever stored in the repository; API keys come from the environment or from the private settings file of
  the user.

## 9. Roadmap

Milestones M1 to M6 are finished, but the MVP is not complete: the checks of security headers, cookie flags, TLS,
information leaks and CORS are still planned (see section 3), and the knowledge base only covers a small part of the
CVEs. M4 was the first usable version, with passive reconnaissance, CVE correlation and remediation. M5 added the
active-safe checks and M6 the optional AI. The web interface, plugins and authenticated scans remain post-MVP.

| Milestone | Content |
|---|---|
| **M0 - Documentation** | This set of design documents, reviewed and validated. |
| **M1 - Skeleton** | Package structure, CLI (`patchwork scan <url>`), security safeguards, CI (lint, types, tests). |
| **M2 - Reconnaissance** | HTTP/TLS/cookie/header collection, technology detection, bounded crawler. |
| **M3 - CVE** | NVD/KEV/EPSS clients with cache, CPE matching, confidence levels. |
| **M4 - Remediation and report** | Knowledge base, Markdown/HTML/JSON reports. |
| **M5 - Active-safe checks** | Proof of ownership and misconfiguration probes (`scan --mode active-safe`). |
| **M6 - Optional AI layer** | Explanation of each problem by an AI, off by default: a program of this computer, Ollama first. The online services, with the key and the written agreement of the user, came after M6. |
| **Post-MVP** | Web interface, plugin system for the checks, authenticated scans, more coverage of the knowledge base. |
