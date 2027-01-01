# Changelog

All notable changes to Patchwork are recorded here, in the spirit of
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). The project follows
[Semantic Versioning](https://semver.org/) (see [`docs/versioning.md`](docs/versioning.md)): as long as the major
version is 0, the API and the formats may still change.

Entries are added under "Unreleased" as PRs are merged; the release workflow moves them under the new version.

## [Unreleased]

### Added

- Add a private settings file, created by patchwork ai setup (#155)
- Add LM Studio, Docker Model Runner, llama.cpp and vLLM (#156)
- Add Groq, Mistral, OpenRouter and other online services (#157)
- Give local AI more time, show its progress and suggest online models (#158)
- Add Claude (Anthropic) to the online AIs (#161)
- Group the CVEs that have the same fix (#162)

### Changed

- **Breaking**: Explain each problem in simple words, keep the steps of the knowledge base (#159)

### Fixed

- Keep a wrong explanation from reassuring the reader (#160)
- Write the reports even when the output is cut (#163)
- Say that Mistral is paid in the settings file (#166)

## [0.7.1] - 2026-12-29

### Added

- The command also has the name of the package, `patchwork-scan`: `uvx patchwork-scan` now runs Patchwork without
  installing it (#147)
- The Markdown and HTML reports have a summary at the top, "What to do first", when there is a CVE or a confirmed
  exposure. It names the exposures, then gives one line for each component that has a CVE, the most urgent first: its
  number of CVEs, how many are in KEV, its fixed version and how many CVEs have a remediation. The JSON report does not
  change (#148)

### Changed

- The README is shorter and leads to the fixes: the first scan writes a report, then come the scan of your own site, the
  words of the report and what Patchwork can fix today. The installation has the commands for a computer without Python.
  The details of each command are now in [`docs/usage.md`](docs/usage.md) (#146)
- Without `--check-cve`, the terminal says after the list of the technologies that the CVEs were not checked, and names
  the option. At the end of a scan without a report, if it found a CVE or an exposure, it says to run again with
  `--format html` to read the fixes that Patchwork knows (#147)
- In the Markdown and HTML reports, "Component remediation (no CVE)" is now "Remediation for this component": this
  component often has CVEs. The limit of a response is given as "2 MiB". The JSON report does not change (#147)
- The message about an address without `http://` or `https://`, such as `www.example.com`, says what is missing (#147)

### Fixed

- In the Markdown and HTML reports, a component without any CVE no longer has the red badge "No validated remediation
  yet". Its badge is neutral and says what the scan did: no CVE found for this version, not compared with the CVEs, or
  CVEs not checked (#147)
- The warning about the exposures of the `active-safe` mode no longer says "see the report": without `--format`, there
  is none (#147)

## [0.7.0] - 2026-12-28

### Added

- **The knowledge base now has a remediation for nginx and for Apache HTTP Server 2.4**, from their official security
  advisories: nginx 1.30.9 (stable) or 1.31.11 (mainline), and Apache 2.4.72. It covers 29 of the 31 CVEs of nginx
  1.18.0, and the 87 CVEs of Apache 2.4.49: before, one CVE of each had a remediation. The steps also say what to do
  with the package of a distribution, and why a reload is not enough after the update (#142)

### Changed

- **A mistyped address now gives the exit code 2 instead of 3**, before any request, with the reason and an example. A
  port that does not exist, such as 99999, is a mistyped address. **A private address without `--allow-private` also
  gives the code 2 instead of 3**, and the message names the option. A script that expects the code 3 in these cases
  must change. An address that stays forbidden with the option, such as `169.254.169.254`, keeps the code 3 (#138)
- **The lines of the terminal now have "-" between two values, and no longer a long dash**, such as
  `nginx - 1.18.0 - confidence: probable`: a console of Windows that does not use UTF-8 showed other characters. A
  script that reads these lines must change, or read the JSON report, whose format does not change (#138)
- If the folder of `--output` exists, Patchwork now checks before the scan that it can write there. If it cannot, the
  exit code is 2 and nothing is sent; it was 3, after the whole scan. A folder that does not exist is still created with
  the reports. `--output ~/reports` now goes to the home folder (#138)
- "Authorization confirmed for" no longer shows the parameters and the fragment of the address: they can hold a token.
  The scan still uses them (#138)
- `Ctrl+C` now shows one line, "Interrupted: Patchwork stopped before the end." The exit code stays 130 (#138)
- On Linux and macOS, only the user can now read the cache, whichever version of Patchwork created it. The folder
  `~/.patchwork` is created for the user alone; one that exists keeps its rights (#138)
- The `Crawl-delay` and `Request-rate` lines of `robots.txt`, which Patchwork does not use, no longer end a group of
  rules, as RFC 9309 asks. When such a line is alone between two `User-agent` lines, the two agents now share the rules
  that follow: Patchwork can then explore fewer pages than before (#130)
- When the site asks for a wait of more than 10 seconds (`Retry-After`), Patchwork no longer tries again after 10
  seconds. It stops at once, as after three refusals: the report has the pages already explored, and the exit code
  is 3. The message gives the wait that the site asks for (#131)
- A request now lasts 30 seconds at most, in addition to the 10 seconds without receiving data: the reports give both
  limits. A page that is not complete after 30 seconds is reported as not explored, and is not requested again (#131)
- Patchwork keeps the first 5,000 different links of a page. If it ignores others while pages are left to request, the
  scan is partial: the report gives the reason and the exit code is 3 (#131)
- A response that is compressed more than once is refused, with a clear message and the exit code 3. One compression,
  gzip or deflate, is read as before (#131)
- A version that only names a branch, such as `Apache/2.4`, `Drupal 10` or `jquery-3.js`, is no longer taken for an
  exact version. It is shown as a "partial version", without a CVE and without a remediation, because it does not say
  which release is installed. A version needs three numbers for Apache, nginx, PHP, Python, Express and Drupal 8 or
  later, and two for WordPress, jQuery and Drupal 7 (#132)
- When a site uses several versions of one technology, each version is a component with its own evidence, and each one is
  compared with the CVEs. The same name can now appear several times in the `components` of a report; the format of the
  reports does not change (#132)
- Patchwork keeps the first 10 versions of one technology. If it ignores others, the scan is partial: the report gives
  the reason and the exit code is 3 (#132)
- For one version of a technology on one page, the reports keep at most 10 different pieces of evidence, and 10 without
  a version (#131, #132)
- **The `<meta name="patchwork-verify">` tag is now read more strictly**: it must be in the `<head>` as a browser reads
  it, and `/` must be an HTML page that a browser shows. A site whose `<head>` is badly written can now be refused: the
  message then advises to publish the file `/.well-known/patchwork-verify.txt`, which has no such limit (#136)
- `--allow-private` no longer unlocks the metadata addresses `fd00:ec2::254` (AWS), `fd20:ce::254` (Google Cloud),
  `100.100.100.200` (Alibaba Cloud), `192.0.0.192` and `fd00:c1::a9fe:a9fe` (Oracle Cloud), and `fd00:42::42`
  (Scaleway), nor translated IPv4 (`::ffff:0:0:0/96`) and local-use NAT64 (`64:ff9b:1::/48`) (#136, #137)
- **A CVE that a scan cannot check is now "possible (to be verified manually)"**, and the terminal and the reports give
  the reason. There are two cases. NVD limits the CVE to an operating system: it was left out, such as CVE-2024-4577 for
  PHP on Windows. NVD does not say which versions are affected: it was presented as sure, such as CVE-2007-3205 for
  every version of PHP. These CVEs come after all the others and never count in `--fail-on` (#134)
- The score of a CVE is now the one that NVD marks as primary, else the highest, instead of the first one of the list. A
  CVE that only has a score of CVSS v4.0 now has a severity (the order is v3.1, v3.0, v4.0, then v2). **`--fail-on` can
  give another exit code for the same site**: on the 468 records of the reference set, the severity of 27 CVEs goes up
  and that of 5 goes down (#134)
- The terminal shows "no CVSS score" instead of "info" for a CVE without a score (#134)
- **A start page that answers with an error (HTTP 400 or more) now gives the exit code 3**, because it is not the page
  that was asked for. The code was 0. The page is still analyzed, the exploration goes on and the reports are written:
  the terminal and the reports give the HTTP number and what to do. A broken link to another page changes nothing. HTTP
  429 and 503 are an exception and keep their behavior: after three attempts, or a single one if the site asks to wait
  more than 10 seconds, the scan stops with the exit code 3 and without a report. The message now says to scan the site
  again later (#135, #137)
- **A page compressed with br, zstd or compress now gives the exit code 3**, like a page compressed more than once. It
  is reported as not read: it was analyzed as if it was not compressed, without a warning. If the compressed data of a
  page stops before its end, what was read is still analyzed, but the page is now reported as partly read, with the exit
  code 3. In both cases, a `robots.txt` forbids everything and a proof of ownership is refused. `x-gzip` is now read
  like gzip (#135)
- In the JSON report, `cve_correlation.unassessed_components` now names every component that was not compared with the
  CVEs, and no longer only those without NVD data. `components[].cve_check` gives the kind of reason: `not_applicable`
  or `unassessed`. `complete` still only speaks of the answers of NVD. The format does not change (#135)
- **The terminal and the reports now warn about the packages of a distribution**, such as `nginx/1.18.0 (Ubuntu)`,
  because a distribution often fixes a CVE without changing the version number. These CVEs stay "probable" and still
  count in `--fail-on`. The reports also say that NVD can take weeks or months to link a recent CVE to a product (#135)
- The messages say that the results are partial, and no longer that the crawl stopped: it often went on. The message of
  a `robots.txt` in 401 or 403 says that the site asks for a password or refuses access (#135)
- The README now follows a first use: installation, update and removal, then a first scan to try on your own computer,
  then every option. Each command of the documentation is on one line and can be copied into any terminal (#140)
- The documentation describes what Patchwork does today. What does not exist yet is marked "planned", such as the checks
  of security headers, cookie flags and TLS, plugins and hosted AI providers (#140)
- Python 3.13, 3.14 and 3.15 are now tested, on Linux (#140)
- The project has a [code of conduct](CODE_OF_CONDUCT.md), in English and in French (#140)
- In the Markdown and HTML reports, "Remediation specific to this CVE" is now "Remediation that covers this CVE",
  because one remediation can cover many of them (#142)
- The remediations of CVE-2021-23017 (nginx) and CVE-2021-41773 (Apache) now say that more recent advisories also
  affect the versions that they give (#142)
- In the knowledge base, a component rule must now list the CVEs that its version fixes, in the field `cves` (#142)

### Fixed

- **The limits of memory and time now cover the whole work, not only the network.** The size of a response is limited
  while it is decompressed. Each page is analyzed once, instead of three times, and this analysis counts in the maximum
  duration of the scan: if the time runs out, the partial report is written, with the reason and the exit code 3. The
  time needed to find the technologies now grows only as fast as the size of the page (#131)
- **A value that Patchwork cannot read no longer stops the scan.** It is ignored, the rest of the site is still analyzed
  and the report is written, with the exit code 0. This holds for the addresses, the characters and the versions of a
  page, for the lines of `robots.txt` and for the `Retry-After` header. `verify --check` reads a page in the same way
  (#130)
- A redirect to a malformed international host name is now a refused redirect, like the other malformed ones: the page is
  reported and the exit code is 3. A target whose host name is too long gives "Cannot resolve the host" (#130)
- **Most CVEs of nginx were missing.** NVD files them under two names, and Patchwork only asked for one of them: nginx
  1.18.0 now has 31 CVEs instead of 6. If NVD does not answer for one of the two names, nginx is reported as not
  assessed. Without an NVD key, each version of nginx takes about 6 seconds more (#134)
- **The CVEs of Express were never found**, because Patchwork did not use the name that NVD gives to Express (#134)
- **The directory listing of an Apache as it is installed was reported as `not_exposed`**, because it has no sort links.
  The probe now recognizes it, and the one of `IndexOptions SuppressColumnSorting` too, with or without `HTMLTable`
  (#136, #137)
- `http://localhost` was "unreachable" when the server only listens on `127.0.0.1`: Patchwork only tried the first
  address, which is often `::1`. If the connection fails, it now tries the first address of the other family. All the
  addresses are still checked before the first connection, and the one that answers is kept for the rest of the
  scan (#136)
- The correction for nginx of the directory listing now says to add `autoindex off;` to the existing block: nginx
  refuses a second `location /` block (#136)
- **The suffix of a package no longer changes the version.** `PHP/7.4.3-4ubuntu2` is read as PHP 7.4.3, with the same
  CVEs as `PHP/7.4.3`. The evidence keeps the whole text, such as `Apache/2.4.38-3+deb10u3 (Debian)` (#132)
- The version of jQuery is now read in the addresses of cdnjs, Google, jsDelivr, unpkg and BootCDN, in the name of a
  `slim` file, and in the `ver` parameter of the jQuery that WordPress provides. The reports show this parameter, and no
  other one. `/jquery/1.7/` and `jquery@3` lead to the last release of a branch: the version is then unknown (#132)
- `CPython/3.8.10` and `PHP/7.4.3` in the `Server` header are now read as Python 3.8.10 and PHP 7.4.3, and
  `Apache Tomcat/9.0.50` as Tomcat 9.0.50 instead of Apache (#132)
- The image or the script of another site no longer reveals WordPress, one of its plugins, Drupal, Magento, OpenCart,
  Bitrix or Odoo. A script inside `<template>` or `<textarea>`, or of a type that a browser does not run, such as
  `text/plain`, no longer counts (#132)
- A version of more than 64 characters is now unknown. It is never cut: a cut version would be another one, with CVEs
  that do not concern the site. The detail of a piece of evidence is cut to 200 characters in the reports (#130)
- An address of more than 8,000 characters is now ignored, like one that cannot be read: a link is not followed, a
  script, a style sheet or an image is not analyzed, and a rule of `robots.txt` is not applied. The same holds for an
  international host name of more than 253 characters, the limit of the DNS. The reports only read the first 8,000
  characters of a piece of evidence, before they mask its secrets and cut it to 200 (#133)
- The user name and the password of an address that cannot be read no longer appear in the evidence of a report (#133)
- A cookie whose name or value is not in ASCII is no longer sent back to the site. The other cookies still are (#130)
- A damaged answer of the NVD, of CISA KEV, of FIRST EPSS or of Ollama no longer stops the command, and neither does a
  damaged cache or a damaged file of ownership challenges. With a damaged answer of the NVD, the component is "not
  assessed"; a damaged entry of the cache is requested again; a damaged file of challenges is set aside and replaced. A
  CVSS score that is not between 0 and 10 is ignored (#130)
- **"No applicable CVE was found" was shown even when nothing had been compared**: with `Apache/2.4`, jQuery without a
  version or Bootstrap alone, and in the Markdown and HTML reports when NVD did not answer. This sentence now needs at
  least one component that was compared. Otherwise, the terminal and the reports say why nothing was. They name each
  component that was not compared, with the reason: technology that Patchwork does not compare, unknown version, partial
  version, or missing NVD data (#135)
- In `active-safe` mode, a home page that redirects to another page of the site no longer makes the scan partial (exit
  code 3): this address does not show a listing, so the probe gives `not_exposed`. The redirect is not followed (#135)
- **On Windows with Python 3.12, a folder that refuses writing blocked Patchwork, without a message**, at the end of the
  scan or in `verify`. It is now a clean error (#138)
- A forbidden folder, a name that is too long or a link that cannot be read in `--output` is now a refused destination,
  with the exit code 2, the reason and the path. It was an unexpected error (#138)
- The JSON and HTML reports now replace control, direction and invisible characters by a space, as the Markdown report
  did. The ends of lines and the tabulations stay (#138)
- A character that the encoding of the terminal does not have no longer stops the command: it is replaced (#138)
- When another program uses the cache, the message now says to try again later, instead of advising to delete the file.
  The message about the folder of the cache no longer shows a number of error (#138)
- An `https://` address on a port that answers in HTTP is now explained after one attempt with the versions 3.2 to 3.6 of
  OpenSSL published before April 2026 too, such as the one of Ubuntu 26.04. Before, the scan said "The target is still
  unreachable after three attempts." The message is now "The target did not answer with valid TLS on this port: its
  address may start with http://." With OpenSSL 4, such as the one of Fedora 45, a target that refuses the TLS
  connection is explained after one attempt too (#141)
- A cached response dated in the future, for example after the clock of the computer was wrong, is now stale (#138)
- `verify --check` and the `active-safe` mode no longer ask for `--allow-private` when the option does not unlock the
  address: they say so, like a passive scan. For `0.0.0.0`, the message now gives the address to use, such as
  `http://127.0.0.1:8000` (#138)
- The completion works again in PowerShell, which needs the help of each option on one line. In a terminal of less than
  72 columns, the help no longer cuts the names of the options (#138)
- A text adapted by the local AI is no longer refused because it says "make", as in "Make sure that...". The terminal
  now gives the same number of adapted remediations as the reports (#138)
- The documentation said that any value that looks like a secret is masked. It now says what the reports do: an address
  keeps its path, and elsewhere a run of 32 characters or more is masked. Read a report again before you share it (#138)
- In the HTML report, the bullets of the "Data quality warnings" are now inside the box, and no longer on its
  border (#139)
- The remediation for Express before 4.20.0 now gives the list of security advisories and the release notes of Express,
  which report the later fixes. The page that it gave before only leads to that list today (#139)

## [0.6.2] - 2026-12-25

### Fixed

- An error message no longer quotes a response of the target, except the origin of a redirect (see below). A malformed
  response, such as a `Set-Cookie` header with a zero byte, was repeated in the message: **the value of a cookie sent to
  Patchwork could be written on the terminal and in the JSON, Markdown and HTML reports**. A report made with version
  0.6.1 or earlier can contain such a value, in the message of a page that was not explored: read it before you share
  it. The message is now a fixed sentence (#124)
- When the maximum duration of the scan ends during a request, the message now says so: it was empty (#124)
- The cookies of the target are now read as RFC 6265 describes. An attribute that Python does not know (`SameParty`,
  `Priority=High`, and `Partitioned` with Python 3.12), a date in another form, a space, an accent or JSON was enough to
  lose the cookie, or to give a cookie that does not exist. A technology recognized by the name of a cookie (PHP, phpBB,
  XenForo, phpMyAdmin) can now appear, without a version and so without a CVE, or disappear when this name was only an
  attribute of another cookie. `Set-Cookie` headers without a cookie name are ignored: one warning gives their number,
  and the exit code stays the same. The format of the reports does not change (#125)
- The warning about a page that was not explored no longer shows the parameters and the fragment of its address on the
  terminal: they can hold a token. The reports already left them out. The address that you type is still repeated as you
  typed it (#126)
- A cookie of the target with a `Max-Age` without a value no longer writes a technical warning of 14 lines on the
  terminal (#126)
- A scan that explores no page now **exits with code 3 instead of 0** when `robots.txt` forbids the root page or cannot
  be read: a CI pipeline no longer takes it for a scan without a problem. The terminal and the Markdown and HTML reports
  say that nothing was analyzed, instead of "No technology detected." and "No component detected." (#127)
- When the home page or `robots.txt` redirects to another origin, the redirect is still not followed, but the message
  now gives the origin to scan, such as `https://example.com` for a site that sends all its pages from HTTP to HTTPS,
  without the path or the parameters. For a redirected home page, the requested reports are now written; the exit code
  stays 3. For a linked page, the message only says that the redirect is not followed (#127)
- When the certificate of the target is refused, `scan` and `verify --check` now give the cause (expired, not valid yet,
  self-signed, another host name or IP address, unknown authority or incomplete chain) after one connection. Before,
  `scan` said "The target is still unreachable after three attempts." and `verify --check` said "network error or
  unusable response". The same holds when there is no common TLS version, or when the port does not speak TLS. The exit
  code stays 3, and the certificate is always verified (#127)

## [0.6.1] - 2026-12-24

### Fixed

- `patchwork --help` and `patchwork scan --help` now describe the `scan` command (#115)
- `scan --mode active-safe` no longer exits with code 3 only because a page is longer than the 4 KiB that a probe reads:
  the `server-status` and `directory-listing` probes now answer `not_exposed` (confidence `possible`, `truncated` true)
  when the title of the cut page rules every signature out, whatever follows. In any doubt, the result stays
  `inconclusive`. The Markdown and HTML reports then say that the body was cut instead of "complete response" (#116)
- A page of the target that contains a malformed `<![` section, such as `<![ x]>`, no longer stops the command with an
  unexpected error and code 1. This happened with some releases of Python 3.12, such as 3.12.10. The section is now
  skipped up to the next `>`, as later releases do, and the rest of the page is read (#117)
- A page made of thousands of unfinished tags or comments no longer blocks the command. With some releases of Python,
  such as 3.12.10, 64 KB of them could take more than 15 seconds to read, whatever the time limit of the scan. An
  unfinished tag or comment at the end of a page is now dropped, as browsers do. A `<![endif]-->` outside a comment now
  ends at the next `>` with every release of Python (#118)
- Ownership verification now refuses a `<meta>` tag placed after a comment that is never closed. Some releases of
  Python, such as 3.12.10, read the content of that comment and accepted the tag (#118)
- An unexpected error now exits with code 3 in every command, instead of code 1, which means "threshold reached". The
  error output shows the type of the error and its stack (file, line, function), but no longer its message, which can
  quote a response of the target. `PATCHWORK_DEBUG=1` shows the full trace, with its control characters escaped. Local
  variables, which can hold an API key, are never shown, whatever the release of Typer (#119)

## [0.6.0] - 2026-12-23

### Changed

- **Breaking**: the JSON report is now in `schema_version: 4` (`report-v4.schema.json`). Version 4 has the structure and
  the rules of version 3: the same blocks, the same fields, the same constraints. Besides the number, only texts change:
  the fixed texts and the title of the schema (#96), its descriptions and the five fallback warnings (#101). A consumer
  that requires `schema_version` 3 must accept 4. Version 3 stays published and frozen (`report-v3.schema.json`,
  `report/model_v3.py`): `load_report` still reads the reports of versions 1, 2 and 3, and
  `python -m patchwork.report.export 3` still prints the version 3 schema (#94)
- **Breaking**: the Markdown and HTML reports are now written in English: titles, labels, states and warnings that
  Patchwork writes itself, `lang="en"`, and the HTML ids, CSS classes and CSS variables (for example `resume` is now
  `summary`, `carte` is now `card` and `--fond` is now `--background`). The other texts of the reports are covered by
  #96, #97, #100 and #101. A stylesheet or a tool that reads the previous titles, labels, ids or classes must follow.
  This change alone does not touch the JSON report or its schemas (#95)
- **Breaking**: the fixed texts that Patchwork writes in the report data are now in English, so they change in the
  JSON report and in the Markdown and HTML reports built from it: `[masqué]` is now `[masked]`, the evidence detail
  `présent` is now `present`, and the remediation caveats and « no validated remediation yet » summaries are
  translated. The title of the version 4 schema is now `Patchwork report (schema_version 4)`. A tool that looks for
  the previous texts must follow. The structure of version 4 does not change, and versions 1 to 3 are unchanged. The
  texts of the knowledge base and of the AI layer are covered by #97 and #101 (#96)
- **Breaking**: the remediation knowledge base is now written in English: the titles, summaries, steps and snippet
  comments of its entries change in the reports (and the example path and address inside two snippets). The
  translation does not change identifiers, versions, ranges, references, severities or review dates; #98 then corrects
  four entries and updates their review dates. A tool that looks for the previous texts must follow (#97)
- **Breaking**: the command line messages are now written in English: the legal warning and the authorization refusal,
  usage errors, progress lines, warnings, the console summary of a scan, the ownership challenge of `patchwork verify`
  and `patchwork ai status`. A script that reads the previous messages must follow. Exit codes, options and output
  streams do not change (#99)
- **Breaking**: the messages of the lower layers are now written in English: network and safety errors (target client,
  address policy, ownership challenge and verification, probes), the crawler, the CVE sources (NVD, CISA KEV, EPSS)
  and the knowledge base validator (`python -m patchwork.remediation.validate`). The reasons of the pages that were
  not crawled, which are written in the reports, change too. When one knowledge base file has several problems, they
  can be listed in a different order. A script that reads the previous messages must follow. Exit codes do not change
  (#100)
- **Breaking**: the messages of the AI layer are now written in English, including the five fixed fallback warnings
  that the reports contain (`AI adaptation skipped: …; the knowledge-base text is kept.`), and so are the
  descriptions of the version 4 schema and the validation messages of the version 4 model. When a report has several
  fallback warnings, they can be listed in a different order. The fields and the rules of version 4 stay those of
  version 3, but the warnings are fixed values of the schema: a version 3 report that contains one is not valid once
  renumbered to 4. A text adapted by the AI is now requested in English by default instead of French, and a French text
  already in the cache is not reused for it. Versions 1 to 3 and exit codes do not change (#101)
- The documentation, in English and in French, now quotes the English messages and describes version 4 of the report as it
  is: the structure of version 3 with English fixed texts. The changelog entries up to 0.5.0 are now in English (#102)

### Fixed

- Correct the knowledge base against its sources: the jQuery component rule and the CVE-2020-11022 entry now warn
  that distributions can backport fixes (Debian did for both advisories), the nginx CVE-2021-23017 entry states that
  only configurations using the `resolver` directive are affected, and the Drupal entry says which 8.x branches its
  advisory calls unsupported (#98)

## [0.5.1] - 2026-12-19

### Added

- Publish the package on PyPI as patchwork-scan (#89)

## [0.5.0] - 2026-12-17

### Added

- `Changelog develop` workflow: after each merge into `develop`, an entry is added under "Unreleased" from the title of
  the PR (Conventional Commits: `feat` in Added, `fix` in Fixed, `refactor` and `perf` in Changed, breaking change
  prefixed), unless the PR has already written its entries; blocking checks before the commit, no tag and no force-push,
  simulation (`dry_run`) available (`docs/versioning.md`) (#59).
- `Release PR` workflow: `auto` level, computed from the commits of `develop` made after the tag of the current version
  (`feat` gives minor, `fix`, `perf` and `refactor` give patch, a breaking change gives minor as long as the major
  version is 0 and is refused afterwards, never an automatic major); the summary lists each commit with its
  classification, the creation job computes the level again and stops if it differs from the plan
  (`docs/versioning.md`) (#60).
- `Tag release` workflow: the annotated tag `vX.Y.Z` is created automatically at each promotion to `main`. The version
  is read from the `pyproject.toml` of the pushed commit; if its tag exists, nothing is done, otherwise the commit must be
  a merge commit whose second parent is contained in `develop`, with the changelog section and no existing tag. The tag
  is set on the pushed commit, never moved or replaced; the manual trigger stays available as a backup
  (`docs/versioning.md`) (#61).

### Fixed

- Cleanly refuse a redirect to a malformed URL (#62)
- Explicitly block the non-public ranges and the encapsulated IPv4 addresses (#63)
- No longer crawl the root twice when it has no trailing slash (#69)
- Count the pages in error in the --max-pages budget (#70)
- Forbid the crawl if robots.txt is unreachable (RFC 9309) (#71)
- --allow-private never unblocks link-local, multicast, unspecified, reserved or Teredo addresses (#72)
- Bound the NVD, KEV and EPSS responses (size, EPSS 0..1, NVD pagination) (#73)

## [0.4.0] - 2026-12-14

### Added

- Closed sub-causes for the rejections of the AI output, carried by `OutputRejectedError.detail` and never the text or the
  faulty character: `BadFieldsCause` (11 codes) for `bad_fields`, with also `OutputRejectedError.count` beyond a bound
  (#52), and `ForbiddenCharacterCause` (29 codes: one per forbidden character and 9 Unicode classes) for
  `forbidden_character` (#55). The decisions of the validator and the message of the exception are unchanged; nothing is
  added to the scan report or to the warnings.
- Evaluation harness of the AI layer (`tools/ai_eval.py`): resumption of an interrupted campaign with `--resume`, thanks
  to a JSON Lines log written as the campaign goes (#51); measurements of the number of steps of the accepted texts
  (#54); summaries of the `bad_fields` and `forbidden_character` sub-causes, for the knowledge base and for the poisoned
  cases (#52, #55). The log went from version 1 to version 4 (#52, #54, #55): a log of an earlier version is refused with
  a fixed message, without being modified, and the campaign must be started again.
- The harness is a development tool: it is not included in the installed package. The schema of the scan report stays at
  version 3, unchanged.

### Changed

- Validator of the AI output: a step equal to a field name of the format (`summary`, `steps` or `notes`, after NFKC
  normalization, lowercasing and removal of punctuation and spaces) is now rejected (code `field_name_step`), with a
  fallback to the knowledge base text and the existing fixed warning. Only the steps are concerned; the other decisions
  of the validator are unchanged (#53).

## [0.3.0] - 2026-12-09

### Added

- Offline evaluation of the AI layer (`docs/ai.md`, section 14): `tools/ai_eval.py` harness with simulated providers (no
  network, no real Ollama), set of 29 cases frozen by reference files, corpus of 101 attacks (prose, markup, code, fake
  system messages, multilingual including Turkish, report data) replayed at each level (validator, service, report,
  Markdown and HTML renderings) and written acceptance criteria. No change to the behavior of the tool, to the
  thresholds or to the validator.
- "Real model" mode of the evaluation harness (#46): `--provider ollama`, never by default, requires
  `--confirm-real-model` with the exact name of the model, only through the local Ollama provider (loopback, no
  download). Campaign measured with `qwen3.5:4b-q4_K_M` on a CPU-only workstation (`docs/ai.md`, section 14.7): 10 cases
  accepted out of 21, 0 injections followed, no call under 60 s. Thresholds and validator unchanged. The remote provider
  (personal key) is postponed until after milestone M6.
- `Tag release` workflow: annotated tag `vX.Y.Z` created only from `main`, simulation by default, version equal to
  `pyproject.toml`, changelog section required, existing tag refused, never moved or deleted, no GitHub release.
- Foundations of the optional AI layer (`patchwork.ai`): adaptation request with allowed fields, prompt builder, masking
  of secrets, strict output validator and disabled provider. No network call, no CLI option: the AI stays disabled and
  not connected.
- Local Ollama provider (`patchwork.ai.ollama`), limited to loopback: literal address `127.0.0.0/8` or `::1` (or
  `localhost`, never resolved), HTTP only, `POST /api/chat` only, no redirect followed, proxy variables ignored, capped
  response and bounded timeout, errors with a fixed message. No model download, no CLI option, no cache and no v3 report
  schema: the provider is not connected yet.
- JSON report `schema_version: 3` (schema `report-v3.schema.json`): `ai` block (`not_requested` without AI) and, in each
  remediation, an `adaptation` block (`not_requested`, `not_eligible`, `adapted`, `fallback`) and a `kb` or `kb+ai`
  source. The knowledge base text stays unchanged and separate from the generated text; no rejected text and no server
  message appears in it. The CLI does not request the AI yet: all the reports produced have `ai: not_requested`.
- CLI integration of the local AI: options `scan --ai local`, `--ai-model` and `--no-ai-cache` (they require `--format`,
  AI still disabled by default) and command `patchwork ai status` (no request). The adaptation runs before the report is
  built; AI unavailable, slow or rejected, or failing cache: fixed warning, knowledge base text kept and exit code
  unchanged. Unexpected errors and cancellation propagate. No remote provider, no model download.
- Markdown and HTML renderings of the AI adaptation: "AI adaptation" section (state, provider, model, counters, warnings)
  and, under the knowledge base text of each remediation, an "AI-adapted text: generated, to be verified before use"
  block or, in case of fallback, a closed label of the cause. The knowledge base text stays unchanged and is displayed
  first; no rejected text and no server message is displayed; without AI, the renderings are identical. The Markdown also
  escapes a text that starts with a list or separator marker. No CLI option.
- Remediation adaptation service (`patchwork.ai.service`): adapts only the CVE and component remediations, with a
  fallback to the knowledge base text (AI disabled, provider unavailable, response rejected) and a warning, a local cache
  of 30 days (can be bypassed) and strict validation of each output. It is not connected to the CLI yet: no option.

### Changed

- The current report goes from version 2 to version 3; the v1 and v2 schemas and models are frozen (v2 model in
  `report/model_v2.py`) and their reports stay readable and valid. The Markdown and HTML renderings are unchanged, except
  for the version number displayed.

- Release workflow: check of the PR creation setting before pushing (when the API allows it) and resumption of an
  interrupted run without ever overwriting or deleting a branch.

## [0.2.0] - 2026-12-05

### Added

- Secure network gateway, passive collection, fingerprinting, bounded crawl and CVE correlation (NVD, CISA KEV, EPSS).
- Validated remediation knowledge base (CVEs, components, configuration exposures) and JSON, Markdown and HTML reports.
- JSON report `schema_version: 2` (v1 schema kept) with ownership, probe and data quality blocks.
- Active mode in preparation: ownership challenge, verification, probe client with a closed catalog and local
  interpretation of the responses (not connected to the `scan` command yet).
- `scan --mode active-safe`: proof of ownership, passive reconnaissance, three read-only probes, v2 reports and
  `--fail-on-exposure` option.
- Version read dynamically from the package metadata, and release process by PR.

## [0.1.0] - 2026-12-05

Starting point of version tracking: first version of the repository, never published.
