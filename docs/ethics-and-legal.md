# Ethics, authorization and security safeguards

English | [Français](fr/ethics-and-legal.md)

Patchwork sends network traffic to systems that belong to someone. This document defines how the tool makes sure that
this traffic is wanted, and how it limits the damage when something goes wrong.

> This is an engineering document, not legal advice. Laws on unauthorized access to computer systems vary from country
> to country (in France, for example, articles 323-1 and following of the Penal Code). When in doubt, obtain written
> authorization from the owner of the system before scanning.

## 1. Principles

1. **Authorization first.** Only scan systems that you own or for which you have explicit written authorization.
2. **Minimal impact.** Prefer passive observation. Every request must be justified by a result that it can produce.
3. **Fail closed.** If the tool cannot establish that a scan is authorized, it does not scan.
4. **Be identifiable.** The scanner announces itself; it never hides or forges its identity.
5. **Protect the results.** The results describe real weaknesses. They stay on the user's machine by default.

## 2. Authorization model

### 2.1 Passive mode (default)

Before any request, the CLI requires an explicit declaration from the user:

```
patchwork scan https://lab.example --i-am-authorized
```

Without `--i-am-authorized`, the command prints the legal warning and ends with an error. The flag cannot be set from a
configuration file or an environment variable: it is therefore always a conscious action, on every run.

### 2.2 Active-safe mode (opt-in)

Active mode additionally requires a **proof of control** of the target, by one of these methods:

| Method | How |
|---|---|
| File | Serve `https://<host>/.well-known/patchwork-verify.txt` containing the token shown by `patchwork verify https://<host>`. |
| Meta tag | Add `<meta name="patchwork-verify" content="<token>">` to the home page. |
| DNS TXT | Not supported (may be considered later). |

The token is random, bound to the host and valid for a limited time. The tool refuses the active probes if the
verification fails or has expired.

**Local challenge (`patchwork verify <url>`).** The command creates a challenge with no network request and no DNS
resolution:

- the argument is reduced to its **origin** (scheme, host, port): path, query, fragment and credentials are refused; the
  host is normalized deterministically (lowercase, IDN as ASCII, canonical IP, explicit port) and ambiguous IP address
  notations (`127.1`, `0x7f000001`) are refused;
- the token is `secrets.token_urlsafe(32)`; it is **shown only once** and is **never written in clear**:
  `~/.patchwork/challenges.json` only contains its SHA-256, the normalized origin and the dates;
- a single valid challenge per origin (a new run replaces the old one); it expires after **24 hours**;
- the file is written atomically (temporary file then replacement). Restrictive permissions (`0600` for the file, `0700`
  for the folder, whichever command creates it) are applied **on POSIX only**; on Windows they are not guaranteed (the
  command says so), which is acceptable since the file never contains the token;
- a missing file is an empty state; a corrupted file is set aside (`challenges.json.corrupt`); a malformed or
  inconsistent entry (extended expiry, creation in the future, invalid hash or origin) is ignored.

The state file is not a security boundary: it grants nothing by itself. A proof requires the token to be published **on
the target**, which a forged local file cannot do.

**Remote verification (`patchwork verify <url> --check --i-am-authorized`).** Only this step issues an
`OwnershipProof`; it is redone at every use (no "verified" state is kept).

- `--i-am-authorized` is required: without it, no request is sent (code 2). `--allow-private` is never inferred: a
  private target without it is refused;
- **at most two requests**, with no retry: the file `/.well-known/patchwork-verify.txt` (1 KiB at most, containing only
  the token, with spaces and line endings tolerated around it), then, only if needed, the page `/` (64 KiB at most); the
  file takes priority;
- the tag `<meta name="patchwork-verify" content="…">` is only accepted in the `<head>`, once, with the exact content; a
  tag in a comment, a script, a `<noscript>`, a `<template>`, the page body or duplicated is refused;
- the `<head>` must be written in the page, before any content. It ends as in a browser: at its end tag, at the first
  element that it cannot hold, or at the first text. The page must also be one that a browser shows: a response of
  another type than `text/html`, or sent as a file to download (`Content-Disposition`), is refused. A `<head>` that can
  be read in two ways proves nothing. Some real pages have one: the message then advises to publish the file;
- HTTPS is mandatory for a public host; HTTP is only tolerated for loopback and for the private targets allowed with
  `--allow-private`;
- the host is resolved **only once**; the validated addresses are pinned for the requests and kept in the proof, so that
  the future probes only connect to them (no new resolution, hence no DNS rebinding);
- no redirect is followed; a redirect to another origin is refused and its destination is never contacted;
- only **loopback** is exempt from the proof: the proof then carries the method `loopback_exempt`, with no challenge and
  no request. A private address that is not loopback is never exempt;
- the comparison is made on the SHA-256 hash in constant time; the token is neither logged nor included in an error
  message;
- fail closed: at the slightest doubt (response too large, truncated or with a compression that is not read, redirect,
  challenge missing, expired or expired during the verification), no proof is issued. DNS TXT is not supported.

**Probe client (`ActiveProbeClient`).** It exists only for a valid proof and only makes three possible requests, chosen
by identifier (never by URL or path):

| Identifier | Request |
|---|---|
| `git-head` | `GET /.git/HEAD` |
| `server-status` | `GET /server-status` |
| `directory-listing` | `GET /` |

- GET only, with no query string and no redirect followed (the destination is never contacted);
- proof refused if it was not issued by the verification (subclass, imitated object, replaced authority) or if it has
  expired, including between two probes; a proof is only valid for its origin;
- only the addresses pinned by the proof are used, with no new DNS resolution; non-public addresses still require
  `--allow-private`: the loopback exemption of the verification does not extend to the probes; HTTPS is mandatory for a
  public host;
- body read in memory and cut at **4 KiB**, never written to disk;
- **at most 12 requests** for all the probes, retries included, with the rate and the duration of the scan; after
  repeated 429/503 (three responses), repeated connection errors, or an exhausted budget or duration, any following
  probe is refused.

**Use by `scan --mode active-safe`.** The proof of ownership is verified at every active scan, before reconnaissance and
any probe; without it, the command exits with code 2 with no request other than those of the verification (two at most,
none for loopback). Reconnaissance and probes only connect to the addresses pinned by the proof. The passive scan
(default) never creates the probe client. The probes stop at the first rate limit, series of errors, expiry of the proof
or exceeded duration.

**Interpretation of the probes (`exposure/interpret`).** It is local: no request, no widening of the catalog. An
exposure is only `exposed` (confidence `confirmed`) if a **structural** signature is directly observed; a 200 status, a
word in the visible text or a documentation page is never enough.

| Probe | Signature kept |
|---|---|
| `git-head` | first line `ref: refs/<components>` (valid components, without `..`), or a full object identifier (40 or 64 hexadecimal characters); the whole file must fit on this line |
| `server-status` | `<title>` "Apache Status" **and** `<h1>` "Apache Server Status for <host> [(via <ip>)]" |
| `directory-listing` | nginx: title and h1 "Index of /" and a `../` link in a `<pre>`; Apache: title and h1 "Index of /", and one of these: the sort link `?C=N;O=D`; a `<ul>` where the text of each link is its own address (Apache as installed); a `<pre>`, or a `<table>` (`HTMLTable`), with the titles "Name Last modified Size Description", icons and links (`SuppressColumnSorting`); Python: title and h1 "Directory listing for /" and a `<ul>`; IIS: title identical to the h1 "host - /", links and `<dir>` or date/time lines in a `<pre>` |

- 401/403 and 404/410: `not_exposed`; redirect (not followed), unexpected status, body truncated before a reliable
  conclusion, binary content, undecodable content or unsupported character set: `inconclusive`; 5xx or probe not
  completed: `error`;
- one redirect has a conclusion: if `/` redirects to another path of the same origin, `directory-listing` is
  `not_exposed`, with the confidence `possible`, because the site answers something else than a listing at this address.
  This redirect is not followed either;
- a page cut at 4 KiB (`server-status` and `directory-listing`) is `not_exposed`, with the confidence `possible`, only
  if the part that was read rules every signature of the probe out, whatever follows: its first `<title>` is complete
  and is not one that a signature requires, or `<body>` is open with no complete title before it. In any other case
  (title missing or cut, title of a listing without the rest of its signature, comment, script, SVG or attribute quote
  still open at the cut), it stays `inconclusive`;
- tags inside a comment, a script, a `<textarea>`, a `<template>`, a `<noscript>` or an SVG, and a title located after
  the `<body>`, are ignored;
- a result only contains the fixed path, the status, the name of the signature, a reason code and the truncation
  indicator: never an excerpt of the body, a branch name, a host or a listed file name;
- known limitation: a listing from another server is not recognized, nor an Apache listing without sort links if its
  icons or one of its columns are missing (a false negative is accepted rather than a false positive).

### 2.3 Local test targets

Loopback and private addresses are blocked by default. Scanning a local lab target (Docker container, VM) requires
`--allow-private`. The proof of ownership is lifted only for loopback targets, since the user controls the machine.

## 3. Technical safeguards

They are implemented in a single `safety` module, through which every network call must go. They are covered by tests
and cannot be disabled by configuration.

- Strict ceilings on rate, concurrency, depth, duration and response size (see
  [`scope.md`](scope.md#5-strict-limits-enforced-in-the-code-never-configurable-above-the-ceiling)).
- Same-origin enforcement: requests to a host other than the declared target are rejected.
- Non-public addresses blocked by default, unless `--allow-private` is enabled. Even then, link-local, multicast, the
  unspecified address, the reserved range `240.0.0.0/4`, Teredo, translated IPv4, local-use NAT64 and the metadata
  addresses of the clouds remain always refused. The connection stays bound to the validated IP addresses, with no
  uncontrolled DNS resolution, while keeping the original name for `Host`, the SNI and the TLS certificate. Each
  redirect is revalidated and cannot change origin (see
  [`scope.md`](scope.md#5-strict-limits-enforced-in-the-code-never-configurable-above-the-ceiling)).
- Only the `GET` and `HEAD` methods are allowed. No request body is sent to the target in the MVP.
- Fixed, documented list of paths for the active-safe probes. No wordlist.
- Identifiable `User-Agent`.
- Automatic backoff and stop on 429/503 or repeated connection errors.

`Ctrl+C` stops the scan: the requests in progress are abandoned and no report is written. One line says that Patchwork
was interrupted, and the exit code is 130. A test sends a real `Ctrl+C` to the command, on Linux.

## 4. Handling of scan results

- Reports are written locally to a path chosen by the user. Patchwork never sends a report.
- The tool has **no telemetry** and contacts no server of the author.
- The keys (NVD and online AI) are read from the environment or from the settings file `~/.patchwork/.env`. They are
  never written to reports, logs or the cache, and a key is only sent to its own service.
- The AI is off by default. An AI of this computer sends nothing outside. An online AI needs the option `--ai online`
  and a written agreement in the settings: it then receives the name and the version of each component and the text of
  its fix, never the address of the site, its pages or the report (see the
  [guide](ai-setup.md#what-leaves-your-computer)).
- Logs avoid response bodies and cookie values. Reconnaissance observations never keep cookie values, only their names
  and security attributes. The evidence in reports shows header names and sanitized values: an address loses its
  credentials, its parameters and its fragment, but **keeps its path**, which is needed to find the page again. Outside
  the addresses, a run of 32 characters or more (letters, digits, `_`, `-`, `+` and `=`) is masked.
- **Read a report again before you share it.** Patchwork does not search for secrets: it cannot mask a short one, nor
  one written in the path of an address.
- The cache of the CVE sources (`~/.patchwork/cache.sqlite3`) can only be read by the user, on Linux and macOS: its
  rights are set to `0600` at each use. A folder that an older version created keeps its own rights.
- During a scan, the cookies of the target stay in memory and are sent back to it, as a browser does, except a cookie
  whose name or value is not in ASCII; their values are never written to a report, a log or the cache.
- If the target exposes a secret, for example an API key in a public JavaScript file, Patchwork does not say so. A
  report only quotes what identifies a technology, such as a header, the `generator` tag or the address of a script.

## 5. Intended and prohibited use

**Intended:** audit of one's own sites, authorized pentests and bug bounty programs within their rules, labs and CTFs,
teaching.

**Prohibited:** scanning third-party systems without authorization, using the tool to prepare attacks, removing or
bypassing the safeguards of this document to scan at large scale.

Forks that remove the safeguards are not Patchwork and must not use its name.

## 6. Responsible disclosure when using Patchwork

If a scan reveals a vulnerability on a system that does not belong to you (for example during a bug bounty), follow the
rules of the program, report it privately to the owner and do not publish details before it is fixed. To report a
vulnerability **in Patchwork itself**, see [`SECURITY.md`](../SECURITY.md).

## 7. Open questions

- Whether to ship an allow list of known deliberately vulnerable targets (Juice Shop, hosted DVWA demos) that skip the
  verification.
