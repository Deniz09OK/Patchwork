# Patchwork demo lab

English | [Français](README.fr.md)

> **WARNING: these images are outdated and vulnerable on purpose.** They exist only so that Patchwork
> has something to find. Run them on your own machine and nowhere else: the ports are published on
> `127.0.0.1` only, never change that. Never run this lab on a server, on a shared network or on a
> machine that can be reached from outside. Never scan anything other than the two local addresses
> below with the commands of this page.

A local lab to try Patchwork and to record its demo: two small web servers, outdated and misconfigured
on purpose, that give a readable report.

## What is in the lab

| Service | Base image (pinned by the digest of its multi-architecture index) | Address | What Patchwork finds |
|---|---|---|---|
| `nginx-lab` | `nginx:1.18.0-alpine` (`sha256:93baf2ec…`) | <http://127.0.0.1:8082> | nginx 1.18.0 and jQuery 3.4.1 (on `/site/`) with their CVEs; an exposed `/.git/HEAD` and a directory listing; no `/server-status` (the probe reports "not exposed"). The shortest report: the one of the demo |
| `apache-lab` | `httpd:2.4.49-alpine` (`sha256:5ab66b22…`) | <http://127.0.0.1:8081> | Apache 2.4.49 and jQuery 3.4.1 (on `/site/`) with dozens of CVEs, several of them in CISA KEV (CVE-2021-41773 and CVE-2021-42013 among them); an exposed `/server-status`, an exposed `/.git/HEAD` and a directory listing |

Both targets serve the same page and the same jQuery file (`demo/targets/shared/site/`). `/.git/HEAD` is a
synthetic file of one line (`ref: refs/heads/main`), not a repository. jQuery 3.4.1 is the original file of the
jQuery project, unchanged, with its license header.

## Safety measures

- Both ports are published on `127.0.0.1` only. A test (`tests/unit/test_demo_lab.py`) fails if a port is
  published anywhere else.
- The containers run as an unprivileged user, with a read-only file system, all Linux capabilities dropped,
  `no-new-privileges`, and limits on memory and processes. No privileged mode, no host network, no volume.
- Apache keeps the default `<Directory />` block with `Require all denied` and loads no CGI module, so the
  path traversal of CVE-2021-41773 cannot succeed. `demo/targets/apache/lab.conf` only adds `Listen 8081`, the
  `/server-status` page and the listing of the site root. Patchwork never exploits anything: it only compares
  versions and sends a few fixed read-only requests.
- The recorder of the demo (see below) follows the same rules and publishes no port. It has one volume, for its own
  NVD cache: nothing of your machine is mounted in it, neither `~/.patchwork` nor an API key.
- The lab is never published as a package: `demo/` is left out of the source distribution.

## Start

You need Docker with Compose v2. The first start pulls two small base images (about 26 MB compressed) and
builds two images locally (about 115 MB on disk).

```
docker compose -f demo/compose.yaml up -d --build --wait
```

## Scan

Install Patchwork with `pipx install patchwork-scan`, or run `uv sync` in this repository. After `uv sync`, the
command is `uv run patchwork` instead of `patchwork`. Then:

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --check-cve
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve --format html --format markdown --format json --output demo-report
```

- `--allow-private` is needed because `127.0.0.1` is not a public address.
- In `active-safe` mode, a loopback target needs no proof of ownership (`loopback_exempt`): no request is
  sent for it before the three fixed probes (`/.git/HEAD`, `/server-status`, directory listing of `/`).
- `--check-cve` contacts the public NVD, CISA KEV and FIRST EPSS services. Use `apache-lab`
  (`http://127.0.0.1:8081`) for a much longer list of CVEs.

## Always verify: a match is by version

Patchwork reads versions (a `Server` header, the name of a script file) and compares them with public data. A
CVE in the report is a candidate to verify, never a proof that the server can be attacked. The lab shows it
twice:

- **CVE-2023-44487** (HTTP/2 Rapid Reset) is reported for nginx 1.18.0, but this lab does not enable HTTP/2
  (`listen 8082;` has no `http2`): the attack cannot happen here.
- **CVE-2021-41773** (path traversal) is reported for Apache 2.4.49, and it really is in CISA KEV, but this lab
  cannot be attacked that way: the configuration denies access to `/` and no CGI module is loaded, so the
  request gets a 403.

The report tells you so. Every CVE has a confidence level. For a match by version it is `probable`, the
highest level such a match can reach (it is never `confirmed`). `possible` marks a technology detected through
a weak sign, or a CVE that NVD limits to an operating system or gives without a version: it comes with a note
to verify it manually. The limits section at the end of the report adds that a match by version does not prove
exploitability, and that a distribution may have backported the fix without changing the version number, which
Patchwork cannot see. Check each finding before acting on it.

## Check the invariants

The first command checks the containers, then scans both targets. The second one only checks the containers.

```
demo/scripts/check.sh
demo/scripts/check.sh lab
```

The script checks what must stay true whatever the public data says: the ports, the absence of CGI module, the
components and versions detected, the exposed probes, a few CVEs that are in the CISA KEV catalog or that have
a remediation in the knowledge base. It never checks a value that changes, like an EPSS score or the number of
CVEs. It needs Bash (Git Bash or WSL on Windows), the `patchwork` command and Python 3.

## Record the demo

The first command makes the usual recording. The second one does the same from an empty NVD cache.

```
demo/scripts/record.sh
demo/scripts/record.sh --cold
```

The script records one real scan of `nginx-lab` with [VHS](https://github.com/charmbracelet/vhs), in a container
that has Patchwork installed from this repository (dependencies locked by `uv.lock`). Nothing is simulated or
edited: `demo/recorder/demo.tape` types the command, and the output is the one of the tool.

- **You need** Docker with Compose v2 and Bash (Git Bash or WSL on Windows), nothing else: neither VHS nor
  Patchwork on your machine. The first build takes about 6 minutes and uses 2.3 GB of disk space.
- **It writes** `demo.gif`, `demo.png` (the last screen) and `report/` (HTML, Markdown and JSON) to
  `demo-recording/<date>/`, a folder that Git ignores.
- **The cache is filled first, off camera.** NVD without an API key is slow, so the script runs the same scan once
  before the recording: the scan that you see in the GIF reads the NVD answers from the cache. Your own first scan is
  slower than the GIF: see [Good to know](#good-to-know).
- **It checks** the exit code, the files, the size of the GIF (2 MB at most), the two versions detected, the two
  probes exposed out of three, and that no personal path or name is shown. It never checks a number of CVEs or an
  EPSS score.
- **It cleans up** the containers, even after a failure. A lab that was already running is left running. The image
  and the cache are kept for the next time; the next section removes them.
- **Tried on** Windows, with Git Bash and with WSL 2, each time with Docker Desktop. It has not been tried on a native
  Linux. With WSL, enable your distribution in Docker Desktop: Settings > Resources > WSL integration.

## Stop and clean up

```
docker compose -f demo/compose.yaml down
docker image rm patchwork-demo/apache-lab:2.4.49 patchwork-demo/nginx-lab:1.18.0
```

If you recorded the demo, also remove the cache and the image of the recorder:

```
docker volume rm patchwork-demo_recorder-cache
docker image rm patchwork-demo/recorder:local
```

Docker also keeps a build cache. This command removes the part that no image uses any more, for all your projects and
not only for this lab:

```
docker builder prune
```

## Good to know

- **NVD without an API key** is limited to 5 requests per 30 seconds: Patchwork waits at least 6 seconds
  between two NVD requests. A first scan with `--check-cve` therefore takes about 20 seconds. The next ones take
  5 to 10 seconds, because the answers are cached for 24 hours in `~/.patchwork/cache.sqlite3`. Starting the tool
  alone takes a few seconds on Windows. An API key is optional: Patchwork reads `NVD_API_KEY` from the
  environment or from its settings file. It never goes in this folder.
- **The results change.** NVD, CISA KEV and FIRST EPSS evolve every day: new CVEs appear and scores move. Do
  not expect the same numbers as in a screenshot.
- **Windows.** `demo/.gitattributes` forces LF line endings for the files of the lab, so a plain clone works
  with the default settings of Git for Windows (`core.autocrlf=true`): `check.sh` runs in Git Bash or in WSL.
  The configuration files are also normalized to LF when the images are built.
