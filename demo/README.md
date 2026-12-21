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
| `apache-lab` | `httpd:2.4.49-alpine` (`sha256:5ab66b22…`) | <http://127.0.0.1:8081> | Apache 2.4.49 with its CVEs (CVE-2021-41773 and CVE-2021-42013 are in CISA KEV); jQuery 3.4.1 on `/site/`; an exposed `/server-status`, an exposed `/.git/HEAD` and a directory listing |
| `nginx-lab` | `nginx:1.18.0-alpine` (`sha256:93baf2ec…`) | <http://127.0.0.1:8082> | nginx 1.18.0 with its CVEs; an exposed `/.git/HEAD` and a directory listing; no `/server-status` (the probe reports "not exposed") |

`/.git/HEAD` is a synthetic file of one line (`ref: refs/heads/main`), not a repository. jQuery 3.4.1 is the
original file of the jQuery project, unchanged, with its license header.

## Safety measures

- Both ports are published on `127.0.0.1` only. A test (`tests/unit/test_demo_lab.py`) fails if a port is
  published anywhere else.
- The containers run as an unprivileged user, with a read-only file system, all Linux capabilities dropped,
  `no-new-privileges`, and limits on memory and processes. No privileged mode, no host network, no volume.
- Apache keeps the default `<Directory />` block with `Require all denied` and loads no CGI module, so the
  path traversal of CVE-2021-41773 cannot succeed. `demo/targets/apache/lab.conf` only adds `Listen 8081`, the
  `/server-status` page and the listing of the site root. Patchwork never exploits anything: it only compares
  versions and sends a few fixed read-only requests.
- The lab is never published as a package: `demo/` is left out of the source distribution.

## Start

You need Docker with Compose v2. The first start pulls two small base images (about 26 MB compressed) and
builds two images locally (about 115 MB on disk).

```
docker compose -f demo/compose.yaml up -d --build --wait
```

## Scan

Install Patchwork (`pipx install patchwork-scan`, or `uv sync` in this repository), then:

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --check-cve
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve \
  --format html --format markdown --format json --output demo-report
```

- `--allow-private` is needed because `127.0.0.1` is not a public address.
- In `active-safe` mode, a loopback target needs no proof of ownership (`loopback_exempt`): no request is
  sent for it before the three fixed probes (`/.git/HEAD`, `/server-status`, directory listing of `/`).
- `--check-cve` contacts the public NVD, CISA KEV and FIRST EPSS services. Use `apache-lab`
  (`http://127.0.0.1:8081`) for a much longer list of CVEs.

## Check the invariants

```
demo/scripts/check.sh            # lab, apache and nginx
demo/scripts/check.sh lab        # only the containers
```

The script checks what must stay true whatever the public data says: the ports, the absence of CGI module, the
components and versions detected, the exposed probes, a few CVEs that are in the CISA KEV catalog or that have
a remediation in the knowledge base. It never checks a value that changes, like an EPSS score or the number of
CVEs. It needs Bash (Git Bash or WSL on Windows), the `patchwork` command and Python 3.

## Stop and clean up

```
docker compose -f demo/compose.yaml down
docker image rm patchwork-demo/apache-lab:2.4.49 patchwork-demo/nginx-lab:1.18.0
```

## Good to know

- **NVD without an API key** is limited to 5 requests per 30 seconds: Patchwork waits at least 6 seconds
  between two NVD requests. Expect 10 to 30 seconds for a first scan with `--check-cve` and about 10 to
  20 seconds afterwards, because the answers are cached for 24 hours in `~/.patchwork/cache.sqlite3`.
  Starting the tool alone takes a few seconds on Windows. An API key is optional: Patchwork reads it from the
  `NVD_API_KEY` environment variable. It never goes in this folder.
- **The results change.** NVD, CISA KEV and FIRST EPSS evolve every day: new CVEs appear and scores move. Do
  not expect the same numbers as in a screenshot.
- **Windows.** The scripts need LF line endings. With `core.autocrlf=true`, Git converts them to CRLF when it
  checks the files out and `check.sh` fails: clone with `git config --global core.autocrlf input` or work from
  WSL. The configuration files of the lab are normalized to LF when the images are built.
