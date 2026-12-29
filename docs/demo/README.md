# The recorded demo and its sample report

English | [Français](README.fr.md)

One real scan by Patchwork **0.7.1**, recorded on **2026-12-29**. All the files come from the same recording, and none
of them has been edited.

![Patchwork scans the local demo lab and writes its reports](demo.gif)

| File | What it shows |
|---|---|
| [`demo.gif`](demo.gif) | The whole recording, about 22 seconds |
| [`demo.png`](demo.png) | The last screen |
| [`report/patchwork-report.html`](report/patchwork-report.html) | The HTML report (download it to open it in a browser) |
| [`report/patchwork-report.md`](report/patchwork-report.md) | The Markdown report |
| [`report/patchwork-report.json`](report/patchwork-report.json) | The JSON report, in `schema_version` 4 |

The exact command:

```
patchwork scan http://127.0.0.1:8082 --i-am-authorized --allow-private --mode active-safe --check-cve --format html --format markdown --format json --output report
```

## Before you read it

- **Start with "What to do first"**, at the top of the HTML and Markdown reports: it names the two exposures of the
  lab, then says which component to update first.
- **The target is a local lab, vulnerable on purpose**: `nginx-lab`, an outdated nginx that only answers on
  `127.0.0.1`. It is not a real site. Only scan systems that you own or for which you have explicit written
  authorization.
- **The NVD cache was filled off camera.** The same scan ran once before the recording, so the one in the GIF is
  faster than a first scan.
- **The results change.** CVEs, CISA KEV entries and EPSS scores evolve every day: the same command gives other results
  later.
- **A CVE found by version is to be verified**, it is never a proof. For example, CVE-2023-44487 (HTTP/2 Rapid Reset)
  comes first in this report because of the version of nginx, but HTTP/2 is not enabled in the lab: the attack cannot
  happen there.

## Record it again

One script does everything: see [Record the demo](../../demo/README.md#record-the-demo).
