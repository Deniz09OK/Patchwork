# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v5.*

## Data quality warnings

- **Warning**: Stale NVD data (fetched on 2026-12-02T12:00:00Z): it was used for lack of an available source and is not up to date.
- **Warning**: Components that Patchwork cannot compare with the CVEs: hugo 0.120.0, php (unknown version). The absence of CVEs shown does not apply to them.
- **Warning**: 2 result(s) to be verified manually: confidence is possible or remediation is indirect.
- **Warning**: 1 result(s) without a validated remediation in the knowledge base: none is inferred.
- **Warning**: 2 configuration exposure(s) observed by the active probes: see the dedicated section. An observed exposure does not prove that it was exploited.
- **Warning**: 1 page(s) not explored, or only partly: see the dedicated section.

## What to do first

2 exposures are confirmed: the Git repository (/.git/HEAD) and the directory listing (/). See "Active probes" below.

Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "Detected components" and "Known vulnerabilities (CVE)" below.

| Component | CVEs | Actively exploited (KEV) | Fixed version | CVEs with a remediation |
|---|---|---|---|---|
| nginx 1.18.0 | 1 | 1 | 1.20.1 | 1 of 1 |
| jquery 3.4.1 | 2 | 0 | 3.5.0 | 1 of 2 |
| wordpress 5.8 | 1 | 0 | unknown to Patchwork | 0 of 1 |

## Scan summary

- Target: `https://lab.example/`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 2
- Proof of ownership: verified: the challenge was published on the target
- Active probes: completed: the three probes have a conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 10 page(s) at most, depth 1
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2 MiB
- Limit: private addresses allowed (local lab)

## Data sources

- NVD: STALE data, fetched on 2026-12-02T12:00:00Z
- CISA KEV: fresh data
- FIRST EPSS: fresh data

## Proof of ownership

- Status: verified: the challenge was published on the target
- Method: file /.well-known/patchwork-verify.txt
- Origin: `https://lab.example`
- Verified on: 2026-12-05T10:00:00Z
- Valid until: 2026-12-06T10:00:00Z
- Challenge identifier: `0123456789ab` (short identifier of the challenge; neither the token nor its full hash is shown in the report)

## Active probes

- State: completed: the three probes have a conclusion
- Budget: 12 requests at most, retries included
- Data quality: A probe that was not run or has no conclusion is never presented as "not exposed".

### Git repository: /.git/HEAD

- Result: **EXPOSED**
- Request: `GET /.git/HEAD`
- Response: HTTP 200
- Confidence: confirmed
- Signature: Git HEAD file (branch reference)
- Reason: signature observed directly
- Truncated body: no
- Editorial severity: information: editorial ranking from the remediation knowledge base (entry EXP-GIT-HEAD), it is not a CVSS score

**Remediation specific to this exposure (knowledge base entry)**

- Remediation: Entrée fictive : dépôt Git exposé
- Summary: Entrée fictive de configuration pour la sonde git-head.
- Last review of the entry: 2026-12-01
- Steps:
  1. Correction : retirer le dossier .git.
  2. Vérification : redemander la page.
- References:
  - [https://example.com/advisory](https://example.com/advisory)

```nginx
location ~ /dot-git { deny all; }
```

- Caveats:
  - The snippets are minimal examples inspired by the official documentation, to be adapted to your configuration; test any access restriction without cutting off the service. An observed exposure does not prove that it was exploited.

### Apache status page: /server-status

- Result: **not exposed**
- Request: `GET /server-status`
- Response: HTTP 404
- Confidence: probable
- Signature: none
- Reason: resource not found (404 or 410)
- Truncated body: no
- Editorial severity: not applicable

### Directory listing: /

- Result: **EXPOSED**
- Request: `GET /`
- Response: HTTP 200
- Confidence: confirmed
- Signature: nginx directory listing
- Reason: signature observed directly
- Truncated body: yes (body cut before its end)
- Editorial severity: information: editorial ranking from the remediation knowledge base (entry EXP-DIR-LISTING), it is not a CVSS score

**Remediation specific to this exposure (knowledge base entry)**

- Remediation: Entrée fictive : listing de répertoire
- Summary: Entrée fictive de configuration pour la sonde directory-listing.
- Last review of the entry: 2026-12-01
- Steps:
  1. Correction : désactiver le listing.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The snippets are minimal examples inspired by the official documentation, to be adapted to your configuration; test any access restriction without cutting off the service. An observed exposure does not prove that it was exploited.

## Detected components

### hugo 0.120.0

- Detection confidence: probable
- CVE correlation: no CVE correlation possible (technology that Patchwork does not compare)
- Evidence:
  - header:x-generator on `https://lab.example/`: `[masked] [masked]`

**Not compared with the CVEs**

- Patchwork did not look for the CVEs of this component: technology that Patchwork does not compare. Read the advisories of the project or of the vendor.

### jquery 3.4.1

- Detection confidence: probable
- CVE correlation: CVEs assessed
- Evidence:
  - html:asset-url on `https://lab.example/page`: `https://cdn.example/jquery-3.4.1.min.js`

**Remediation for this component**

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive jQuery liée à CVE-2026-0002.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### nginx 1.18.0

- Detection confidence: probable
- CVE correlation: CVEs assessed
- Evidence:
  - header:server on `https://lab.example/`: `nginx/1.18.0`

**Remediation for this component**

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive nginx liée à CVE-2026-0001.
- Fixed version(s) according to the knowledge base: 1.20.1
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### php (unknown version)

- Detection confidence: possible (to be verified manually)
- CVE correlation: no CVE correlation possible (unknown version)
- Evidence:
  - cookie:name on `https://lab.example/`: `PHPSESSID`

**Not compared with the CVEs**

- Patchwork did not look for the CVEs of this component: unknown version. Read the advisories of the project or of the vendor.

### wordpress 5.8

- Detection confidence: possible (to be verified manually)
- CVE correlation: CVEs assessed
- Evidence:
  - html:asset-path on `https://lab.example/`: `/wp-content/`

**No validated remediation yet** (to be verified manually)

- No validated remediation yet in the knowledge base for wordpress 5.8. No remediation is deduced or invented: consult the advisories of the project or of the vendor.
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.

## Known vulnerabilities (CVE)

NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing here, even if it is already public.

### CVE-2026-0001 on nginx 1.18.0

- Confidence: probable
- CVSS score: 9.8 (CVSS level: critical)
- Priority: 11098
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 0.900
- Entry: [CVE-2026-0001 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0001)
- Description: Description fictive de CVE-2026-0001.

**Remediation that covers this CVE**

- Remediation: Vulnérabilité fictive
- Summary: Entrée fictive de CVE.
- Fixed version(s) according to the knowledge base: 1.20.1
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2026-0002 on jquery 3.4.1

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 575
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.500
- Entry: [CVE-2026-0002 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0002)
- Description: Description fictive de CVE-2026-0002.

**Remediation that covers this CVE**

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive jQuery liée à CVE-2026-0002.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2099-0001 on jquery 3.4.1

- Confidence: probable
- CVSS score: no CVSS score
- Priority: 0
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): no published score
- Entry: [CVE-2099-0001 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2099-0001)
- Description: Description fictive de CVE-2099-0001.

**Indirect remediation: component rule that does not cite this CVE, to be verified** (to be verified manually)

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive jQuery liée à CVE-2026-0002.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - This component rule does not cite CVE-2099-0001: the indicated version fixes the cited advisories (CVE-2026-0002) and does not guarantee that CVE-2099-0001 is fixed.
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2026-0003 on wordpress 5.8

- Confidence: possible (to be verified manually)
- CVSS score: 4.0 (CVSS level: medium)
- Priority: 40
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.010
- Entry: [CVE-2026-0003 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0003)
- Description: Description fictive de CVE-2026-0003.

**No validated remediation yet** (to be verified manually)

- No validated remediation yet in the knowledge base for CVE-2026-0003 on wordpress 5.8. No remediation is deduced or invented: consult the advisories of the project or of the vendor.
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.

## Components not assessed

- hugo 0.120.0: technology that Patchwork does not compare
- php: unknown version

## Pages not explored, or only partly

- `https://lab.example/redir`: La redirection vers une autre origine est interdite.

## Limits of this report

- The CVEs come from NVD, which links some of them to a product weeks or months after their publication: the most recent ones can be missing.
- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- The active probes are a closed catalog of three GET requests without parameters, sent only after a proof of ownership; they do not exploit any vulnerability.
- An observed exposure does not prove that it was exploited; a probe without a conclusion does not prove the absence of an exposure.
- The editorial severity of an exposure comes from the validated remediation knowledge base; it is not a CVSS score and it has no numeric priority.
