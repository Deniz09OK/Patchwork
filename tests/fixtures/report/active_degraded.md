# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v5.*

## Data quality warnings

- **Warning**: CISA KEV unavailable: active exploitation could not be verified.
- **Warning**: FIRST EPSS unavailable: the exploitation probabilities are unknown.
- **Warning**: Components not assessed for lack of NVD data: wordpress 5.8. The absence of CVEs shown does not apply to them.
- **Warning**: 1 result(s) with an incomplete priority: KEV or EPSS was missing, the value is a lower bound.
- **Warning**: Partial active probes: no conclusion for Git repository: /.git/HEAD, Apache status page: /server-status, Directory listing: /. The corresponding exposure is unknown, never "not exposed".
- **Warning**: Probe request budget exhausted: some probes were not run.
- **Warning**: The results are partial.
- **Warning**: 1 page(s) not explored, or only partly: see the dedicated section.

## What to do first

Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "Detected components" and "Known vulnerabilities (CVE)" below.

| Component | CVEs | Actively exploited (KEV) | Fixed version | CVEs with a remediation |
|---|---|---|---|---|
| nginx 1.18.0 | 1 | unknown (CISA KEV source unavailable) | 1.20.1 | 1 of 1 |

## Scan summary

- Target: `http://127.0.0.1:8080`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 1
- Proof of ownership: verified: the challenge was published on the target
- Active probes: partial: at least one probe has no conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2 MiB
- Limit: private addresses allowed (local lab)

## Data sources

- NVD: fresh data
- CISA KEV: UNAVAILABLE
- FIRST EPSS: UNAVAILABLE

## Proof of ownership

- Status: verified: the challenge was published on the target
- Method: file /.well-known/patchwork-verify.txt
- Origin: `http://127.0.0.1:8080`
- Verified on: 2026-12-05T10:00:00Z
- Valid until: 2026-12-06T10:00:00Z
- Challenge identifier: `0123456789ab` (short identifier of the challenge; neither the token nor its full hash is shown in the report)

## Active probes

- State: partial: at least one probe has no conclusion
- Budget: 12 requests at most, retries included
- Data quality: A probe that was not run or has no conclusion is never presented as "not exposed".
- Data quality: Request budget exhausted: the following probes were not run.
- Data quality: Probes not run: Directory listing: /.
- Data quality: Probes in error or interrupted: Apache status page: /server-status, Directory listing: /.
- Data quality: Inconclusive probes: Git repository: /.git/HEAD.

### Git repository: /.git/HEAD

- Result: **inconclusive**
- Request: `GET /.git/HEAD`
- Response: HTTP 302
- Confidence: no conclusion
- Signature: none
- Reason: redirect not followed: the final response was not observed
- Truncated body: no
- Editorial severity: not applicable

### Apache status page: /server-status

- Result: **SERVER ERROR (no conclusion)**
- Request: `GET /server-status`
- Response: HTTP 500
- Confidence: no conclusion
- Signature: none
- Reason: server error (5xx)
- Truncated body: no
- Editorial severity: not applicable

### Directory listing: /

- Result: **PROBE NOT RUN (request budget exhausted)**
- Request: `GET /`
- Response: no response obtained
- Confidence: no conclusion
- Signature: none
- Reason: request budget exhausted before this probe
- Truncated body: no
- Editorial severity: not applicable

## Detected components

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

### wordpress 5.8

- Detection confidence: possible (to be verified manually)
- CVE correlation: CVEs not assessed (NVD unavailable)
- Evidence:
  - html:asset-path on `https://lab.example/`: `/wp-content/`

**CVEs not checked**

- NVD gave no usable data for this component. Scan the site again later.

## Known vulnerabilities (CVE)

NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing here, even if it is already public.

### CVE-2026-0001 on nginx 1.18.0

- Confidence: probable
- CVSS score: 9.8 (CVSS level: critical)
- Priority: 98 (incomplete: FIRST EPSS and CISA KEV missing)
- Active exploitation (KEV): unknown (CISA KEV source unavailable)
- Exploitation probability (EPSS): unknown (FIRST EPSS source unavailable)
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

## Components not assessed

- wordpress 5.8: NVD data missing or incomplete

## Pages not explored, or only partly

The results are partial.

- `http://127.0.0.1:8080/b`: ReadError : `https://x.example/y` réinitialisée (partial results)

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
