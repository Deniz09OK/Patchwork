# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v4.*

## Data quality warnings

- **Warning**: CVE correlation was not requested: this report does not assess any known vulnerability and the absence of a result does not mean the absence of a vulnerability.
- **Warning**: Partial active probes: no conclusion for Git repository: /.git/HEAD, Apache status page: /server-status, Directory listing: /. The corresponding exposure is unknown, never "not exposed".
- **Warning**: The probes were halted before the end (rate limiting, repeated errors or duration): the following probes were not run.

## Scan summary

- Target: `https://lab.example/`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 1
- Proof of ownership: verified: the challenge was published on the target
- Active probes: partial: at least one probe has no conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2097152 bytes
- Limit: non-public addresses refused

## Proof of ownership

- Status: verified: the challenge was published on the target
- Method: meta tag patchwork-verify in the head of the home page
- Origin: `https://lab.example`
- Verified on: 2026-12-05T10:00:00Z
- Valid until: 2026-12-06T10:00:00Z
- Challenge identifier: `0123456789ab` (short identifier of the challenge; neither the token nor its full hash is shown in the report)

## Active probes

- State: partial: at least one probe has no conclusion
- Budget: 12 requests at most, retries included
- Data quality: A probe that was not run or has no conclusion is never presented as "not exposed".
- Data quality: Probes halted before the end (rate limiting, repeated errors or duration).
- Data quality: Probes not run: Apache status page: /server-status, Directory listing: /.
- Data quality: Probes in error or interrupted: Git repository: /.git/HEAD, Apache status page: /server-status, Directory listing: /.

### Git repository: /.git/HEAD

- Result: **PROBE INTERRUPTED (no conclusion)**
- Request: `GET /.git/HEAD`
- Response: no response obtained
- Confidence: no conclusion
- Signature: none
- Reason: the probe could not be sent or completed
- Truncated body: no
- Editorial severity: not applicable

### Apache status page: /server-status

- Result: **PROBE NOT RUN (probes halted)**
- Request: `GET /server-status`
- Response: no response obtained
- Confidence: no conclusion
- Signature: none
- Reason: probes halted before this probe (rate limiting, errors or duration)
- Truncated body: no
- Editorial severity: not applicable

### Directory listing: /

- Result: **PROBE NOT RUN**
- Request: `GET /`
- Response: no response obtained
- Confidence: no conclusion
- Signature: none
- Reason: no result recorded for this probe
- Truncated body: no
- Editorial severity: not applicable

## Detected components

### nginx 1.18.0

- Detection confidence: probable
- CVE correlation: CVE correlation not requested
- Evidence:
  - header:server on `https://lab.example/`: `nginx/1.18.0`

**Component remediation (no CVE)**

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
