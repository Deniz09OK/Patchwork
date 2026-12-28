# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v4.*

## Data quality warnings

- **Warning**: CVE correlation was not requested: this report does not assess any known vulnerability and the absence of a result does not mean the absence of a vulnerability.

## Scan summary

- Target: `http://127.0.0.1:8080/`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 1
- Proof of ownership: proof waived: loopback target, no verification request
- Active probes: completed: the three probes have a conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2097152 bytes
- Limit: private addresses allowed (local lab)

## Proof of ownership

- Status: proof waived: loopback target, no verification request
- Method: loopback exemption (no challenge)
- Origin: `http://127.0.0.1:8080`
- Verified on: 2026-12-05T10:00:00Z
- Valid until: 2026-12-06T10:00:00Z

## Active probes

- State: completed: the three probes have a conclusion
- Budget: 12 requests at most, retries included
- Data quality: A probe that was not run or has no conclusion is never presented as "not exposed".

### Git repository: /.git/HEAD

- Result: **not exposed**
- Request: `GET /.git/HEAD`
- Response: HTTP 403
- Confidence: probable
- Signature: none
- Reason: access refused by the server (401 or 403)
- Truncated body: no
- Editorial severity: not applicable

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

- Result: **not exposed**
- Request: `GET /`
- Response: HTTP 200
- Confidence: possible (to be verified manually)
- Signature: none
- Reason: complete response without the expected signature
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
