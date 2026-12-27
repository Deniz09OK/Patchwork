# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v4.*

## Data quality warnings

- **Warning**: CVE correlation was not requested: this report does not assess any known vulnerability and the absence of a result does not mean the absence of a vulnerability.

## Scan summary

- Target: `https://lab.example/`
- Mode: passive (ordinary GET and HEAD requests)
- Pages explored: 1
- Proof of ownership: not requested (passive mode)
- Active probes: not requested (passive mode): no conclusion is drawn from their absence
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2097152 bytes
- Limit: non-public addresses refused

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
