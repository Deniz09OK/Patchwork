# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v5.*

## Data quality warnings

- **Warning**: 6 result(s) to be verified manually: confidence is possible or remediation is indirect.
- **Warning**: 3 result(s) without a validated remediation in the knowledge base: none is inferred.

## What to do first

Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "Detected components" and "Known vulnerabilities (CVE)" below.

| Component | CVEs | Actively exploited (KEV) | Fixed version | CVEs with a remediation |
|---|---|---|---|---|
| apache 2.4.38 | 8 | 1 | 2.4.60 | 6 of 8 |
| php 7.2.10 | 3 | 0 | unknown to Patchwork | 0 of 3 |
| apache 2.4.39 | 1 | 0 | 2.4.60 | 1 of 1 |

## Scan summary

- Target: `https://lab.example/`
- Mode: passive (ordinary GET and HEAD requests)
- Pages explored: 1
- Proof of ownership: not requested (passive mode)
- Active probes: not requested (passive mode): no conclusion is drawn from their absence
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2 MiB
- Limit: non-public addresses refused

## Data sources

- NVD: fresh data
- CISA KEV: fresh data
- FIRST EPSS: fresh data

## AI explanations

- State: partial: at least one explanation is missing
- Provider: `ollama`
- Model: `llama3.2:3b`
- Remediations: 11 CVE(s) and component(s) to explain: 8 explained by the AI, 3 without an explanation; 4 not sent to it (no validated remediation or configuration exposure)
- **Warning**: AI explanation skipped: the model response was rejected by the checks; the knowledge-base text is kept.
- The AI only explains the problem, just before the steps of each remediation concerned. The steps always come from the remediation knowledge base, the only source of truth.

## Detected components

### apache 2.4.38

- Detection confidence: probable
- CVE correlation: CVEs assessed

**Remediation for this component**

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **In simple words (written by an AI, to be verified)**: Explication fictive du défaut.
  *The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the steps.*
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### apache 2.4.39

- Detection confidence: probable
- CVE correlation: CVEs assessed

**Remediation for this component**

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **In simple words (written by an AI, to be verified)**: Explication fictive du défaut.
  *The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the steps.*
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### php 7.2.10

- Detection confidence: probable
- CVE correlation: CVEs assessed

**No validated remediation yet**

- No validated remediation yet in the knowledge base for php 7.2.10. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

## Known vulnerabilities (CVE)

NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing here, even if it is already public.

### 3 CVEs on apache 2.4.38 with the same remediation

- Confidence: probable

**Remediation that covers these CVEs**

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **In simple words (written by an AI, to be verified)**: Explication fictive du défaut.
  *The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the steps.*
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

CVEs, the most urgent first:

- [CVE-2026-1002](https://nvd.nist.gov/vuln/detail/CVE-2026-1002) (**actively exploited**)
  - CVSS score: 9.8 (CVSS level: high); EPSS: 0.100; KEV: yes, actively exploited (CISA KEV catalog); priority: 10900
  - Description: Description fictive de CVE-2026-1002.
- [CVE-2026-1001](https://nvd.nist.gov/vuln/detail/CVE-2026-1001)
  - CVSS score: 7.5 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 700
  - Description: \<b\>x\</b\> \</li\>\</ul\>\<h2\>Title\</h2\> \[a\](javascript:alert(1)) \[CVE-2026-1001\] \| a \| b \| \|---\|---\| \| c \| d \| \# Title - \[CVE-2026-9999\](`https://evil.example/)` \#\#\# Card 1. one
- [CVE-2026-1003](https://nvd.nist.gov/vuln/detail/CVE-2026-1003)
  - no CVSS score; EPSS: 0.100; KEV: not listed; priority: 0
  - Description: Description fictive de CVE-2026-1003.

### 2 CVEs on php 7.2.10 without a validated remediation

- Confidence: probable

**No validated remediation yet**

- No validated remediation yet in the knowledge base for these CVEs on php 7.2.10. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

CVEs, the most urgent first:

- [CVE-2026-2002](https://nvd.nist.gov/vuln/detail/CVE-2026-2002)
  - CVSS score: 8.1 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 800
  - Description: Description fictive de CVE-2026-2002.
- [CVE-2026-2001](https://nvd.nist.gov/vuln/detail/CVE-2026-2001)
  - CVSS score: 5.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 500
  - Description: \<b\>x\</b\> \</li\>\</ul\>\<h2\>Title\</h2\> \[a\](javascript:alert(1)) \[CVE-2026-1001\] \| a \| b \| \|---\|---\| \| c \| d \| \# Title - \[CVE-2026-9999\](`https://evil.example/)` \#\#\# Card 1. one

### CVE-2026-1001 on apache 2.4.39

- Confidence: probable

**Remediation that covers this CVE**

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **In simple words (written by an AI, to be verified)**: Explication fictive du défaut.
  *The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the steps.*
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

CVE:

- [CVE-2026-1001](https://nvd.nist.gov/vuln/detail/CVE-2026-1001)
  - CVSS score: 7.5 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 700
  - Description: \<b\>x\</b\> \</li\>\</ul\>\<h2\>Title\</h2\> \[a\](javascript:alert(1)) \[CVE-2026-1001\] \| a \| b \| \|---\|---\| \| c \| d \| \# Title - \[CVE-2026-9999\](`https://evil.example/)` \#\#\# Card 1. one

### 2 CVEs on apache 2.4.38 with the same remediation

- Confidence: probable

**Indirect remediation: component rule that does not cite these CVEs, to be verified** (to be verified manually)

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **In simple words (written by an AI, to be verified)**: Explication fictive du défaut.
  *The steps below come from the validated knowledge base, not from the AI. If this text says something else, follow the steps.*
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

CVEs, the most urgent first:

- [CVE-2099-1002](https://nvd.nist.gov/vuln/detail/CVE-2099-1002)
  - CVSS score: 6.1 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 600
  - Description: Description fictive de CVE-2099-1002.
  - Caveat: This component rule does not cite CVE-2099-1002: the indicated version fixes the cited advisories (6 CVEs) and does not guarantee that CVE-2099-1002 is fixed.
- [CVE-2099-1001](https://nvd.nist.gov/vuln/detail/CVE-2099-1001)
  - CVSS score: 4.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 400
  - Description: Description fictive de CVE-2099-1001.
  - Caveat: This component rule does not cite CVE-2099-1001: the indicated version fixes the cited advisories (6 CVEs) and does not guarantee that CVE-2099-1001 is fixed.

### 3 CVEs on apache 2.4.38 with the same remediation

- Confidence: possible (to be verified manually)

**Remediation that covers these CVEs** (to be verified manually)

- Remediation: Vulnérabilité fictive
- Summary: Fictional rule of Apache.
- Fixed version(s) according to the knowledge base: 2.4.60
- Last review of the entry: 2026-12-01
- **No explanation by the AI** (model response rejected by the checks).
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

CVEs, the most urgent first:

- [CVE-2026-1004](https://nvd.nist.gov/vuln/detail/CVE-2026-1004)
  - CVSS score: 9.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 300
  - Description: Description fictive de CVE-2026-1004.
  - Caveat: NVD limits this CVE to an operating system that Patchwork does not detect: windows.
- [CVE-2026-1006](https://nvd.nist.gov/vuln/detail/CVE-2026-1006)
  - CVSS score: 8.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 200
  - Description: Description fictive de CVE-2026-1006.
  - Caveat: NVD limits this CVE to an operating system that Patchwork does not detect: windows.
  - Caveat: NVD does not say which versions of apache this CVE affects.
- [CVE-2026-1005](https://nvd.nist.gov/vuln/detail/CVE-2026-1005)
  - CVSS score: 7.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 100
  - Description: Description fictive de CVE-2026-1005.
  - Caveat: NVD does not say which versions of apache this CVE affects.

### CVE-2026-2003 on php 7.2.10

- Confidence: possible (to be verified manually)

**No validated remediation yet** (to be verified manually)

- No validated remediation yet in the knowledge base for CVE-2026-2003 on php 7.2.10. No remediation is deduced or invented: consult the advisories of the project or of the vendor.
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.

CVE:

- [CVE-2026-2003](https://nvd.nist.gov/vuln/detail/CVE-2026-2003)
  - CVSS score: 5.0 (CVSS level: high); EPSS: 0.100; KEV: not listed; priority: 50
  - Description: Description fictive de CVE-2026-2003.
  - Caveat: NVD limits this CVE to an operating system that Patchwork does not detect: windows.

## Limits of this report

- The CVEs come from NVD, which links some of them to a product weeks or months after their publication: the most recent ones can be missing.
- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- An explanation written by the AI does not come from the validated knowledge base: it is generated from an entry of this base and checked by strict rules, but no rule detects every misinterpretation. It remains to be verified.
