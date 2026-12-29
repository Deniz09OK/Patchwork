# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v4.*

## Data quality warnings

- **Warning**: CISA KEV unavailable: active exploitation could not be verified.
- **Warning**: Components that Patchwork cannot compare with the CVEs: \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>. The absence of CVEs shown does not apply to them.
- **Warning**: 2 result(s) with an incomplete priority: KEV or EPSS was missing, the value is a lower bound.
- **Warning**: 1 result(s) to be verified manually: confidence is possible or remediation is indirect.
- **Warning**: 1 result(s) without a validated remediation in the knowledge base: none is inferred.
- **Warning**: 1 page(s) not explored, or only partly: see the dedicated section.

## What to do first

Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "Detected components" and "Known vulnerabilities (CVE)" below.

| Component | CVEs | Actively exploited (KEV) | Fixed version | CVEs with a remediation |
|---|---|---|---|---|
| nginx 1.18.0 | 1 | 0 | unknown to Patchwork | 1 of 1 |
| \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\> | 1 | unknown (CISA KEV source unavailable) | unknown to Patchwork | 0 of 1 |

## Scan summary

- Target: `http://evil<script>.example/`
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
- CISA KEV: UNAVAILABLE
- FIRST EPSS: fresh data

## AI adaptation

- State: completed: no fallback
- Provider: `ollama`
- Model: `qwen3.5:4b-q4_K_M`
- Remediations: 1 adaptable remediation(s): 1 adapted by the AI, 0 kept on the knowledge base text; 3 not adaptable (no validated remediation or configuration exposure)
- The AI-adapted text is shown under the knowledge base text of each remediation concerned, flagged as generated and to be verified before use. The remediation knowledge base remains the only source of truth.

## Detected components

### \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>

- Detection confidence: probable
- CVE correlation: no CVE correlation possible (technology that Patchwork does not compare)
- Evidence:
  - header:x-evil on `https://evil<script>.example/<img src=x onerror=alert(1)>`: `[clic](javascript:alert(1)) ![i](https://evil.example/p.png) <https://evil.example>`
  - cookie:name on `https://lab.example/`: `"><svg onload=alert(1)>`
  - header:x-multi on `https://lab.example/`: `````ligne # Faux titre --- - faux item ```` a ``` b `` c ` d`````
  - html:asset-url on `https://lab.example/`: `javascript:alert(1)`

**No validated remediation yet**

- No validated remediation yet in the knowledge base for \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

### nginx 1.18.0

- Detection confidence: probable
- CVE correlation: CVEs assessed

**No validated remediation yet**

- No validated remediation yet in the knowledge base for nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

## Known vulnerabilities (CVE)

NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing here, even if it is already public.

### CVE-2026-0666 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.0 (CVSS level: high)
- Priority: 500 (incomplete: CISA KEV missing)
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.100
- Entry: [CVE-2026-0666 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0666)
- Description: Description fictive de CVE-2026-0666.

**Remediation that covers this CVE**

- Remediation: \<b\>Titre\</b\> \[t\](javascript:alert(1))
- Summary: \<script\>alert(1)\</script\> \`x\` \`\`\`\` y \`\`\` z
- Fixed version(s) according to the knowledge base: 1.20.1
- Last review of the entry: 2026-12-01
- Steps:
  1. \[lien\](javascript:alert(1))
  2. \<img src=x onerror=alert(1)\>
- References:
  - [https://example.com/ok](https://example.com/ok)
  - `https://example.com/a"onmouseover="alert(1)`
  - `https://example.com/p(a)`

`````nginx
a
```
b
````
</code></pre><script>alert(1)</script>
`````

- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

**AI-adapted text: generated, to be verified before use**

- Origin: generated during this scan
- Summary: \<script\>alert(1)\</script\> \<img src=x onerror=alert(1)\> \[clic\](javascript:alert(1)) \!\[i\](`https://evil.example/p.png)` \<`https://evil.example/auto>` `https://evil.example/bare` `www.evil.example` \# Faux titre --- - faux item
- Steps:
  1. \`\` \`\`\` \`\`\`\` \`fence\` \<b\>gras\</b\>
  2. \| a \| b \| \|---\|---\| \| x \| y \|
  3. 1\. faux item 2. autre \</li\>\</ol\>\<h1\>Titre\</h1\>
  4. \---
  5. \- liste imbriquée
  6. \+ autre liste
  7. 2\) encore
- Notes:
  - \> citation \*\*\* ===
  - \&amp; \&lt;b\&gt; inversé caché
- AI-generated text: it does not replace the knowledge base text above, which remains the only source of truth. Verify before any use.

### CVE-2026-0667"\>\<script\>alert(1)\</script\> on \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>

- Confidence: possible (to be verified manually)
- CVSS score: 1.0 (CVSS level: low)
- Priority: 1 (incomplete: CISA KEV missing)
- Active exploitation (KEV): unknown (CISA KEV source unavailable)
- Exploitation probability (EPSS): no published score
- Description: \<img src=x onerror=alert(1)\> \[clic\](javascript:alert(1)) \!\[i\](`https://evil.example/p.png)` \<`https://evil.example/auto>` `https://evil.example/bare` `www.evil.example` \# Faux titre --- - faux item

**No validated remediation yet** (to be verified manually)

- No validated remediation yet in the knowledge base for CVE-2026-0667"\>\<script\>alert(1)\</script\> on \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>. No remediation is deduced or invented: consult the advisories of the project or of the vendor.
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.

## Components not assessed

- \<script\>alert(1)\</script\> 1.0"\>\<img src=x onerror=alert(1)\>: technology that Patchwork does not compare

## Pages not explored, or only partly

- `https://evil.example/<img src=x onerror=alert(1)>`: \<script\>alert(2)\</script\> \[x\](javascript:alert(3)) \# Faux titre

## Limits of this report

- The CVEs come from NVD, which links some of them to a product weeks or months after their publication: the most recent ones can be missing.
- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- The AI-adapted text does not come from the validated knowledge base: it is generated from an entry of the knowledge base and checked by strict rules, but no rule detects a misinterpretation expressed in prose. It remains to be verified before use.
