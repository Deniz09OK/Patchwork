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

## AI adaptation

- State: completed: no fallback
- Provider: `ollama`
- Model: `qwen3.5:4b-q4_K_M`
- Remediations: 0 adaptable remediation(s): 0 adapted by the AI, 0 kept on the knowledge base text; 1 not adaptable (no validated remediation or configuration exposure)
- The AI-adapted text is shown under the knowledge base text of each remediation concerned, flagged as generated and to be verified before use. The remediation knowledge base remains the only source of truth.

## Detected components

### wordpress 5.8

- Detection confidence: possible (to be verified manually)
- CVE correlation: CVE correlation not requested
- Evidence:
  - html:asset-path on `https://lab.example/`: `/wp-content/`

**No validated remediation yet** (to be verified manually)

- No validated remediation yet in the knowledge base for wordpress 5.8. No remediation is deduced or invented: consult the advisories of the project or of the vendor.
- Caveats:
  - To be verified manually before applying: the detection or the correlation is rated only as possible.

## Limits of this report

- The CVEs come from NVD, which links some of them to a product weeks or months after their publication: the most recent ones can be missing.
- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- The AI-adapted text does not come from the validated knowledge base: it is generated from an entry of the knowledge base and checked by strict rules, but no rule detects a misinterpretation expressed in prose. It remains to be verified before use.
