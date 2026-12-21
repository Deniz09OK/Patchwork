# Patchwork report

*Generated on 2026-12-05T10:00:00Z (UTC) by patchwork 0.1.0; report format v4.*

## Data quality warnings

- **Warning**: Stale NVD data (fetched on 2026-12-02T12:00:00Z): it was used for lack of an available source and is not up to date.
- **Warning**: 2 result(s) to be verified manually: confidence is possible or remediation is indirect.
- **Warning**: 1 result(s) without a validated remediation in the knowledge base: none is inferred.
- **Warning**: 2 configuration exposure(s) observed by the active probes: see the dedicated section. An observed exposure does not prove that it was exploited.
- **Warning**: 1 page(s) not explored: see the dedicated section.

## Scan summary

- Target: `https://lab.example/`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 2
- Proof of ownership: verified: the challenge was published on the target
- Active probes: completed: the three probes have a conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 10 page(s) at most, depth 1
- Limit: timeout per request 10 s, scan duration 300 s, response limited to 2097152 bytes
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
  - Les extraits sont des exemples minimaux inspirés de la documentation officielle, à adapter à votre configuration ; tester toute restriction d'accès sans couper le service. Une exposition observée ne prouve pas qu'elle a été exploitée.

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
- Truncated body: yes (body cut at the limit)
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
  - Les extraits sont des exemples minimaux inspirés de la documentation officielle, à adapter à votre configuration ; tester toute restriction d'accès sans couper le service. Une exposition observée ne prouve pas qu'elle a été exploitée.

## Detected components

### hugo 0.120.0

- Detection confidence: probable
- CVE correlation: no CVE correlation possible (version or technology without a CPE table)
- Evidence:
  - header:x-generator on `https://lab.example/`: `[masqué] [masqué]`

**No validated remediation yet**

- Pas encore de remédiation validée dans la base pour hugo 0.120.0. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.

### jquery 3.4.1

- Detection confidence: probable
- CVE correlation: CVEs assessed
- Evidence:
  - html:asset-url on `https://lab.example/page`: `https://cdn.example/jquery-3.4.1.min.js`

**Component remediation (no CVE)**

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive jQuery liée à CVE-2026-0002.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

### nginx 1.18.0

- Detection confidence: probable
- CVE correlation: CVEs assessed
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
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.
  - Les distributions peuvent rétroporter des correctifs sans changer le numéro de version : vérifier l'état réel du paquet installé auprès de la distribution.

### php (unknown version)

- Detection confidence: possible (to be verified manually)
- CVE correlation: no CVE correlation possible (version or technology without a CPE table)
- Evidence:
  - cookie:name on `https://lab.example/`: `PHPSESSID`

**No validated remediation yet** (to be verified manually)

- Pas encore de remédiation validée dans la base pour php. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Caveats:
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

### wordpress 5.8

- Detection confidence: possible (to be verified manually)
- CVE correlation: CVEs assessed
- Evidence:
  - html:asset-path on `https://lab.example/`: `/wp-content/`

**No validated remediation yet** (to be verified manually)

- Pas encore de remédiation validée dans la base pour wordpress 5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Caveats:
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

## Known vulnerabilities (CVE)

### CVE-2026-0001 on nginx 1.18.0

- Confidence: probable
- CVSS score: 9.8 (CVSS level: critical)
- Priority: 11098
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 0.900
- Entry: [CVE-2026-0001 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0001)
- Description: Description fictive de CVE-2026-0001.

**Remediation specific to this CVE**

- Remediation: Vulnérabilité fictive
- Summary: Entrée fictive de CVE.
- Fixed version(s) according to the knowledge base: 1.20.1
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

### CVE-2026-0002 on jquery 3.4.1

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 575
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.500
- Entry: [CVE-2026-0002 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0002)
- Description: Description fictive de CVE-2026-0002.

**Remediation specific to this CVE**

- Remediation: Vulnérabilité fictive
- Summary: Règle fictive jQuery liée à CVE-2026-0002.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-01
- Steps:
  1. Mettre à jour.
- References:
  - [https://example.com/advisory](https://example.com/advisory)
- Caveats:
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

### CVE-2026-0003 on wordpress 5.8

- Confidence: possible (to be verified manually)
- CVSS score: 4.0 (CVSS level: medium)
- Priority: 40
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.010
- Entry: [CVE-2026-0003 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-0003)
- Description: Description fictive de CVE-2026-0003.

**No validated remediation yet** (to be verified manually)

- Pas encore de remédiation validée dans la base pour CVE-2026-0003 sur wordpress 5.8. Aucune remédiation n'est déduite ni inventée : consulter les avis du projet ou de l'éditeur.
- Caveats:
  - À vérifier manuellement avant application : la détection ou la corrélation n'est que « possible ».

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
  - Cette règle de composant ne cite pas CVE-2099-0001 : la version indiquée corrige les avis cités (CVE-2026-0002) et ne garantit pas la correction de CVE-2099-0001.
  - La version indiquée corrige les avis cités ; elle ne garantit pas l'absence d'autres vulnérabilités.
  - Patchwork ne vérifie pas les correctifs installés : le numéro de version annoncé ne prouve pas l'état des correctifs.

## Pages not explored

- `https://lab.example/redir`: La redirection vers une autre origine est interdite.

## Limits of this report

- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- The active probes are a closed catalog of three GET requests without parameters, sent only after a proof of ownership; they do not exploit any vulnerability.
- An observed exposure does not prove that it was exploited; a probe without a conclusion does not prove the absence of an exposure.
- The editorial severity of an exposure comes from the validated remediation knowledge base; it is not a CVSS score and it has no numeric priority.
