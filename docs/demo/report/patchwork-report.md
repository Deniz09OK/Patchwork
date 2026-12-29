# Patchwork report

*Generated on 2026-12-29T19:09:17Z (UTC) by patchwork 0.7.1; report format v4.*

## Data quality warnings

- **Warning**: 2 result(s) to be verified manually: confidence is possible or remediation is indirect.
- **Warning**: 2 configuration exposure(s) observed by the active probes: see the dedicated section. An observed exposure does not prove that it was exploited.

## What to do first

2 exposures are confirmed: the Git repository (/.git/HEAD) and the directory listing (/). See "Active probes" below.

Components with CVEs, the most urgent first. The fixes that Patchwork knows are in "Detected components" and "Known vulnerabilities (CVE)" below.

| Component | CVEs | Actively exploited (KEV) | Fixed version | CVEs with a remediation |
|---|---|---|---|---|
| nginx 1.18.0 | 31 | 1 | 1.30.9 | 29 of 31 |
| jquery 3.4.1 | 2 | 1 | 3.5.0 | 2 of 2 |

## Scan summary

- Target: `http://127.0.0.1:8082`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 3
- Proof of ownership: proof waived: loopback target, no verification request
- Active probes: completed: the three probes have a conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s without receiving data, 30 s in total, scan duration 300 s, response limited to 2 MiB
- Limit: private addresses allowed (local lab)

## Data sources

- NVD: fresh data
- CISA KEV: fresh data
- FIRST EPSS: fresh data

## Proof of ownership

- Status: proof waived: loopback target, no verification request
- Method: loopback exemption (no challenge)
- Origin: `http://127.0.0.1:8082`
- Verified on: 2026-12-29T19:09:15Z
- Valid until: 2026-12-30T19:09:15Z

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

- Remediation: Exposed Git repository: the .git/HEAD file is readable from the web
- Summary: The probe obtained /.git/HEAD, a file of the Git repository folder. The Git documentation describes HEAD as the reference to the active branch (or, in "detached HEAD", to a commit); the same folder also contains the references and the object database of the repository. This observation shows that the .git folder can be served by the site; it does not prove that the source code or secrets were read, nor that an exploitation took place: Patchwork never reads another .git file. The severity is not established by the source: the "info" level is not a CVSS score. The snippets cover nginx, Apache httpd and IIS, the only servers for which the official documentation provides the directives used; for another server, no remediation is validated in this knowledge base.
- Last review of the entry: 2026-12-05
- Steps:
  1. Fix: remove the .git folder (and any repository copy or backup) from the directory served by the web server; publish only the necessary files, for example produced by a build step.
  2. Fix: in addition, deny at the web server level the URLs containing /.git/ (nginx, Apache and IIS snippets below, to be adapted to your configuration: they are minimal examples, not a universal configuration).
  3. Fix: if the repository could have been read, consider its content, history included, as known; search it for secrets (keys, passwords, tokens) and renew them where applicable.
  4. Verification: reload the configuration then request /.git/HEAD again; the response must be a refusal (403 or 404) and not the content of the file. IIS answers 404 (substatus 404.8) for a hidden segment.
  5. Verification: also test a few normal pages and resources of the site to check that the rule does not block legitimate paths (for example /.github/ or /.well-known/ depending on the expression used), then validate the configuration before deploying it.
  6. Verification: go through the access logs looking for requests to /.git/ made before the fix to estimate whether the exposure was exploited.
- References:
  - [https://git-scm.com/docs/gitrepository-layout](https://git-scm.com/docs/gitrepository-layout)
  - [https://nginx.org/en/docs/http/ngx\_http\_core\_module.html](https://nginx.org/en/docs/http/ngx_http_core_module.html)
  - [https://nginx.org/en/docs/http/ngx\_http\_access\_module.html](https://nginx.org/en/docs/http/ngx_http_access_module.html)
  - [https://httpd.apache.org/docs/2.4/mod/core.html](https://httpd.apache.org/docs/2.4/mod/core.html)
  - [https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/hiddensegments/](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/security/requestfiltering/hiddensegments/)

```nginx
# In the server block concerned. "location ~" syntax (regular expression) and "deny all"
# from the nginx documentation. A "^~" prefix location covering this path would take precedence.
location ~ /\.git(/|$) {
    deny all;
}
```


```apache
# httpd.conf or virtual host (the <DirectoryMatch> context does not include .htaccess).
# The expression is compared as a substring of the file system path.
<DirectoryMatch "/\.git/">
    Require all denied
</DirectoryMatch>
```


```iis
<!-- web.config: hidden segment, following the documentation example ("_private") -->
<configuration>
   <system.webServer>
      <security>
         <requestFiltering>
            <hiddenSegments>
               <add segment=".git" />
            </hiddenSegments>
         </requestFiltering>
      </security>
   </system.webServer>
</configuration>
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
- Truncated body: no
- Editorial severity: information: editorial ranking from the remediation knowledge base (entry EXP-DIR-LISTING), it is not a CVSS score

**Remediation specific to this exposure (knowledge base entry)**

- Remediation: Server-generated directory listing at the site root
- Summary: The probe obtained, on /, a page generated by the server that lists the content of a directory (nginx, Apache, Python or IIS signature). According to the official documentation, this behavior is active only if it is requested: nginx enables it with "autoindex on" (disabled by default), Apache with "Options +Indexes" when no DirectoryIndex exists, IIS with "directoryBrowse enabled" (disabled by default); the Python http.server module generates one and its documentation states that it is not recommended for production. A listing shows file names; it does not prove that sensitive content was read or exploited, but it makes forgotten files easier to discover. Only the root "/" is examined. The severity is not established by the source: the "info" level is not a CVSS score. For another server (lighttpd, Caddy, etc.), no remediation is validated in this knowledge base.
- Last review of the entry: 2026-12-27
- Steps:
  1. Fix: disable listing generation on the server concerned (nginx: "autoindex off", in the existing "location /" block; Apache: "Options -Indexes"; IIS: 'directoryBrowse enabled="false"'), or place an index page in the directory. The snippets below are minimal examples to be adapted.
  2. Fix: if the page comes from the Python development server (http.server), do not expose it: its documentation advises against it in production; serve the site with a production web server.
  3. Fix: disabling the listing hides the file names but does not protect the files themselves; check that the listed items (backups, configuration, archives) belong in the published directory, otherwise remove them.
  4. Verification: after reloading, request / again; the response must be an index page, a 403 or a 404, and not a list of files.
  5. Verification: browse the site to confirm that nothing depends on the listing (downloads, drop folders) and, under Apache, that the option is indeed applied in the context allowed by AllowOverride if it is set in a .htaccess.
- References:
  - [https://nginx.org/en/docs/http/ngx\_http\_autoindex\_module.html](https://nginx.org/en/docs/http/ngx_http_autoindex_module.html)
  - [https://httpd.apache.org/docs/2.4/mod/core.html](https://httpd.apache.org/docs/2.4/mod/core.html)
  - [https://httpd.apache.org/docs/2.4/mod/mod\_autoindex.html](https://httpd.apache.org/docs/2.4/mod/mod_autoindex.html)
  - [https://learn.microsoft.com/en-us/iis/configuration/system.webserver/directorybrowse](https://learn.microsoft.com/en-us/iis/configuration/system.webserver/directorybrowse)
  - [https://docs.python.org/3/library/http.server.html](https://docs.python.org/3/library/http.server.html)

```nginx
# In the existing "location /" block: replace "autoindex on;" with this line, or add it.
# Do not add another "location /" block: nginx refuses a configuration that has two of them.
autoindex off;
```


```apache
# Inspired by the example of the Options directive ("Options +Includes -Indexes").
<Directory "/path/to/site">
    Options -Indexes
</Directory>
```


```iis
<!-- web.config: enabled attribute of directoryBrowse (false by default) -->
<configuration>
   <system.webServer>
      <directoryBrowse enabled="false" />
   </system.webServer>
</configuration>
```

- Caveats:
  - The snippets are minimal examples inspired by the official documentation, to be adapted to your configuration; test any access restriction without cutting off the service. An observed exposure does not prove that it was exploited.

## Detected components

### jquery 3.4.1

- Detection confidence: probable
- CVE correlation: CVEs assessed
- Evidence:
  - html:script-src on `http://127.0.0.1:8082/site/`: `http://127.0.0.1:8082/site/js/jquery-3.4.1.min.js`

**Remediation for this component**

- Remediation: jQuery before 3.5.0: two XSS flaws fixed by 3.5.0
- Summary: Rule tied to two specific security advisories of the jQuery repository, not to a maintenance recommendation. The advisory GHSA-gxr4-xjj5-5px2 (CVE-2020-11022, XSS in jQuery.htmlPrefilter and related methods, rated "Moderate") gives the affected versions "\>=1.2 \<3.5.0" and the fixed version 3.5.0. The advisory GHSA-jpcq-cgw6-v4j6 (CVE-2020-11023, XSS when appending HTML containing option elements, rated "Moderate") gives "\>=1.0.3 \<3.5.0" and the same fixed version. Version 3.5.0 therefore fixes these two advisories; it does not guarantee the absence of other vulnerabilities. The jQuery 3.5.0 release post states that the fix may require adapting your own code. The advertised version number does not prove the state of the fixes (a distribution can backport the fix); Patchwork does not check the installed fixes.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-22
- Steps:
  1. Update jQuery to 3.5.0 or later, including the copies embedded by themes, plugins or libraries.
  2. Read the 3.5 migration guide before deploying: the htmlPrefilter change can modify the behavior of the application.
- References:
  - [https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2](https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2)
  - [https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6](https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6)
  - [https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/](https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### nginx 1.18.0

- Detection confidence: probable
- CVE correlation: CVEs assessed
- Evidence:
  - header:server on `http://127.0.0.1:8082/`: `nginx/1.18.0`
  - header:server on `http://127.0.0.1:8082/notes.txt`: `nginx/1.18.0`
  - header:server on `http://127.0.0.1:8082/site/`: `nginx/1.18.0`

**Remediation for this component**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

## Known vulnerabilities (CVE)

NVD can take weeks or months to link a recent CVE to a product: such a CVE can be missing here, even if it is already public.

### CVE-2023-44487 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 11075
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 1.000
- Entry: [CVE-2023-44487 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)
- Description: The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

**Indirect remediation: component rule that does not cite this CVE, to be verified** (to be verified manually)

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - This component rule does not cite CVE-2023-44487: the indicated version fixes the cited advisories (81 CVEs) and does not guarantee that CVE-2023-44487 is fixed.
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2020-11023 on jquery 3.4.1

- Confidence: probable
- CVSS score: 6.1 (CVSS level: medium)
- Priority: 10916
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 0.855
- Entry: [CVE-2020-11023 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11023)
- Description: In jQuery versions greater than or equal to 1.0.3 and before 3.5.0, passing HTML containing \<option\> elements from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

**Remediation that covers this CVE**

- Remediation: jQuery before 3.5.0: two XSS flaws fixed by 3.5.0
- Summary: Rule tied to two specific security advisories of the jQuery repository, not to a maintenance recommendation. The advisory GHSA-gxr4-xjj5-5px2 (CVE-2020-11022, XSS in jQuery.htmlPrefilter and related methods, rated "Moderate") gives the affected versions "\>=1.2 \<3.5.0" and the fixed version 3.5.0. The advisory GHSA-jpcq-cgw6-v4j6 (CVE-2020-11023, XSS when appending HTML containing option elements, rated "Moderate") gives "\>=1.0.3 \<3.5.0" and the same fixed version. Version 3.5.0 therefore fixes these two advisories; it does not guarantee the absence of other vulnerabilities. The jQuery 3.5.0 release post states that the fix may require adapting your own code. The advertised version number does not prove the state of the fixes (a distribution can backport the fix); Patchwork does not check the installed fixes.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-22
- Steps:
  1. Update jQuery to 3.5.0 or later, including the copies embedded by themes, plugins or libraries.
  2. Read the 3.5 migration guide before deploying: the htmlPrefilter change can modify the behavior of the application.
- References:
  - [https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2](https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2)
  - [https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6](https://github.com/jquery/jquery/security/advisories/GHSA-jpcq-cgw6-v4j6)
  - [https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/](https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2020-11022 on jquery 3.4.1

- Confidence: probable
- CVSS score: 6.1 (CVSS level: medium)
- Priority: 1053
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.992
- Entry: [CVE-2020-11022 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11022)
- Description: In jQuery starting with 1.12.0 and before 3.5.0, passing HTML from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

**Remediation that covers this CVE**

- Remediation: jQuery: XSS in jQuery.htmlPrefilter and related methods (CVE-2020-11022)
- Summary: The official security advisory of the jQuery repository, "Potential XSS vulnerability in jQuery.htmlPrefilter and related methods" (rated "Moderate"), gives the affected versions "\>=1.2 \<3.5.0" and the fixed version "3.5.0". The jQuery 3.5.0 release post states that the fix is the main change of this version and that it may be necessary to adapt your own code. CVE-2020-11023 (another XSS fixed in 3.5.0) is handled by the rule jquery-lt-3-5-0. The advertised version number does not prove the state of the fixes (a distribution can backport the fix); Patchwork does not check the installed fixes.
- Fixed version(s) according to the knowledge base: 3.5.0
- Last review of the entry: 2026-12-22
- Steps:
  1. Update jQuery to 3.5.0 or later, including the copies embedded by themes, plugins or libraries.
  2. Read the 3.5 migration guide before deploying: the htmlPrefilter change can modify the behavior of the application.
- References:
  - [https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2](https://github.com/jquery/jquery/security/advisories/GHSA-gxr4-xjj5-5px2)
  - [https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/](https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2026-123007 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 987
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.906
- Entry: [CVE-2026-123007 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123007)
- Description: This issue affects NGINX Plus or NGINX Open Source configurations that use HTTP/2. When NGINX processes undisclosed traffic, the flow control window can exceed the allowed threshold, potentially resulting in a heap buffer overflow typically followed by an NGINX worker segmentation fault. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Impact: An attacker could leverage this vulnerability to crash the NGINX worker process, corrupt its memory, or potentially execute code remotely. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-42945 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 792
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.711
- Entry: [CVE-2026-42945 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42945)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_rewrite\_module module. This vulnerability exists when the rewrite directive is followed by a rewrite, if, or set directive and an unnamed Perl-Compatible Regular Expression (PCRE) capture (for example, \$1, \$2) with a replacement string that includes a question mark (?). An unauthenticated attacker along with conditions beyond its control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2021-23017 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.7 (CVSS level: high)
- Priority: 612
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.535
- Entry: [CVE-2021-23017 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-23017)
- Description: A security issue in nginx resolver was identified, which might allow an attacker who is able to forge UDP packets from the DNS server to cause 1-byte memory overwrite, resulting in worker process crash or potential other impact.

**Remediation that covers this CVE**

- Remediation: nginx: one-byte memory overwrite in the resolver (CVE-2021-23017)
- Summary: The nginx.org security advisory titled "1-byte memory overwrite in resolver" states: "Vulnerable: 0.6.18-1.20.0" and "Not vulnerable: 1.21.0+, 1.20.1+". The official nginx announcement states: "The issue affects nginx 0.6.18 - 1.20.0." and "The issue is fixed in nginx 1.21.0, 1.20.1.". According to the announcement, the issue affects nginx only if the "resolver" directive is used in the configuration file. No source that was read gives a severity: the "info" level is the minimal editorial level, it is not a CVSS score. The version number advertised by the server does not prove the state of the fixes (a distribution can backport the fix); Patchwork does not check the installed fixes.
- Fixed version(s) according to the knowledge base: 1.20.1, 1.21.0
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. Check whether the configuration uses the resolver directive: according to the announcement, nginx is affected only in that case.
  3. Upgrade to nginx 1.20.1 or later in the 1.20 branch, or to 1.21.0 or later.
  4. More recent advisories also affect 1.20.1 and 1.21.0: the remediation of the nginx component gives a more recent version.
  5. If the version comes from a distribution, check in its security tracker that CVE-2021-23017 is fixed in the installed package.
- References:
  - [https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html](https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html)
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2026-27654 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.2 (CVSS level: high)
- Priority: 401
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.319
- Entry: [CVE-2026-27654 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-27654)
- Description: NGINX Open Source and NGINX Plus have a vulnerability in the ngx\_http\_dav\_module module that might allow an attacker to trigger a buffer overflow to the NGINX worker process; this vulnerability may result in termination of the NGINX worker process or modification of source or destination file names outside the document root. This issue affects NGINX Open Source and NGINX Plus when the configuration file uses DAV module MOVE or COPY methods, prefix location (nonregular expression location configuration), and alias directives. The integrity impact is constrained because the NGINX worker process user has low privileges and does not have access to the entire system. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-123634 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 334
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.253
- Entry: [CVE-2026-123634 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123634)
- Description: This issue occurs when NGINX Plus or NGINX Open Source is configured as a proxy, the proxied server name includes variables, and a Server Side Includes (SSI) or mirror directive sends a subrequest to a location that resolves the same server name. Under these conditions, a specially crafted HTTP request may cause a use-after-free condition in a worker process. An attacker may also be able to execute code if Address Space Layout Randomization (ASLR) is disabled or the attacker can bypass ASLR. Impact: An attacker could leverage this vulnerability to crash the NGINX worker process, corrupt its memory, or perform remote code execution (RCE) Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-113425 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 322
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.241
- Entry: [CVE-2026-113425 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-113425)
- Description: When NGINX Plus or NGINX Open Source is configured as a mail proxy, undisclosed traffic can cause a use-after-free in an nginx worker process. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Impact: A remote unauthenticated attacker may crash an nginx worker process or corrupt its memory, disrupting service. Remote code execution is a potential impact. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-9256 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 191
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.110
- Entry: [CVE-2026-9256 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-9256)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_rewrite\_module module. This vulnerability exists when a rewrite directive uses a regex pattern with distinct, overlapping Perl-Compatible Regular Expression (PCRE) captures (for example, ^/((.\*))\$) and a replacement string that references multiple such captures (for example, \$1\$2) in a redirect or arguments context. An unauthenticated attacker along with conditions beyond their control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-42533 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 146
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.065
- Entry: [CVE-2026-42533 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42533)
- Description: A vulnerability exists in NGINX Plus and NGINX Open Source when a map directive uses regex matching and a string expression references the map's regex capture variables before referencing the map output variable. Alternatively, the same result could be achieved by using a non-cacheable variable in a string expression under certain conditions. An unauthenticated attacker along with conditions beyond their control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Impact: This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system or to possibly trigger a code execution. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-118899 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 142
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.067
- Entry: [CVE-2026-118899 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-118899)
- Description: When using the listen directive with the ssl parameter in the http block with TLSv1.3 enabled, an attacker can use a specially crafted TLS connection to cause an infinite loop in the NGINX worker process while reading the HTTP request body. As a result, the worker process stops accepting new connections and processing existing connections. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated. Impact: This vulnerability allows a remote, unauthenticated attacker to cause a denial-of-service (DoS) of NGINX. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-42055 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 135
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.054
- Entry: [CVE-2026-42055 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42055)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_proxy\_v2\_module and ngx\_http\_grpc\_module modules. This vulnerability exists when the proxy\_http\_version to 2 or grpc\_pass directives are used to proxy HTTP/2 traffic, the ignore\_invalid\_headers directive is set to off, and the large\_client\_header\_buffers directive size is larger than 2 megabytes. A remote, unauthenticated attacker, along with conditions beyond their control, could send large headers while creating an upstream request. This may cause a heap-based buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-97205 on nginx 1.18.0

- Confidence: probable
- CVSS score: 9.8 (CVSS level: critical)
- Priority: 104
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.006
- Entry: [CVE-2026-97205 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-97205)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_core\_module module. When asynchronous file I/O (AIO) is enabled in certain configurations, processing a Server Side Includes (SSI) page containing “include virtual” commands may trigger a Use-After-Free (UAF) in the NGINX worker process. This may cause memory corruption or a worker process crash. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Impact: This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system, corrupt its memory, or possibly trigger code execution. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2021-3618 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.4 (CVSS level: high)
- Priority: 94
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.020
- Entry: [CVE-2021-3618 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3618)
- Description: ALPACA is an application layer protocol content confusion attack, exploiting TLS servers implementing different protocols but using compatible certificates, such as multi-domain or wildcard certificates. A MiTM attacker having access to victim's traffic at the TCP/IP layer can redirect traffic from one subdomain to another, resulting in a valid TLS session. This breaks the authentication of TLS and cross-protocol attacks may be possible where the behavior of one protocol service may compromise the other at the application layer.

**Indirect remediation: component rule that does not cite this CVE, to be verified** (to be verified manually)

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - This component rule does not cite CVE-2021-3618: the indicated version fixes the cited advisories (81 CVEs) and does not guarantee that CVE-2021-3618 is fixed.
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-15176 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.1 (CVSS level: high)
- Priority: 91
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.010
- Entry: [CVE-2026-15176 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-15176)
- Description: A vulnerability exists in NGINX Plus and NGINX Open Source when a location is configured that uses the alias directive together with rewrite and a set or return directive referencing the \$request\_filename variable. Alternatively, the same result could be achieved when the \$request\_filename variable is used in an access log format directive. An unauthenticated attacker along with conditions beyond their control can exploit this vulnerability by sending crafted HTTP requests. This may cause a heap buffer overflow in the NGINX worker process leading to a restart. Additionally, attackers can execute code on systems with Address Space Layout Randomization (ASLR) disabled or when the attacker can bypass ASLR. Impact: This vulnerability may allow remote attackers to cause a denial-of-service (DoS) on the NGINX system or to possibly trigger a code execution. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-27784 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.8 (CVSS level: high)
- Priority: 90
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.012
- Entry: [CVE-2026-27784 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-27784)
- Description: The 32-bit implementation of NGINX Open Source has a vulnerability in the ngx\_http\_mp4\_module module, which might allow an attacker to over-read or over-write NGINX worker memory resulting in its termination, using a specially crafted MP4 file. The issue only affects 32-bit NGINX Open Source if it is built with the ngx\_http\_mp4\_module module and the mp4 directive is used in the configuration file. Additionally, the attack is possible only if an attacker can trigger the processing of a specially crafted MP4 file with the ngx\_http\_mp4\_module module. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-60005 on nginx 1.18.0

- Confidence: probable
- CVSS score: 8.2 (CVSS level: high)
- Priority: 89
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.007
- Entry: [CVE-2026-60005 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-60005)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_slice\_module module. When the slice directive and unnamed regex captures are configured or when a background cache update happens, unauthenticated attackers can send requests that may cause uninitialized memory access in the NGINX worker process, leading to limited disclosure of memory or a restart. Impact: This vulnerability may allow remote, unauthenticated attackers to have limited control to disclose memory contents or restart the NGINX worker process. There is no control plane exposure; this is a data plane issue only. Note: The ngx\_http\_slice\_module module is not enabled by default; it's enabled with the --with-http\_slice\_module configuration parameter. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-32647 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.8 (CVSS level: high)
- Priority: 87
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.009
- Entry: [CVE-2026-32647 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-32647)
- Description: NGINX Open Source and NGINX Plus have a vulnerability in the ngx\_http\_mp4\_module module, which might allow an attacker to trigger a buffer over-read or over-write to the NGINX worker memory resulting in its termination or possibly code execution, using a specially crafted MP4 file. This issue affects NGINX Open Source and NGINX Plus if it is built with the ngx\_http\_mp4\_module module and the mp4 directive is used in the configuration file. Additionally, the attack is possible only if an attacker can trigger the processing of a specially crafted MP4 file with the ngx\_http\_mp4\_module module. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2022-41741 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.8 (CVSS level: high)
- Priority: 86
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.008
- Entry: [CVE-2022-41741 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41741)
- Description: NGINX Open Source before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 have a vulnerability in the module ngx\_http\_mp4\_module that might allow a local attacker to corrupt NGINX worker memory, resulting in its termination or potential other impact using a specially crafted audio or video file. The issue affects only NGINX products that are built with the ngx\_http\_mp4\_module, when the mp4 directive is used in the configuration file. Further, the attack is possible only if an attacker can trigger processing of a specially crafted audio or video file with the module ngx\_http\_mp4\_module.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-27651 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 85
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.010
- Entry: [CVE-2026-27651 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-27651)
- Description: When the ngx\_mail\_auth\_http\_module module is enabled on NGINX Plus or NGINX Open Source, undisclosed requests can cause worker processes to terminate. This issue may occur when (1) CRAM-MD5 or APOP authentication is enabled, and (2) the authentication server permits retry by returning the Auth-Wait response header. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-42946 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.4 (CVSS level: high)
- Priority: 84
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.010
- Entry: [CVE-2026-42946 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42946)
- Description: A vulnerability exists in the ngx\_http\_scgi\_module and ngx\_http\_uwsgi\_module modules that may result in excessive memory allocation or an over-read of data. When scgi\_pass or uwsgi\_pass is configured, an unauthenticated attacker with man-in-the-middle (MITM) ability to control responses from an upstream server may be able to read the memory of the NGINX worker process or restart it. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2022-41742 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.1 (CVSS level: high)
- Priority: 83
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.012
- Entry: [CVE-2022-41742 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41742)
- Description: NGINX Open Source before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 have a vulnerability in the module ngx\_http\_mp4\_module that might allow a local attacker to cause a worker process crash, or might result in worker process memory disclosure by using a specially crafted audio or video file. The issue affects only NGINX products that are built with the module ngx\_http\_mp4\_module, when the mp4 directive is used in the configuration file. Further, the attack is possible only if an attacker can trigger processing of a specially crafted audio or video file with the module ngx\_http\_mp4\_module.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2025-23419 on nginx 1.18.0

- Confidence: probable
- CVSS score: 4.3 (CVSS level: medium)
- Priority: 71
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.028
- Entry: [CVE-2025-23419 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-23419)
- Description: When multiple server blocks are configured to share the same IP address and port, an attacker can use session resumption to bypass client certificate authentication requirements on these servers. This vulnerability arises when TLS Session Tickets `https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_session_ticket_key` are used and/or the SSL session cache `https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_session_cache` are used in the default server and the default server is performing client certificate authentication. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-56434 on nginx 1.18.0

- Confidence: probable
- CVSS score: 6.5 (CVSS level: medium)
- Priority: 70
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.005
- Entry: [CVE-2026-56434 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-56434)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_ssi\_module module. This vulnerability may exist when the Server-Side Includes (SSI), proxy\_pass, and proxy\_buffering off directives are configured. With this configuration, an unauthenticated attacker with man-in-the-middle (MITM) ability to control responses from an upstream server may be able to cause a use-after-free in the NGINX worker process. This issue may lead to limited modification of memory or a restart of the NGINX worker process. Impact: This vulnerability may allow remote attackers to have limited control to modify memory contents or restart the NGINX worker process. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-125283 on nginx 1.18.0

- Confidence: probable
- CVSS score: 5.3 (CVSS level: medium)
- Priority: 69
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.016
- Entry: [CVE-2026-125283 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-125283)
- Description: When NGINX Plus or NGINX Open Source is configured to use the try\_files and alias directives with a map variable, certain combinations of regular expression captures in map and try\_files can cause a segmentation fault in an NGINX worker process. Impact: An attacker could leverage this vulnerability to cause an NGINX worker process to terminate unexpectedly. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-1642 on nginx 1.18.0

- Confidence: probable
- CVSS score: 5.9 (CVSS level: medium)
- Priority: 63
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.004
- Entry: [CVE-2026-1642 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-1642)
- Description: A vulnerability exists in NGINX OSS and NGINX Plus when configured to proxy to upstream Transport Layer Security (TLS) servers. An attacker with a man-in-the-middle (MITM) position on the upstream server side—along with conditions beyond the attacker's control—may be able to inject plain text data into the response from an upstream proxied server. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-123640 on nginx 1.18.0

- Confidence: probable
- CVSS score: 5.3 (CVSS level: medium)
- Priority: 60
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.007
- Entry: [CVE-2026-123640 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-123640)
- Description: Description When NGINX Plus or NGINX Open Source is configured with the ngx\_stream\_ssl\_preread\_module module, a specially crafted ClientHello message from an unauthenticated attacker causes forged values of the ngx\_stream\_ssl\_preread\_module variables, affecting virtual server selection. In addition, it may also cause a disagreement with a proxied server terminating the SSL/TLS connection without Transport Layer Security (TLS) 1.3 support. Impact This vulnerability may allow an attacker to forge values of the ngx\_stream\_ssl\_preread\_module variables and bypass the NGINX systems stream routing segmentation. As a result, the attacker may be able to route the connection to a privileged or internal backend that should be unreachable and gain access to sensitive information. There is no control plane exposure; this is a data plane issue only. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-42934 on nginx 1.18.0

- Confidence: probable
- CVSS score: 4.8 (CVSS level: medium)
- Priority: 56
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.008
- Entry: [CVE-2026-42934 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-42934)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_charset\_module module. When charset, source\_charset, and charset\_map and proxy\_pass with disabled buffering ("off") directives are configured, unauthenticated attackers can send requests that with conditions beyond the attackers' control to cause a heap buffer over-read in the NGINX worker process, leading to limited disclosure of memory or a restart. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-48142 on nginx 1.18.0

- Confidence: probable
- CVSS score: 4.8 (CVSS level: medium)
- Priority: 55
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.007
- Entry: [CVE-2026-48142 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-48142)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_http\_charset\_module module. When content is served or proxied through a location block with both source\_charset utf-8; and a charset directive (for example, charset koi8-r;) configured, remote, unauthenticated attackers can send requests (in conjunction with conditions beyond their control) to cause a heap buffer over-read in the NGINX worker process, leading to limited disclosure of memory or a restart. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2024-7347 on nginx 1.18.0

- Confidence: probable
- CVSS score: 4.7 (CVSS level: medium)
- Priority: 50
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.003
- Entry: [CVE-2024-7347 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-7347)
- Description: NGINX Open Source and NGINX Plus have a vulnerability in the ngx\_http\_mp4\_module, which might allow an attacker to over-read NGINX worker memory resulting in its termination, using a specially crafted mp4 file. The issue only affects NGINX if it is built with the ngx\_http\_mp4\_module and the mp4 directive is used in the configuration file. Additionally, the attack is possible only if an attacker can trigger the processing of a specially crafted mp4 file with the ngx\_http\_mp4\_module. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2025-53859 on nginx 1.18.0

- Confidence: probable
- CVSS score: 3.7 (CVSS level: low)
- Priority: 41
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.004
- Entry: [CVE-2025-53859 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-53859)
- Description: NGINX Open Source and NGINX Plus have a vulnerability in the ngx\_mail\_smtp\_module that might allow an unauthenticated attacker to over-read NGINX SMTP authentication process memory; as a result, the server side may leak arbitrary bytes sent in a request to the authentication server. This issue happens during the NGINX SMTP authentication process and requires the attacker to make preparations against the target system to extract the leaked data. The issue affects NGINX only if (1) it is built with the ngx\_mail\_smtp\_module, (2) the smtp\_auth directive is configured with method "none," and (3) the authentication server returns the "Auth-Wait" response header. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.
  - Distributions can backport fixes without changing the version number: check the actual state of the installed package with the distribution.

### CVE-2026-28753 on nginx 1.18.0

- Confidence: probable
- CVSS score: 3.7 (CVSS level: low)
- Priority: 40
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.003
- Entry: [CVE-2026-28753 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-28753)
- Description: NGINX Plus and NGINX Open Source have a vulnerability in the ngx\_mail\_smtp\_module module due to the improper handling of CRLF sequences in DNS responses. This allows an attacker-controlled DNS server to inject arbitrary headers into SMTP upstream requests, leading to potential request manipulation. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**Remediation that covers this CVE**

- Remediation: nginx before 1.30.9: vulnerabilities fixed by 1.30.9
- Summary: According to the security advisories of nginx.org, version 1.30.9 is not vulnerable to the CVEs that this rule cites. The "info" level of this rule is not a CVSS score.
- Fixed version(s) according to the knowledge base: 1.30.9
- Last review of the entry: 2026-12-28
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. If it comes from nginx.org (packages or sources), upgrade to 1.30.9 or later in the stable branch, or to 1.31.11 or later in the mainline branch.
  3. If it comes from a distribution, install its security updates, then check the CVEs in its security tracker: the version number can stay the same.
  4. Test the configuration (nginx -t), then restart nginx: a simple reload keeps the old program in memory.
- References:
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
  - [https://nginx.org/en/docs/control.html](https://nginx.org/en/docs/control.html)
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
