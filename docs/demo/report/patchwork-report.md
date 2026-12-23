# Patchwork report

*Generated on 2026-12-23T13:06:57Z (UTC) by patchwork 0.6.0; report format v4.*

## Data quality warnings

- **Warning**: 5 result(s) without a validated remediation in the knowledge base: none is inferred.
- **Warning**: 2 configuration exposure(s) observed by the active probes: see the dedicated section. An observed exposure does not prove that it was exploited.

## Scan summary

- Target: `http://127.0.0.1:8082`
- Mode: active-safe (passive crawl, then three active probes after the proof of ownership)
- Pages explored: 3
- Proof of ownership: proof waived: loopback target, no verification request
- Active probes: completed: the three probes have a conclusion
- Limit: 2 request(s) per second, 2 simultaneous connection(s)
- Limit: 25 page(s) at most, depth 2
- Limit: timeout per request 10 s, scan duration 300 s, response limited to 2097152 bytes
- Limit: private addresses allowed (local lab)

## Data sources

- NVD: fresh data
- CISA KEV: fresh data
- FIRST EPSS: fresh data

## Proof of ownership

- Status: proof waived: loopback target, no verification request
- Method: loopback exemption (no challenge)
- Origin: `http://127.0.0.1:8082`
- Verified on: 2026-12-23T13:06:54Z
- Valid until: 2026-12-24T13:06:54Z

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
- Last review of the entry: 2026-12-05
- Steps:
  1. Fix: disable listing generation on the server concerned (nginx: "autoindex off"; Apache: "Options -Indexes"; IIS: 'directoryBrowse enabled="false"'), or place an index page in the directory. The snippets below are minimal examples to be adapted.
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
# Inspired by the ngx_http_autoindex_module example ("autoindex on" -> "off", the default value).
location / {
    autoindex off;
}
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

**Component remediation (no CVE)**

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

**No validated remediation yet**

- No validated remediation yet in the knowledge base for nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

## Known vulnerabilities (CVE)

### CVE-2023-44487 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.5 (CVSS level: high)
- Priority: 11075
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 1.000
- Entry: [CVE-2023-44487 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-44487)
- Description: The HTTP/2 protocol allows a denial of service (server resource consumption) because request cancellation can reset many streams quickly, as exploited in the wild in August through October 2023.

**No validated remediation yet**

- No validated remediation yet in the knowledge base for CVE-2023-44487 on nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

### CVE-2020-11023 on jquery 3.4.1

- Confidence: probable
- CVSS score: 6.9 (CVSS level: medium)
- Priority: 10918
- Active exploitation (KEV): yes, actively exploited (CISA KEV catalog)
- Exploitation probability (EPSS): 0.849
- Entry: [CVE-2020-11023 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11023)
- Description: In jQuery versions greater than or equal to 1.0.3 and before 3.5.0, passing HTML containing \<option\> elements from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

**Remediation specific to this CVE**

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
- CVSS score: 6.9 (CVSS level: medium)
- Priority: 1061
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.992
- Entry: [CVE-2020-11022 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2020-11022)
- Description: In jQuery starting with 1.12.0 and before 3.5.0, passing HTML from untrusted sources - even after sanitizing it - to one of jQuery's DOM manipulation methods (i.e. .html(), .append(), and others) may execute untrusted code. This problem is patched in jQuery 3.5.0.

**Remediation specific to this CVE**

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

### CVE-2021-23017 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.7 (CVSS level: high)
- Priority: 612
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.535
- Entry: [CVE-2021-23017 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-23017)
- Description: A security issue in nginx resolver was identified, which might allow an attacker who is able to forge UDP packets from the DNS server to cause 1-byte memory overwrite, resulting in worker process crash or potential other impact.

**Remediation specific to this CVE**

- Remediation: nginx: one-byte memory overwrite in the resolver (CVE-2021-23017)
- Summary: The nginx.org security advisory titled "1-byte memory overwrite in resolver" states: "Vulnerable: 0.6.18-1.20.0" and "Not vulnerable: 1.21.0+, 1.20.1+". The official nginx announcement states: "The issue affects nginx 0.6.18 - 1.20.0." and "The issue is fixed in nginx 1.21.0, 1.20.1.". According to the announcement, the issue affects nginx only if the "resolver" directive is used in the configuration file. No source that was read gives a severity: the "info" level is the minimal editorial level, it is not a CVSS score. The version number advertised by the server does not prove the state of the fixes (a distribution can backport the fix); Patchwork does not check the installed fixes.
- Fixed version(s) according to the knowledge base: 1.20.1, 1.21.0
- Last review of the entry: 2026-12-22
- Steps:
  1. Identify the version actually installed (binary or package) and its origin (nginx.org or distribution).
  2. Check whether the configuration uses the resolver directive: according to the announcement, nginx is affected only in that case.
  3. Upgrade to nginx 1.20.1 or later in the 1.20 branch, or to 1.21.0 or later.
  4. If the version comes from a distribution, check in its security tracker that CVE-2021-23017 is fixed in the installed package.
- References:
  - [https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html](https://mailman.nginx.org/pipermail/nginx-announce/2021/000300.html)
  - [https://nginx.org/en/security\_advisories.html](https://nginx.org/en/security_advisories.html)
- Caveats:
  - The indicated version fixes the cited advisories; it does not guarantee the absence of other vulnerabilities.
  - Patchwork does not check the installed fixes: the advertised version number does not prove the state of the fixes.

### CVE-2021-3618 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.4 (CVSS level: high)
- Priority: 94
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.020
- Entry: [CVE-2021-3618 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2021-3618)
- Description: ALPACA is an application layer protocol content confusion attack, exploiting TLS servers implementing different protocols but using compatible certificates, such as multi-domain or wildcard certificates. A MiTM attacker having access to victim's traffic at the TCP/IP layer can redirect traffic from one subdomain to another, resulting in a valid TLS session. This breaks the authentication of TLS and cross-protocol attacks may be possible where the behavior of one protocol service may compromise the other at the application layer.

**No validated remediation yet**

- No validated remediation yet in the knowledge base for CVE-2021-3618 on nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

### CVE-2022-41742 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.1 (CVSS level: high)
- Priority: 83
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.012
- Entry: [CVE-2022-41742 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41742)
- Description: NGINX Open Source before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 have a vulnerability in the module ngx\_http\_mp4\_module that might allow a local attacker to cause a worker process crash, or might result in worker process memory disclosure by using a specially crafted audio or video file. The issue affects only NGINX products that are built with the module ngx\_http\_mp4\_module, when the mp4 directive is used in the configuration file. Further, the attack is possible only if an attacker can trigger processing of a specially crafted audio or video file with the module ngx\_http\_mp4\_module.

**No validated remediation yet**

- No validated remediation yet in the knowledge base for CVE-2022-41742 on nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

### CVE-2022-41741 on nginx 1.18.0

- Confidence: probable
- CVSS score: 7.0 (CVSS level: high)
- Priority: 78
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.008
- Entry: [CVE-2022-41741 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2022-41741)
- Description: NGINX Open Source before versions 1.23.2 and 1.22.1, NGINX Open Source Subscription before versions R2 P1 and R1 P1, and NGINX Plus before versions R27 P1 and R26 P1 have a vulnerability in the module ngx\_http\_mp4\_module that might allow a local attacker to corrupt NGINX worker memory, resulting in its termination or potential other impact using a specially crafted audio or video file. The issue affects only NGINX products that are built with the ngx\_http\_mp4\_module, when the mp4 directive is used in the configuration file. Further, the attack is possible only if an attacker can trigger processing of a specially crafted audio or video file with the module ngx\_http\_mp4\_module.

**No validated remediation yet**

- No validated remediation yet in the knowledge base for CVE-2022-41741 on nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

### CVE-2025-23419 on nginx 1.18.0

- Confidence: probable
- CVSS score: 4.3 (CVSS level: medium)
- Priority: 71
- Active exploitation (KEV): not listed
- Exploitation probability (EPSS): 0.028
- Entry: [CVE-2025-23419 on the NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-23419)
- Description: When multiple server blocks are configured to share the same IP address and port, an attacker can use session resumption to bypass client certificate authentication requirements on these servers. This vulnerability arises when TLS Session Tickets `https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_session_ticket_key` are used and/or the SSL session cache `https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_session_cache` are used in the default server and the default server is performing client certificate authentication. Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated.

**No validated remediation yet**

- No validated remediation yet in the knowledge base for CVE-2025-23419 on nginx 1.18.0. No remediation is deduced or invented: consult the advisories of the project or of the vendor.

## Limits of this report

- A match by version is "probable": it does not prove exploitability.
- A fixed version that is shown does not prove that the fix is installed: distributions can backport fixes without changing the version number, and Patchwork does not check the installed fixes.
- A component remediation fixes the advisories it cites; it does not guarantee the absence of other vulnerabilities.
- The priority combines KEV, EPSS and the CVSS score; it is not a risk score.
- The remediations come from the validated knowledge base of the project, reviewed by humans; none is inferred or generated.
- The active probes are a closed catalog of three GET requests without parameters, sent only after a proof of ownership; they do not exploit any vulnerability.
- An observed exposure does not prove that it was exploited; a probe without a conclusion does not prove the absence of an exposure.
- The editorial severity of an exposure comes from the validated remediation knowledge base; it is not a CVSS score and it has no numeric priority.
