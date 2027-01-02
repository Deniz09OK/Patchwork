# Remediation knowledge base

This base is **data, not code**: one YAML file per entry, reviewed through a PR and validated by a Pydantic schema
(`src/patchwork/remediation/schema.py`). It is embedded in the installed package.

| Folder | `kind` | Content |
|---|---|---|
| `cves/` | `cve` | Remediation of a specific CVE (`CVE-YYYY-NNNN.yaml` in lowercase) |
| `components/` | `component` | Rule "component + affected version range -> fixed version" |
| `config/` | `config` | Configuration exposure observed by an active probe (`EXP-*`) |

Rules: the file is named `<id in lowercase>.yaml`, each entry has at least one `https://` reference and a
`last_reviewed` date, and contains only verifiable information (vendor advisory, NVD). A component rule states
`backport_risk` explicitly: true if the software is shipped as distribution packages that backport the fixes, in which
case the advertised version number does not prove the state of the fixes.

A component rule also lists, in `cves`, the CVEs that its fixed version fixes: at least one, sorted, each one once. The
engine only reads this list, never the texts: a summary can name another CVE without presenting it as fixed. The summary
is repeated under each CVE of a report: keep it short, without the number of CVEs, which changes.

A component rule can also have `also_fixed_in`: for each older branch that still receives fixes, its first version
without a known flaw. A branch is the first two numbers of a version. This version and the next ones of its branch are
not affected, even if they are before `fixed_in`. The list is sorted, with one version for each branch, all of them in
the affected range and outside the branch of `fixed_in`. The report only shows `fixed_in`, because some CVEs are not
fixed in every older branch.

## Provenance and review

- **Official sources only**: vendor advisory, project bulletin or official documentation. No aggregator is a source; a
  test (`test_kb_content.py`) refuses references outside the allow list.
- **No unconfirmed information**: if an affected range or a fixed version cannot be read on the official source, the
  entry is not written.
- **A fixed version must be cited by the source**: `fixed_in` is written only if an advisory or an announcement names it
  as fixing the vulnerability. An end-of-life, supported-branches or "latest version" page is not enough: these
  support-only rules cannot be represented with this schema and are therefore absent. A component rule is tied
  to specific advisories, those of its `cves`, and does not guarantee the absence of other vulnerabilities.
- **`cves` only has what the source presents as fixed.** Leave out a CVE that no version fixes, a CVE that `fixed_in`
  does not fix, and a CVE that the page only names in the text of another advisory. A CVE that only affects versions
  outside the range of the rule is left out too, except in `php-old-branches`: it has every CVE that its version fixes,
  because the changelogs of PHP do not say which versions a CVE affects.
- **The rules of nginx, Apache, PHP and WordPress follow official pages that often change.** Their identifiers do not
  have the fixed version, so that their files keep their names. Before each release,
  `uv run python tools/check_advisories.py` compares `fixed_in`, `also_fixed_in`, `affected` and `cves` with these
  pages, and says what to change (see [`docs/versioning.md`](../docs/versioning.md)). It changes no file: correct the
  rule by hand, with its title, its summary, its steps and `last_reviewed`.
- **PHP has one rule for each supported branch, and `php-old-branches` for the other ones.** This last rule stops at the
  last version of the last ended branch that fixes a CVE. When an advisory published after the end of this branch
  affects it, and `fixed_in` fixes its CVE, the rule goes up to the oldest supported branch: the tool says when.
- **WordPress has one rule, `wordpress-core`.** `fixed_in` and `also_fixed_in` come from the
  [state of its versions](https://api.wordpress.org/core/stable-check/1.0/): the first version from which no version is
  "insecure", in general and in each older branch. Its `cves` come from its
  [advisories](https://github.com/WordPress/wordpress-develop/security/advisories), if they have a CVE number and a
  fixed version, and from the NVD.
- **The NVD is a second source for the CVEs of WordPress only**, because its advisories rarely have a CVE number. A CVE
  of the NVD is in the rule if WordPress itself is vulnerable, and if the end of its highest range is excluded and not
  after `fixed_in`. An included end is not enough: it does not prove that the next version has the fix.
- `last_reviewed` is the actual date on which the source was checked. The severity is taken from the source with its
  label and its scale (which is not always a CVSS); without a source, the "info" level is used and the summary states
  that it is not a CVSS score.
- `backport_risk: true` signals that a distribution can backport fixes without changing the version number. Patchwork
  never checks the fixes actually installed.

## Configuration entries (`EXP-*`)

Three entries, one per probe of the catalog: `EXP-GIT-HEAD`, `EXP-SERVER-STATUS`, `EXP-DIR-LISTING`. The engine
associates them by exact probe identifier (`RemediationEngine.remediate_config`), never by similarity. Specific rules:

- sources: official documentation of the server or tool (nginx.org, httpd.apache.org, git-scm.com/docs,
  learn.microsoft.com/en-us/iis, docs.python.org/3/library); each snippet reuses a documented directive, as a minimal
  example to be adapted, never presented as universal;
- an exposure is not an exploitation, and since the severity is not established by the source, the level is "info" (not
  a CVSS score);
- the steps start with "Fix:" or "Verification:" and remind to test an access restriction without cutting off the
  service;
- a server without usable official documentation has no snippet: the entry states explicitly that no remediation is
  validated for it (lighttpd, Caddy, etc.; nginx for `EXP-SERVER-STATUS`, because the recognized page is the Apache
  one).

Validate the base (also run by the CI):

```
uv run python -m patchwork.remediation.validate knowledge
```

An entry not reviewed for more than 365 days produces a warning, never a failure.
