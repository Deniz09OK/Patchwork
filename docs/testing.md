# Testing strategy

English | [Français](fr/testing.md)

Patchwork is a security tool: a wrong result is worse than no result, and a tool that misbehaves on a real site is worse
still. Tests are therefore part of the project's security, not an afterthought.

## 1. Goals

1. **Correctness**: the detected versions, the CVE matches and the remediations are correct.
2. **Safety**: the safeguards really prevent forbidden traffic.
3. **Stability**: reports are reproducible; refactorings do not silently change the results.
4. **No external dependency in CI**: the default test suite requires neither internet access nor a real target.

## 2. Test levels

| Level | Scope | Network |
|---|---|---|
| Unit | One function/class (version comparison, CPE parsing, header parsing, knowledge base loader) | none |
| Component | One step with fixtures (detection engine on saved responses; correlation on saved NVD JSON) | simulated (fake `httpx` transports) |
| Safety | The `safety` module against hostile inputs | simulated / local |
| Reference report (golden) | Full pipeline on fixtures -> comparison of the report with an expected file | simulated |
| Integration | Real scan of a local target served by the test itself (HTTP/TLS server on `127.0.0.1`) | localhost only |
| Knowledge base validation | Every YAML in `knowledge/` is valid and respects its schema | none |
| Detection rules | The rules in `src/patchwork/fingerprint/` are code: each technology has a positive and a negative fixture, replayed by `tests/unit/test_fingerprint.py` (100 technologies) | none |

The CI runs all of them on every push and pull request to `develop` and `main` (see section 7).

## 3. Legal test targets

Only these are used as test targets:

- **OWASP Juice Shop**, **DVWA**, **WebGoat**: deliberately vulnerable applications, run locally in Docker.
- **Deliberately outdated images** of common components (old nginx, Apache, PHP, Python, WordPress, jQuery), run locally
  in Docker and bound to `127.0.0.1` only (see the first scan in `README.md`).
- HTB / CTF machines only if the rules of the platform allow it, and never in automated tests.

These Docker targets are for manual checks (see section 8). The automated integration tests (`tests/integration/`,
marker `integration`) do not use Docker: they start their own local HTTP servers on `127.0.0.1` (free port, `trustme`
certificates when TLS is needed), and they run with the rest of the suite in the CI.

Planned, not yet in place: a `docker-compose.test.yml` that starts the outdated images for automated integration tests,
run in the CI with GitHub Actions service containers and a nightly run.

Never test on third-party production sites, including "well-known" ones. Integration tests require `--allow-private` and
run against `127.0.0.1`.

## 4. Fixtures

- `tests/fixtures/http/`: saved HTTP responses (headers + body) for each detection rule, including negative samples
  (look-alike strings that must **not** match). The 100 technologies covered each have a positive and a negative case;
  `extended-signatures.json` groups the signatures added after the initial core.
- `tests/fixtures/nvd/`: reduced real responses of the NVD API for a few CVEs, plus hand-written edge cases (version
  ranges, missing CPE data).
- `tests/fixtures/kev.json`, `epss.json`: small samples.
- Failures of the public sources: the tests simulate 429, 5xx, `Retry-After`, network errors, and a fresh, stale and
  corrupted cache with fake transports (`tests/unit/test_cve_http.py`, `test_cve_service.py`); no automated test calls
  NVD, KEV or EPSS, and `test_cve_isolation.py` checks that no CVE client contacts the target.
- `tests/fixtures/knowledge/valid/`: **synthetic** mini knowledge base (fictitious entries, `example.com` references) to
  test the schema, the loader and the validation command; the invalid cases are built in the tests.
- Ownership challenge: `tests/unit/test_ownership.py` and `test_cli_verify.py`. They only use temporary folders (an
  automatic fixture redirects the state file and the cache, never the real `~/.patchwork`), block any DNS resolution and
  any connection, never print the token (boolean assertions) and test the POSIX permissions or, on Windows, the absence
  of a guarantee.
- Ownership verification: `tests/unit/test_verification.py` (fake resolver and transport: valid token by file and by
  meta, wrong, missing, expired, meta outside `<head>` or duplicated, badly written `<head>`, response that is not a
  page, redirects, body too large or truncated, HTTPS, loopback, pinned addresses, absence of the token in the outputs),
  `test_cli_verify_check.py` (exit codes, authorization) and `tests/integration/test_verification_local.py` (real local
  HTTP servers, including a redirect to a second server that must never be contacted).
- Active probes: `tests/unit/test_probes.py` (catalog, expired or wrong proof, pinned addresses without DNS, redirects,
  4 KiB ceiling, budget of 12, 429/503, repeated errors, nothing on disk), `test_probe_isolation.py` (static analysis: no
  module imports the probes, the passive crawler cannot reach them) and `tests/integration/test_active_probes_local.py`
  (real local servers, passive scan without probes).
- Probe interpretation: `tests/unit/test_exposure_interpret.py` (realistic positive responses, soft-404, documentation
  pages, text without structure, hostile HTML, truncation at every position with hostile continuations, character sets,
  absence of content in the results and in the logs, all the states); static analysis checks that the module cannot
  reach any network code. The pages of `tests/fixtures/listings/` were given by a real Apache (`httpd:2.4` image,
  2.4.72): as installed, then with other values of `IndexOptions`.
- Configuration remediations: `tests/unit/test_remediate_config.py` (validation of the three real entries, exact
  association of each `ProbeId`, no approximate match, official sources, snippets, warnings) and
  `tests/integration/test_remediation_wheel.py` (the three entries are present in the wheel).
- CLI integration: `tests/unit/test_cli_reports.py` (options, exit codes, overwriting, write failures) and
  `tests/integration/test_cli_reports_local.py` (scan of a local target with fake NVD, KEV and EPSS APIs: nominal case,
  failures, stale cache, partial scan, thresholds; public DNS resolution is blocked during these tests);
  `tests/integration/test_cli_wheel.py` runs the CLI installed from the wheel, outside the repository, with the three
  formats.
- Honest results: `tests/integration/test_honest_results_local.py` (terminal, three reports and exit code for a start
  page in error, components that are not compared, an outage of NVD, the package of a distribution and a home page that
  redirects in active-safe mode), `test_bounded_reading_local.py` (compressions that are not read, compressed data that
  stops before the end) and `tests/unit/test_distributions.py` (closed list, the text of the header is never shown).
- Typed address, files and terminal: `tests/unit/test_cli_address.py` (mistyped, private and always forbidden
  addresses, with no request sent), `test_local_files.py` (temporary files, POSIX permissions, a real folder that
  refuses writing), `test_terminal.py` (lines in ASCII, encodings, width of the help, PowerShell completion, Ctrl+C),
  `test_report_controls.py` (one cleaning for the three formats) and `tests/integration/test_interrupt_local.py` (a
  real `Ctrl+C`, on Linux).
- `tests/fixtures/report/`: reference files (golden) of the passive v2 JSON report (minimal, full, degraded) and of the
  active one (`active_verified`, `active_loopback`, `active_partial`, `active_degraded`), built with a fixed clock and a
  synthetic remediation knowledge base; they are also validated against the published schema.
  `tests/fixtures/report/v1/` keeps the old v1 reports, validated against the original `report-v1.schema.json` (whose
  hash is verified); `tests/fixtures/report/v2/` keeps the original v2 reports (v2 schema: hash verified, read back and
  rewritten byte for byte); `tests/fixtures/report/v3/` keeps the v3 reports published by 0.5.1 (v3 schema: hash
  verified, same checks); `ai_adapted`, `ai_mixed`, `ai_fallback` and `ai_no_eligible` are the reports with AI. The
  active renderings have their own `active_*.md` and `active_*.html` files; `tests/unit/test_report_render_active.py`
  checks the probe states, the absence of the token, the consistency with the JSON and a hostile scenario (booby-trapped
  probe remediations, booby-trapped origin). `tests/unit/test_report_v2.py` checks the v2 blocks, the absence of the
  token, of the full hash and of response content in all the artifacts, and that the model and the schema reject the
  same inconsistent mutations. `tests/unit/test_report_v3.py` (v3: v1 and v2 frozen, v3 equal to v2 plus only the new
  fields and the translated texts, reports without AI, with validated AI, with fallback, mixed and without eligible
  remediation, no leak of rejected text or of a server message, forged results refused, mutations of the model and of
  the schema, isolation of the CLI and of the renderings). `tests/unit/test_report_v4.py` checks that v3 is frozen
  (schema hash, reports read back byte for byte, incoherent reports still refused) and that v4 has the same structure
  and the same rules: blocks compared field by field, same code in the validators, same incoherent reports refused. It
  also checks the only differences: the number, the fixed texts listed in `tests/unit/report_translations.py`, the title
  and the descriptions of the schema and the wording of the validation messages. Each version refuses the fallback
  warnings of the other, so a v3 report that contains one is refused once renumbered to 4. No network and no Ollama; the
  safeguards were also verified by mutation (see the PR). The Markdown and HTML renderings are also there (`*.md`,
  `*.html`); the tests parse the HTML (allowed elements and attributes, CSP, links) and the Markdown (CommonMark
  parsing: no HTML, no image, no unvalidated link, expected headings) with a hostile scenario.
  `tests/unit/test_report_render_ai.py` covers the renderings with AI (reference files `ai_*.md` and `ai_*.html`,
  including `ai_hostile`: without AI nothing is added, the knowledge base text is unchanged and displayed before the
  adapted text, the `AI-adapted text: generated, to be verified before use` label, fallback, mixed report, remediations
  that cannot be adapted, no rejected text or server message, hostile adapted text escaped in both formats, consistency
  with the JSON, same HTML safeguards); the safeguards were verified by mutation. Section 7 says how to regenerate the
  reference files. The current schema (v4) is regenerated with
  `uv run python -m patchwork.report.export > src/patchwork/report/schemas/report-v4.schema.json` (v1, v2 and v3 are
  never regenerated).
- Local AI in the CLI (M6, step 6): `tests/unit/test_cli_ai.py` (options and validation before the scan, without an AI
  option nothing changes, successful AI, fallback for unavailable, timeout, connection refused, server error, rejected
  or hostile response, stop after two errors, cache used, bypassed or failing on opening, on reading and on writing,
  unexpected errors and cancellation that propagate, exit codes 0, 1, 2 and 3 identical with and without AI,
  `ai status`) and `tests/unit/test_adapt.py` (protected cache, counts, settings). The provider is replaced by a double or
  by the real `OllamaProvider` on a fake transport: no real Ollama, no network; the safeguards were verified by mutation.
- Active scan: `tests/integration/test_scan_active_local.py` (real local lab: passive by default without probes, active
  without authorization or proof, wrong token, expired challenge, well-known and meta proofs, loopback exempt, private
  non-loopback refused, three exposures, redirect to a second target never contacted, 429/503, 500 error, priority of
  the codes 0/1/2/3, absence of the token and of content in the artifacts; no DNS: `getaddrinfo` fails for any host
  name), `test_cli_active.py` and `test_active.py` (proof refusal, clean stop, budget, expiry) and `test_cli_wheel.py`
  (active mode from the installed wheel).
- Tags: `tests/unit/test_tag.py` (version equal to `pyproject.toml`, changelog section, existing or peeled tag refused),
  `test_tag_workflow.py` (static analysis: `main` only, dry run by default, permissions, never moving or deleting a tag,
  a release only as a draft) and `test_tag_workflow_run.py` (the scripts that create the tag and the draft really run,
  in temporary Git repositories, with a fake `gh`: no network, no real tag or release).
- AI layer (foundations): `tests/unit/test_ai_validate.py` (JSON contract, limits, added technical elements, Unicode,
  encodings, partially valid outputs, fuzz and properties), `test_ai_prompt.py` (reference files `tests/fixtures/ai/`,
  injections in every field, imitated delimiters, secrets), `test_ai_redact_provider.py` (masking, logs, errors,
  provider disabled without network, isolation, all the entries of the knowledge base). No real provider.
- Ollama provider (M6, step 2): `tests/unit/test_ai_ollama.py` (base URLs refused outside loopback, model names, request
  sent, network failures, timeouts, statuses, redirects, invalid envelopes, responses too large, transport lock, static
  isolation). Fake transport, plus a few trials with a fake HTTP server started on `127.0.0.1` by the test (proxy
  ignored, no DNS resolution, redirect to a second server never followed, closed port). No real Ollama is contacted and
  no model is downloaded; `ai/` stays at 100% of lines and branches.
- Adaptation service (M6, step 3): `tests/unit/test_ai_service.py` (nominal adaptation, non-eligible remediations, AI
  disabled, provider in error, hostile or invalid outputs rejected, real `OllamaProvider` on a fake transport,
  unexpected errors that propagate, cache: write, read, key, bypass, corrupted or forged entries, expiry at 30 days
  with the real `SQLiteCache` and a controlled clock, stop after consecutive failures, static isolation of the module).
  No network and no Ollama; the safeguards were also verified by mutation (see the PR). `ai/` stays at 100% of lines and
  branches.
- Versions and release: `tests/unit/test_release.py` (major, minor and patch computation, invalid versions, duplicates,
  editing of `pyproject.toml` and of the changelog, notes of a GitHub release), `test_release_workflow.py` (static
  analysis of the workflow) and `test_version_consistency.py` (a single source of version); the installed wheel prints
  the right version. The release workflow is never executed by the tests; `test_release_resume.py` covers the resumption
  and the check of the PR creation setting with temporary Git repositories (no network, no real branch or PR).
- PyPI package: `test_pypi_packaging.py` (metadata, classifiers limited to what the CI tests, relative links of the
  README rewritten for pypi.org), `test_check_dist.py` (the checks of the built wheel and sdist, on fake distributions)
  and `test_publish_workflow.py` (static analysis of `publish.yml`: triggers, `id-token: write` only on the publish job,
  no secret, pinned actions). The real build and `twine check --strict` run in the `build` job of that workflow, which
  never publishes outside a GitHub release.
- Fixtures contain **no** real content from third-party sites and no secret; use lab targets or synthetic data.

## 5. Safety tests (must always pass)

- Requests to `127.0.0.1`, `10.x`, `192.168.x`, `169.254.169.254`, the IPv6 loopback are refused without
  `--allow-private`.
- A host name that resolves to a private IP is refused, including for an IPv4 encapsulated in IPv6. If the host has
  several addresses, a single forbidden one is enough, before any connection.
- A DNS that changes its answer between the validation and the connection cannot bypass the check: the connection stays
  bound to the validated address and the TLS certificate is verified for the original host name.
- A redirect from a public host to a private IP or to another host is refused.
- The rate limiter never exceeds the configured number of requests/second (measured with a simulated clock).
- The strict ceilings cannot be raised by the configuration or the CLI.
- Methods other than `GET` and `HEAD` raise an error.
- No scan starts without `--i-am-authorized`; the active mode fails without a valid verification.
- The reports remove the credentials, the parameters and the fragment of the addresses, and mask the long runs of
  characters elsewhere. The path of an address stays.
- A corpus of attacks on the model output and on the report data is replayed at every level, with a simulated provider
  and no network (`tests/unit/test_ai_injection.py`, `test_ai_eval.py`, `tools/ai_eval.py`); see `docs/ai.md`,
  section 14.

## 6. Detection and CVE correctness

- Every detection rule ships with at least one positive and one negative fixture.
- The version range logic is tested with a table of cases (inclusive/exclusive bounds, pre-releases, unusual version
  formats).
- The **reference set** (`tests/fixtures/reference/`) has 28 versions of the 8 technologies that are compared, with the
  exact list of the CVEs expected for each one (`benchmark.yaml`), and the 468 NVD records they come from (`nvd.json`,
  reduced to what Patchwork reads). `test_cve_reference.py` gives all the records to the matcher for each version: the
  sure CVEs and those to be verified must be exactly those of the lists. The records are public data of 2026-12-25, and
  the lists were computed without the code of Patchwork. The set checks that Patchwork follows NVD, not that NVD is
  right. It is updated by hand, and a change requires a review.
- Review of false positives: when a bug report shows a wrong match, a non-regression fixture is added before the fix.

## 7. Tools and thresholds

- `pytest` (+ `pytest-asyncio`, `trustme`), `coverage`. HTTP is simulated with fake `httpx` transports (for example
  `RecordingTransport` in `tests/fakes.py`) and a fake DNS resolver (`FakeResolver`); the integration tests start real
  local HTTP servers.
- Coverage goal: **85%** overall, **100%** of the lines of `safety/`. The CI checks both. The limit of 85% is in the
  command of the CI (`--cov-fail-under=85`) and not in `pyproject.toml`, so a local run of a few tests does not fail
  because of it.
- `ruff check` and `ruff format --check`, `mypy --strict src/`.
- `pre-commit` runs `ruff check` (with `--fix`), `ruff format` and `mypy --strict src/` locally, but not the tests: the
  whole suite takes about 20 minutes on a laptop. Run the tests of what you change.
- The CI runs everything on every push and PR to `develop` and `main`, integration tests included, usually in 6 to 13
  minutes: on Ubuntu and Windows with Python 3.12, and on Ubuntu with Python 3.13, 3.14 and 3.15 (no nightly run and no
  service container yet, see section 3).
- A PR is only merged with a green CI. The protection of `main` requires the two checks `Quality (ubuntu-latest)` and
  `Quality (windows-latest)`; on `develop`, which has no required check, this is a contribution rule (see
  `CONTRIBUTING.md`).

Below: the whole suite, the integration tests only (local HTTP/TLS servers), then the static checks.

```
uv run pytest
uv run pytest -m integration
uv run ruff check .
uv run ruff format --check .
uv run mypy --strict src/
```

### Regenerating the reference files

The golden tests compare the reports and the prompts of the AI with the files of `tests/fixtures/`. After a change that
is wanted, the variable `PATCHWORK_UPDATE_GOLDEN` makes these tests rewrite their files. With Bash:

```
PATCHWORK_UPDATE_GOLDEN=1 uv run pytest tests/unit -k golden
```

With PowerShell, the last command removes the variable. Otherwise, the next runs would rewrite the files instead of
checking them.

```powershell
$env:PATCHWORK_UPDATE_GOLDEN = "1"
uv run pytest tests/unit -k golden
Remove-Item Env:PATCHWORK_UPDATE_GOLDEN
```

Then review the diff.

### The "English only" rule

`tests/unit/test_english_only.py` refuses French text in the shipped files: string literals of `src/patchwork/` and
`tools/`, report templates and schemas, knowledge base, demo lab, workflows, issue templates and English documents (list
in `french_text.ZONES`). Tests, French documents (`*.fr.md`, `docs/fr/`), docstrings and the comments of the Python code
and of the workflows are not covered, and the frozen models and schemas of versions 1 to 3 are exempt.

- `PENDING` listed the files that were still to be translated. The migration is finished: the list is empty, and it
  stays empty.
- `MAX_PENDING` is the largest size allowed for `PENDING`. It is 0; never raise it.
- `ALLOWED_TEXT` lists, for each file, the exact French texts that stay on purpose, such as a quotation.
- `ALLOWED_DATA` lists, for each Python file, the exact names of the constants whose value stays in French because it is
  data, such as the texts that `tools/ai_eval.py` submits to the validator. The rest of the file is still checked. The
  test fails if a name is absent, defined twice, defined outside the module level or without French text left. Such a
  constant only holds data, never a text that is displayed.

When the test fails, it names the file, the line and the text. Translate the text. Add an exact text to `ALLOWED_TEXT`
only if it must stay in French, or a name to `ALLOWED_DATA` only if its value is data, and justify it in the PR. Never
add a file to `PENDING`. The detector is a safety net: it can miss a very short text without accents, so a review is
still needed.

## 8. Manual checks before a release

- Scan each lab target and read the report as a user would: are the fixes applicable?
- Check the report against the NVD web page for three random CVEs.
- Confirm that `--help`, the legal warning and the error messages are clear.
- Review the list of dependencies and the output of a vulnerability audit such as `pip-audit` (Patchwork must not ship
  known vulnerable dependencies). This check is manual: no audit tool is configured in the project and none runs in the
  CI. Dependabot security alerts and security updates are enabled on the repository, and `.github/dependabot.yml` opens
  weekly PRs to update the GitHub Actions and the `uv` dependencies.
