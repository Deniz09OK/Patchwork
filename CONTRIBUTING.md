# Contributing to Patchwork

English | [Français](CONTRIBUTING.fr.md)

Thank you for your help. Patchwork is a security tool: the rules on security, correctness and clarity are strict, on
purpose. Read [`docs/scope.md`](docs/scope.md) and [`docs/ethics-and-legal.md`](docs/ethics-and-legal.md) before
proposing changes to what the tool does.

## Languages

| Where | Language |
|---|---|
| Code, identifiers, file names | English |
| Docstrings and comments | English for new ones; many older ones are still in French |
| Documentation (`README`, `SECURITY`, `CONTRIBUTING`, `CODE_OF_CONDUCT`) | English and French (`*.md` in English, `*.fr.md` in French) |
| Usage guide and design documentation (`docs/`) | English and French (`docs/*.md` in English, `docs/fr/*.md` in French) |
| Changelog (`CHANGELOG.md`) | English |
| **Commit messages** | **English** |
| **PR titles and descriptions** | **English** |
| CLI messages and reports | English |
| Issues | English or French |

## Workflow

Two branches are permanent:

- **`develop`**: integration branch and the repository's default branch. All work PRs target it.
- **`main`**: stable, protected branch. It only receives validated changes from `develop` through a PR. Direct pushes,
  force-pushes and deletions are forbidden.

1. Never commit directly to `develop` or `main`. Create a working branch from an up-to-date `develop`.
2. One branch = one topic. One commit = one logical change.
3. Open a pull request to `develop`, fill in the template, wait for a green CI.
4. Merge the working branch into `develop` with **squash**: the PR title becomes the commit, so it must follow the
   commit format below.
5. To publish to `main`, open a PR from `develop` to `main` and merge it with a **merge commit** to keep a shared
   history between the two permanent branches. Do this as soon as a milestone is complete in `develop`.
6. Delete the working branch after it is merged.
7. Add a line to `CHANGELOG.md` under Unreleased for any change visible to users. Versions are never
   edited by hand: they go through the release workflow ([`docs/versioning.md`](docs/versioning.md)).

### Branch names

`<type>/<short-description>`: lowercase, hyphens, no accents, fewer than 50 characters. The type is the same as that of
the commits.

```
docs/scoping
feat/safety-rate-limiter
fix/cpe-version-range
test/ssrf-redirect-cases
```

### Commit messages

Conventional Commits, in English:

```
<type>(<scope>): <description>

<optional body: the why, not the how>
```

- **Types**: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`.
- **Scopes** (one name, in lowercase): `safety`, `recon`, `fingerprint`, `checks`, `cve`, `remediation`, `ai`,
  `report`, `cli`, `kb`, `deps`, `docs`, `ci`. Omit the scope if the change is truly cross-cutting.
- **Description**: 72 characters maximum, lowercase first letter, verb in the imperative (`add`, `fix`, `remove`), no
  trailing period.
- **Body**: only if it gives the reason for the change; wrap lines at 100 characters.
- **Breaking change**: `!` after the type/scope and a `BREAKING CHANGE:` footer.
- **Issues**: in the footer, never in the title: `Closes #12` or `Refs #12`.
- **No** `Co-Authored-By` trailer and no mention of an AI tool in commit messages or PR descriptions.

Examples:

```
docs(architecture): add the pipeline diagram
feat(safety): block private addresses after DNS resolution
fix(cve): fix the comparison of exclusive version bounds
test(safety): cover redirects to an internal IP
feat(kb): add the remediation for the missing CSP header
```

Some commits from 4 to 17 December 2026 are in French: this is expected, and the history is not rewritten.

### Pull requests

- Target: `develop` for a working branch; `main` only for a promotion PR from `develop`.
- Title: same format as a commit, in English (it becomes the squash commit on `develop`).
- Description in English, following `.github/pull_request_template.md`: Context, Changes, Tests, Notes.
- Keep PRs small and reviewable. If a PR mixes `feat`, `refactor` and `docs`, split it.
- Link the issue with `Closes #n` when there is one.

## Dependencies and GitHub Actions

- Workflow actions are pinned by the full commit SHA (40 characters), with the exact version in a comment: `uses: actions/checkout@<sha40> # v7.0.1`. A tag is mutable, a SHA is not. A test (`tests/unit/test_supply_chain_config.py`) fails if an action is not pinned this way.
- Dependabot (`.github/dependabot.yml`) proposes, every week and targeting `develop`, updates to the actions and to the `uv` dependencies. Minor and patch updates are grouped into one PR per ecosystem; titles have the form `build(deps): ...`.
- Dependabot PRs are reviewed by the project lead, then merged with squash, keeping `dependabot[bot]` as the commit author. No automatic merge.

## Development environment

Prerequisites: Python 3.12+, [`uv`](https://docs.astral.sh/uv/) and Git. Docker is only needed for the local labs: no
test uses it.

```
uv sync
uv run pre-commit install
uv run pytest
uv run coverage report --include="src/patchwork/safety/*" --fail-under=100
```

After `uv sync`, the command is `uv run patchwork`.

The pre-commit hooks run `ruff` and `mypy`, not the tests: the whole suite takes about 20 minutes on a laptop. Run the
tests of what you change, for example `uv run pytest tests/unit/test_cli.py`. The CI runs the whole suite on each pull
request, usually in 6 to 13 minutes.

### Test targets

- Run any target that is vulnerable or outdated on purpose in an isolated Docker container, published on `127.0.0.1`
  only and stopped after the test. Docker is for these targets, not to package the CLI, which runs natively with `uv`.
- Never use a lab image as a production target, and never commit the real results of a scan. The only exception is the
  published demonstration of the local lab, in [`docs/demo/`](docs/demo/).

## Quality bar

A PR is mergeable when:

- `ruff check`, `ruff format --check`, `mypy --strict src/` and `pytest` pass.
- Any new behavior has tests; any bug fix has a regression test.
- Changes in `safety/` keep 100% line coverage and include a test for the new safeguard or the weakness that was fixed.
- Changes to the knowledge base (`knowledge/`) include references and a `last_reviewed` date and pass schema
  validation.
- Technology detection rules are code, not data: `src/patchwork/fingerprint/engine.py` for the 8 core technologies,
  `src/patchwork/fingerprint/extended.py` for the others. Any rule that is added or modified comes with a positive
  fixture and a negative fixture (a look-alike string that must not match) in `tests/fixtures/http/`
  (`<technology>-positive.json` and `-negative.json` for the core, one entry of `extended-signatures.json` for the
  others), replayed by `tests/unit/test_fingerprint.py`.
- Documentation is updated, in both languages where both exist, when behavior, scope or limits change. It describes what
  the code does today: a function that does not exist is marked "planned", or is not mentioned.
- A change of the scope starts with a dedicated PR on [`docs/scope.md`](docs/scope.md).

## Adding a remediation or a detection signature

These are the simplest and most useful contributions, but they are not made in the same place.

- **Remediation**: copy an existing YAML file from `knowledge/`, fill in every field, cite authoritative references
  (vendor advisories, NVD, MDN, OWASP) and add fixtures. Never paste text that you cannot verify; an unknown remediation
  is better than a wrong one.
- **Detection signature**: this is not a YAML file but code in `src/patchwork/fingerprint/`. The positive and negative
  fixtures to provide are described in [“Quality bar”](#quality-bar).

## Reporting a bug or suggesting an idea

Open an [issue](https://github.com/Deniz09OK/Patchwork/issues/new/choose) with one of the two forms (“Report a bug” or
“Propose a feature”); blank issues are disabled. The forms are in English, but you can write in English or in French. An
issue is public: remove from what you paste any target, URL, IP address, API key and personal data.

## Security

Do not open a public issue for vulnerabilities in Patchwork itself. See [`SECURITY.md`](SECURITY.md). Never include
secrets, real scan results of third-party systems or customer data in issues, PRs or fixtures.

## Code of conduct

Everyone who takes part in the project follows [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md). It also says how to report a
problem.
