# Security policy

English | [Français](SECURITY.fr.md)

## Reporting a vulnerability in Patchwork

Please **do not** open a public issue for security problems in Patchwork itself.

Use GitHub's private reporting: **Security -> Report a vulnerability** on the repository page
(<https://github.com/Deniz09OK/Patchwork/security/advisories/new>).

Please include:

- the affected version or commit,
- a description of the problem and its impact,
- the steps to reproduce it (minimal),
- a possible proposed fix.

You can expect an acknowledgment within 7 days and a progress update within 30 days. This is a personal open source
project; response times are best-effort.

## What counts as a security issue here

- A way to bypass the safeguards (authorization flags, private IP blocking, rate limits, same-origin rule).
- A leak of secrets (API keys, tokens) in reports, logs, caches or AI prompts.
- Code execution or file access triggered by scanning a malicious site (for example through HTML parsing, report
  rendering or template injection).
- Sending data to anyone other than the target, the declared data sources and an explicitly enabled AI provider.

## Out of scope

- The results that Patchwork reports on third-party sites (to be reported responsibly to the site owner).
- Vulnerabilities in dependencies already tracked upstream, unless the way Patchwork uses them makes them exploitable.

## Supported versions

Project in version 0.x: only the latest published version (0.6.x today) receives security fixes.

## Researcher protection (safe harbor)

Good-faith research on your own installation of Patchwork, in line with this policy, will not be subject to legal action
by the maintainer.
