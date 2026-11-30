# Security Policy

centarisone-auth is a client library other services trust to verify tokens and run the
Authorization Code + PKCE flow. Please report security issues privately, not as a public issue
or PR.

## Reporting a vulnerability

Report it through GitHub's private vulnerability reporting for this repository:
[github.com/vocteams/centarisone-auth/security/advisories/new](https://github.com/vocteams/centarisone-auth/security/advisories/new).
This opens a private draft advisory visible only to you and the repository maintainers — nothing
is public until a fix ships and the advisory is published.

If that link refuses to open a form (private vulnerability reporting isn't enabled for this
repository, or you don't have access), contact the repository owner listed in
[CODEOWNERS](.github/CODEOWNERS) through the contact method on their GitHub profile instead,
rather than filing a public issue. Include:

- A description of the vulnerability and its potential impact.
- Steps to reproduce it (a minimal repro is ideal).
- The affected library/libraries (`core`, `verify`, `pkce`) and language(s).

Please do not open a public issue for a suspected vulnerability.

## Scope

In scope: the libraries under `rust/`, `python/`, and `ts/` in this repository, and the OIDC/PKCE
contract in `spec/`. Out of scope: centarisone itself (report there), and the demo/example apps
that only consume these libraries.

## Response

We aim to acknowledge a report within 5 business days, and to agree on a disclosure timeline
with the reporter once the issue is confirmed.
