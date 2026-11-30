<div align="center">

[![License](https://img.shields.io/github/license/vocteams/centarisone-auth?style=flat&colorA=000000&colorB=000000)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/vocteams/centarisone-auth?style=flat&colorA=000000&colorB=000000)](https://github.com/vocteams/centarisone-auth/stargazers)

<p>
  <a href="https://github.com/vocteams/centarisone-auth/issues">Issues</a>
  ·
  <a href="SECURITY.md">Security</a>
</p>

</div>

# centarisone-auth

Client libraries for [`centarisone`](https://github.com/vocteams/centarisone)'s auth, so an API
or app in any language can verify its tokens/sessions and permissions, or log a user in through
its OIDC provider with PKCE.

> Status: Rust (`core`, `verify`, `pkce`) shipped. Python and TS are still scaffolding.

### Why centarisone-auth

A token-verification bug that only shows up in one language is worse than a bug that shows up in
every language: it means two services disagree about whether the same request is authorized.
centarisone-auth keeps one contract in [`spec/`](spec/), with JSON test vectors every language
runs against, so Rust, Python, and TypeScript reject the same malformed token, the same
mismatched `state`, and the same unknown `kid` the same way. It wraps centarisone's own protocol
only, not a general-purpose auth framework, the same pattern as
[`voc-libs`](https://github.com/vocteams/voc-libs) but scoped tighter so it can be adopted
outside VOC later without pulling in unrelated shared code.

## Overview

- `spec/<lib>/`: the contract and JSON test vectors every language implementing `<lib>` must
  pass.
- `core`: shared OIDC discovery, JWKS fetch/cache and JWT parsing that `verify` and `pkce` both
  build on. Not meant to be depended on directly by products.
- `verify`: checks a centarisone-issued access token (JWKS at `/oauth/v2/keys`, `iss`, `exp`,
  `aud`) and the claims it carries (`org_id`, `roles`, `permissions`), plus a thin client for
  `/api/v1/authz/check` for conditional/policy decisions. For backend APIs.
- `pkce`: OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot
  hold a secret. First consumer: [`sce-launcher`](https://github.com/vocteams/sce-launcher).
- One implementation per language, each released on its own tag `<language>/<lib>/vX.Y.Z`.

### Naming

Rust crates and the Python distribution use plain `centarisone-<lib>` names (`centarisone-core`,
`centarisone-verify`, `centarisone-pkce`); the Python package is importable as the namespace
package `centarisone.<lib>` so imports read the same shape as the Rust/TS names. The TS packages
are scoped `@vocteams/centarisone-<lib>`, **not** `@centarisone/<lib>`: this repo publishes to
GitHub Packages (`npm.pkg.github.com`), which requires the npm scope to match the GitHub account
that owns the publishing repo, `vocteams`, same as `voc-libs`'s `@vocteams/http`. A `@centarisone`
scope would need either a separate `centarisone` GitHub org/npm org, or publishing to the public
npm registry instead; revisit if this repo is ever spun out under its own org.

## Structure

```
centarisone-auth/
├── spec/<lib>/            contract (*.md) and testcases/*.json      (<lib> = core, verify, pkce)
├── rust/crates/<lib>/     crate centarisone-<lib>
├── python/packages/<lib>/ package centarisone-<lib>, module centarisone.<lib>
└── ts/packages/<lib>/     package @vocteams/centarisone-<lib>
```

## Contributing

Contributions are welcome, and the owner (`@nandahadymulya`) approves every change. Licensed
under MIT: see [LICENSE](LICENSE).

- [Contributing guide](CONTRIBUTING.md)
- [Quality bar](CONSTRAINTS.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Open an issue](https://github.com/vocteams/centarisone-auth/issues)

## Security

Found a vulnerability? Report it privately through [SECURITY.md](SECURITY.md), not as a public
issue.
