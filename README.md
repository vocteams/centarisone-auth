<div align="center">

[![License](https://img.shields.io/github/license/vocteams/centarisone-auth?style=flat&colorA=000000&colorB=000000)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/vocteams/centarisone-auth?style=flat&colorA=000000&colorB=000000)](https://github.com/vocteams/centarisone-auth/stargazers)

<p>
  <a href="https://github.com/vocteams/centarisone-auth/issues">Issues</a>
  ·
  <a href="SECURITY.md">Security</a>
</p>

</div>

# Centarisone Auth

Client libraries for [`centarisone`](https://github.com/vocteams/centarisone)'s auth, so an API
or app in any language can verify its tokens/sessions and permissions, or log a user in through
its OIDC provider with PKCE.

### Why Centarisone Auth

- **One contract, enforced everywhere**: Rust, Python and TypeScript all pass the same JSON test
  vectors in [`spec/`](spec/), so a malformed token, a mismatched `state`, or an unknown `kid` is
  rejected the same way in every language — no silent disagreement between services.
- **Narrow, auditable scope**: wraps only centarisone's own protocol (OIDC discovery, JWKS, the
  authz-check API, PKCE), not a general-purpose auth framework pulling in unrelated shared code.
- **PKCE done safely**: CSPRNG-generated `state`/`code_verifier`, constant-time comparison on
  callback, and a mismatched `state` or `nonce` is a hard failure, never a warning.
- **No secrets to leak**: `pkce` never embeds a client secret (it targets clients that can't
  hold one), and no token, code or secret is ever logged.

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

## Contributing

Contributions are welcome, and the owner approves every change (see
[CODEOWNERS](.github/CODEOWNERS)). Licensed under MIT: see [LICENSE](LICENSE).

- [Contributing guide](CONTRIBUTING.md)
- [Quality bar](CONSTRAINTS.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Open an issue](https://github.com/vocteams/centarisone-auth/issues)

## Security

Found a vulnerability? Report it privately through [SECURITY.md](SECURITY.md), not as a public
issue.
