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

Rust, Python and TypeScript all pass the same JSON test vectors in [`spec/`](spec/), so a
malformed token, a mismatched `state`, or an unknown `kid` is rejected the same way in every
language, with no risk of one service quietly disagreeing with another.

- `core`: OIDC discovery, JWKS fetch/cache and JWT parsing that `verify` and `pkce` build on. Not
  meant to be used directly by products.
- `verify`: checks a centarisone access token (JWKS at `/oauth/v2/keys`, `iss`, `exp`, `aud`, and
  claims like `org_id`, `roles`, `permissions`), plus a thin client for `/api/v1/authz/check`.
  For backend APIs.
- `pkce`: OIDC Authorization Code + PKCE (S256) for clients that cannot hold a secret. The
  `state`/`code_verifier` come from a CSPRNG, the callback compares them in constant time, and a
  mismatched `state` or `nonce` is a hard failure, never a warning. First consumer:
  [`sce-launcher`](https://github.com/vocteams/sce-launcher).

It wraps only centarisone's own protocol, not a general-purpose auth framework, and none of the
three libraries ever logs a token, code, or secret. Each ships independently, one tag per
language per library: `<language>/<lib>/vX.Y.Z`.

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
