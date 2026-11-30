# @vocteams/centarisone-core

Shared plumbing for `@vocteams/centarisone-verify` and `@vocteams/centarisone-pkce`: OIDC
discovery document parsing, a JWKS cache with refresh-on-unknown-`kid`, and pure RS256 JWT
signature verification. Not meant to be used directly by products.

Kept free of any particular HTTP client: `CachedJwks` takes an injected fetch function, so the
pure parsing/crypto here stays testable with fixture JSON and no network.

See `spec/core/` in the repo root for the behavior contract this package implements.

## Consuming

```bash
pnpm add @vocteams/centarisone-core
```

Published to GitHub Packages (`npm.pkg.github.com`) on each `ts/core/vX.Y.Z` tag.
