# @vocteams/centarisone-pkce

OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot hold a
secret (for example `vocteams/sce-launcher`). No client secret anywhere in this package.

See `spec/pkce/` in the repo root for the behavior contract this package implements.

## Consuming

```bash
pnpm add @vocteams/centarisone-pkce
```

Published to GitHub Packages (`npm.pkg.github.com`) on each `ts/pkce/vX.Y.Z` tag.
