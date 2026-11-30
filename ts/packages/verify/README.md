# @vocteams/centarisone-verify

Verifies a centarisone-issued access token (signature via `@vocteams/centarisone-core`, `typ`,
`iss`, `aud`, `exp`) and calls `POST /api/v1/authz/check` for conditional/policy decisions. For
backend APIs that accept centarisone access tokens.

See `spec/verify/` in the repo root for the behavior contract this package implements.

## Consuming

```bash
pnpm add @vocteams/centarisone-verify
```

Published to GitHub Packages (`npm.pkg.github.com`) on each `ts/verify/vX.Y.Z` tag.
