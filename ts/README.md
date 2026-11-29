# ts

Planned pnpm workspace packages under `packages/` (as `vocteams/voc-libs`'s `ts/`). Scope is
`@vocteams`, not `@centarisone`: GitHub Packages' npm registry requires the scope to match the
GitHub account that owns this repo (see root README, "Naming") — revisit if this repo ever moves
to its own org.

- `packages/core` → `@vocteams/centarisone-core`
- `packages/verify` → `@vocteams/centarisone-verify`
- `packages/pkce` → `@vocteams/centarisone-pkce`

No `package.json`/`pnpm-workspace.yaml` yet — this is scaffolding, not an implementation.
