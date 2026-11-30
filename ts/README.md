# ts

A pnpm workspace, packages under `packages/`. Scope is `@vocteams`, not `@centarisone`:
GitHub Packages' npm registry requires the scope to match the GitHub account that owns this
repo (see root README, "Naming") — revisit if this repo ever moves to its own org.

- `packages/core` → `@vocteams/centarisone-core`
- `packages/verify` → `@vocteams/centarisone-verify`
- `packages/pkce` → `@vocteams/centarisone-pkce`

Commands: `pnpm install --frozen-lockfile` from `ts/` installs the whole workspace; `pnpm -r
run build` / `pnpm -r run test` build and test every member.
