## What / why

<!-- What does this change, and why. Link the issue it closes, if any. -->

## How it was tested

<!-- Which of rust/python/ts you touched, and the commands you ran locally
     (see this repo's CLAUDE.md for the current command per language). -->

## Checklist

- [ ] PR targets `develop`, not `main` (see [CONTRIBUTING.md](https://github.com/vocteams/centarisone-auth/blob/develop/CONTRIBUTING.md))
- [ ] PR title follows Conventional Commits (`feat`, `fix`, `docs`, `ci`, `chore`, scoped to the
      library touched, e.g. `fix(pkce): ...`)
- [ ] If `spec/<lib>/` changed: the spec version was bumped and every language's test vectors
      were updated to match
- [ ] If a new library, or a new language for an existing one, was added: it has an entry in
      that language's `release-please-config.json` and `.release-please-manifest.json`
- [ ] No client secret, token, or authorization code is logged or embedded (`pkce` especially:
      it targets clients that cannot hold a secret)
- [ ] No new token claim was invented outside centarisone's own contract (`org_id`, `roles`,
      `permissions`, `organizations`)
