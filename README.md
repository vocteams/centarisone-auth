# centarisone-libs

Client libraries for [`centarisone`](https://github.com/vocteams/centarisone)'s auth, so an API
or app in any language can verify its tokens/sessions and permissions, or log a user in through
its OIDC provider with PKCE. One folder per language, and one `spec/` that is the contract for
all of them — same pattern as [`voc-libs`](https://github.com/vocteams/voc-libs), but scoped to
centarisone so it can be adopted outside VOC later without pulling in unrelated shared code.

> Status: scaffolding only, no module released yet. Plan: see this repo's mission report in the
> session that created it, and [voc-wiki, identity](https://github.com/vocteams/voc-wiki/blob/main/platform/tools/identity.md).

## Overview

- `spec/<lib>/`: the contract and JSON test vectors every language implementing `<lib>` must
  pass.
- `verify`: checks a centarisone-issued access token (JWKS at `/oauth/v2/keys`, `iss`, `exp`,
  `aud`) and the claims it carries (`org_id`, `roles`, `permissions`), plus a thin client for
  `/api/v1/authz/check` for conditional/policy decisions. For backend APIs.
- `pkce`: OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot
  hold a secret. First consumer: [`sce-launcher`](https://github.com/vocteams/sce-launcher).
- One implementation per language, each released on its own tag `<language>/<lib>/vX.Y.Z`.

## Structure

```
centarisone-libs/
├── spec/<lib>/            contract (*.md) and testcases/*.json
├── rust/crates/<lib>/     crate centarisone-<lib>
├── python/<lib>/          package centarisone-<lib>
└── ts/packages/<lib>/     package @vocteams/centarisone-<lib>
```

## Contributing

[Contributing](CONTRIBUTING.md) · [Constraints](CONSTRAINTS.md)
