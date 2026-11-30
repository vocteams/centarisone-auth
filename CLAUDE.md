# CLAUDE.md

Client libraries for centarisone's auth, in several languages, so any API or app can verify
centarisone tokens/sessions and permissions, or log a user in via OIDC. One cross-language
contract in `spec/`, same pattern as `voc-libs` (`vocteams/voc-libs`), but scoped to centarisone
only so it can be adopted outside VOC later.

> Status: Rust (`core`, `verify`, `pkce`) shipped. Python and TS are still scaffolding. Design:
> [voc-wiki, identity](https://github.com/vocteams/voc-wiki/blob/main/platform/tools/identity.md).

## Modules

- `core`: shared plumbing both modules below need — OIDC discovery, JWKS fetch/cache with
  refresh-on-unknown-`kid`, JWT parsing. Not published on its own tag list to consumers directly;
  `verify` and `pkce` depend on it.
- `verify`: checks a centarisone-issued access token (JWKS, `iss`, `exp`, `aud`) and calls
  `/api/v1/authz/check` for conditional/policy decisions. For backend APIs.
- `pkce`: OIDC Authorization Code + PKCE (S256) client for public/native clients that cannot
  hold a secret. First consumer: `vocteams/sce-launcher` (Rust/egui desktop app).

## Commands

- Rust: `cd rust && cargo fmt --all --check && cargo clippy --workspace --all-targets --all-features -- -D warnings && cargo clippy -p centarisone-core --no-default-features -- -D warnings && cargo test --workspace --all-features && cargo audit`
- Python and TS: not built yet; follow the per-language commands in `vocteams/voc-libs`'s
  `CLAUDE.md` once they land. Python is the one exception to "same as voc-libs" — see below.

## Rules for this repo

- `spec/<lib>/` is the contract. Change it first; every language implementing `<lib>` must pass
  `spec/<lib>/testcases/*.json`. Change test vectors only with a spec version bump.
- A library belongs here only when it wraps centarisone's own protocol (OIDC/SAML discovery,
  token verification, the authz check API) or PKCE for a centarisone-registered client. Product
  domain types, UI and policy stay in the products.
- Framework glue (axum, reqwest, a specific HTTP client) stays behind a feature or a separate
  package; the core of a library depends on none of them.
- Each language releases each library on its own tag: `rust/<lib>/vX.Y.Z`, `python/<lib>/vX.Y.Z`,
  `ts/<lib>/vX.Y.Z`. Never a bare `vX.Y.Z`.
- Names: Rust crate `centarisone-<lib>` in `rust/crates/<lib>`; TS package
  `@vocteams/centarisone-<lib>` in `ts/packages/<lib>` (scope is `@vocteams`, not `@centarisone`:
  GitHub Packages' npm registry requires the scope to match the repo's owning GitHub account, and
  this repo is `vocteams/centarisone-auth` — see README for the full reasoning); Python
  distribution `centarisone-<lib>` in `python/packages/<lib>`, importable as the namespace package
  `centarisone.<lib>` (so `core`/`verify`/`pkce` read the same across languages).
- Python is a single `uv` workspace (`python/pyproject.toml`, `[tool.uv.workspace] members =
  ["packages/core", "packages/verify", "packages/pkce"]`, one `python/uv.lock`), unlike
  `voc-libs`'s independent per-package locks — deliberate, since `verify` and `pkce` both depend
  on `core` and should resolve it the same way locally. The `packages/<lib>` intermediate
  directory matches Rust's `rust/crates/<lib>` and TS's `ts/packages/<lib>`, so all three
  languages share the shape `<lang>/<crates|packages>/<lib>/`. `uv sync`/`uv run`/`uv build`
  only; never `pip install -e` or a poetry/setuptools flow. See `python/README.md`.
- Releases come from release-please only: never edit a library's `version`, its `CHANGELOG.md`
  or `.release-please-manifest.json` by hand, and never push a release tag yourself.
- CI workflows are self-contained (`.github/workflows/*.yml`), not calling
  `vocteams/voc-common-actions`'s reusable workflows: this repo is public, and GitHub does not
  allow a public repository to call a reusable workflow stored in a private one. This includes
  dropping the `tree` job (`tree-gate.yml`'s skip-on-already-tested-tree optimization) for the
  same reason — GitHub-hosted minutes are free and unlimited for a public repo, so each gate just
  runs every time instead.
- A new library, or a new language for one, gets an entry in `release-please-config.json` and
  `.release-please-manifest.json` in the same PR.
- This repo starts **private**. A move to public needs a security review first (PKCE needs no
  embedded client secret, but history must carry no internal-only endpoint or test credential).
- Comments and READMEs in English; comments explain why. Every package has its own short README.

## Boundaries

- Ask first: a new dependency, anything that touches token storage guidance, PKCE state/nonce
  handling, or redirect URI validation — get it wrong here and every consumer inherits it.
- Never: embed a client secret in `pkce` (it targets clients that cannot hold one); invent token
  claims not in centarisone's own contract (`org_id`, `roles`, `permissions`, `organizations`);
  log a token or an authorization code.
