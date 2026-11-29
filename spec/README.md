# spec

The cross-language contract, same convention as `vocteams/voc-libs`'s `spec/`. Each `<lib>/`
holds the behavior as Markdown and the shared test vectors every language implementation must
pass, in `<lib>/testcases/*.json`. Change the spec first; change vectors only with a spec version
bump.

Planned:

- `core/`: OIDC discovery document parsing, JWKS cache/refresh-on-unknown-`kid`, JWT
  decode/signature-check primitives shared by `verify` and `pkce`.
- `verify/`: token/claim verification rules (signature, `iss`, `exp`, `kid` rotation, the
  `authz/check` request/response shape) against fixed JWTs and JWKS fixtures.
- `pkce/`: the Authorization Code + PKCE flow (challenge derivation, `state`/`nonce` checks,
  token exchange) against fixed authorization/token responses.

Not written yet — this is scaffolding for the modules planned in this repo's mission report.
