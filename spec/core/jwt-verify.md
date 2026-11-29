# JWT signature verification

The pure, network-free half of token checking: given a JWK Set and a compact JWT, does the
signature verify under RS256 with the key named by the JWT's `kid` header? Every language
passes `testcases/jwt-verify.json`.

`core` only checks the signature and the algorithm here — not `exp`, `iss`, `typ`, or any other
claim. Those are a caller's business rule (`centarisone-verify` and `centarisone-pkce` apply
them), because what counts as valid differs by token type (access token vs. ID token) and this
crate must stay reusable for both.

Outcomes:

- `ok`: the header names a `kid` present in the JWK Set, `alg` is `RS256`, and the signature
  verifies against that key. The decoded claims are returned.
- `unknown_kid`: no key in the set has that `kid`.
- `unsupported_alg`: the header's `alg` is not `RS256` (centarisone only ever signs `RS256`; a
  client that accepted another algorithm here would open an algorithm-confusion hole).
- `bad_signature`: the `kid` and `alg` match a key, but the signature does not verify (tampered
  payload, tampered signature, or signed by a different key than the one the `kid` claims).
- `malformed`: the token is not three base64url segments, or a segment is not valid JSON/base64.

## Fixture key

`testcases/jwt-verify.json` carries one JWK Set (`jwks`) with two RS256 keys, `kid` `"test-1"`
and `"test-2"`. Every token in the fixture is signed by a fixed TEST private key that exists
only to mint these fixtures (regenerate with `cargo run -p centarisone-core --example
gen_fixtures`, from `rust/`) — never a production key, and the private key itself is not in the
fixture, only the public JWK Set and the resulting tokens.

## Cases

Each case gives a `token` (compact JWT string) and either `claims` (the expected decoded payload,
case `outcome: "ok"`) or just `outcome` for a rejection (`unknown_kid` / `unsupported_alg` /
`bad_signature` / `malformed`).
