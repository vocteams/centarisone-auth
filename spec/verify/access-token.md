# Access token verification

What `verify_access_token` must accept or reject, given a JWK Set and a configured issuer. Every
language passes `testcases/access-token.json`. This sits directly on top of
`spec/core/jwt-verify.md`'s signature check and adds the business rules a centarisone access
token must satisfy.

A token is accepted, and its claims (`spec/README.md` / `centarisone`'s `AccessClaims`:
`iss, sub, aud, exp, iat, jti, client_id, scope, sid, email?, name?, org_id?, roles[],
permissions[]`) returned, only when **all** of:

1. The signature verifies against the configured JWKS (unknown `kid` ⇒ reject; one refresh is
   attempted first, per `spec/core/jwks-cache.md`).
2. The JWT header's `typ` is exactly `"at+jwt"` (RFC 9068) — an ID token or any other token type
   must not be accepted here, even if otherwise well-formed and validly signed.
3. `iss` equals the issuer this verifier was configured with (not just "is a valid issuer
   string" — the exact configured value).
4. `exp` is in the future relative to the time the check runs.

Any other case is a rejection, with a reason a caller can branch on: `signature` (core's
`unknown_kid` / `unsupported_alg` / `bad_signature` / `malformed`, all collapsed — a caller does
not need the subtype to decide "reject"), `wrong_typ`, `wrong_issuer`, `expired`.

## Cases

Each case in `testcases/access-token.json` gives `jwks` (reused per case or shared — see the
file), `configured_issuer`, `now` (unix seconds, so `exp` checks are deterministic), a `token`,
and either `outcome: "ok"` with the expected `claims`, or `outcome: "rejected"` with `reason`.
