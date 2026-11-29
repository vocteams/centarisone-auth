# PKCE S256 challenge

Deriving a `code_challenge` from a `code_verifier`, RFC 7636 §4.1–4.2. Every language passes
`testcases/pkce-challenge.json`.

- `code_verifier`: 43–128 characters from `[A-Za-z0-9-._~]` (RFC 7636 §4.1), generated with a
  CSPRNG, never reused across an authorization attempt.
- `code_challenge = BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`, no padding.
- `code_challenge_method` is always `S256` — plain is never offered, since every centarisone
  public client can do S256 (RFC 7636 §4.3 only allows plain as a fallback for clients that
  can't, which none of ours are).

## Cases

`testcases/pkce-challenge.json` carries the RFC 7636 Appendix B test vector, plus a boundary
case at each length limit.
