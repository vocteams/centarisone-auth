# Loopback redirect URI

A native/public client's redirect URI picks a port the OS assigns at login time (RFC 8252
§7.3, §8.3), so the URI this crate builds and the one `centarisone` has registered differ only
in port. Every language passes `testcases/redirect-uri.json` — the same rule `centarisone`
enforces server-side (`src/modules/application/model.rs`), so a client here never builds a
request centarisone will then reject (or, worse, assumes will be accepted when it won't).

A `requested` URI is allowed against a `registered` one when:

- They are identical, or
- Both use scheme `http`, both hosts are the **same loopback IP literal** (`127.0.0.1` or
  `::1`), and every other part (path, query, fragment) is identical — only the port may differ.

The literal hostname `localhost` gets **no** such exception: it may resolve to something other
than loopback depending on the OS/resolver (RFC 8252 §8.3), so this crate's own
`begin_login`/authorize-URL builder must use `127.0.0.1` (or `::1`), never the name `localhost`,
for its own loopback redirect — and the comparison rule above does not widen a `localhost` URI
either.

## Cases

Each case in `testcases/redirect-uri.json` gives `registered` and `requested` and the expected
`allowed: bool`.
