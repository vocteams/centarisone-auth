# JWKS cache

The cache a client keeps in front of `jwks_uri`. Every language passes
`testcases/jwks-cache.json`.

Rules:

- A fresh fetch is cached for a bounded TTL. Within the TTL, a lookup for a `kid` present in the
  cached set never re-fetches.
- A lookup for a `kid` **not** in the cached set triggers exactly one re-fetch (key rotation:
  centarisone publishes the new key before it signs with it, but a client may still be holding
  the old set). If the `kid` is in the freshly fetched set, the lookup succeeds.
- If the `kid` is still missing after that one re-fetch, the lookup fails as an unknown key — the
  cache does not retry in a loop, and it does not trust a key it was never told about. A kid
  confirmed missing this way is itself cached: a repeated lookup of the *same* unknown `kid`
  within the TTL window is a cache hit (a confirmed miss), not another re-fetch.
- Once the TTL has elapsed, the next lookup re-fetches even if the `kid` it wants was already in
  the stale set (rotation may have removed it).

## Cases

Each case in `testcases/jwks-cache.json` gives:

- `ttl_secs`: the cache's configured TTL.
- `fetches`: the ordered list of key-id sets the fetcher would return, one per call the cache is
  allowed to make.
- `steps`: in order, `{ "at_secs", "lookup_kid" }` — a lookup at a simulated time offset.

For each step, `expect_fetch_count` is the total number of fetches the cache should have made by
then (inclusive), and `expect_found` says whether `lookup_kid` was resolved.
