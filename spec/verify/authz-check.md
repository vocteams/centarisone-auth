# Authz check

A thin client for `POST /api/v1/authz/check`, for conditional/policy decisions a plain claim
check can't make. Every language passes `testcases/authz-check.json`.

Request: `Authorization: Bearer <user access token>`, JSON body
`{"permission", "resource": {"type", "id", "attributes"}, "context"}`.

Response: the `voc-http` envelope (`vocteams/voc-libs`'s `spec/http/envelope.md`) wraps the
decision in `data`. Both an allow and a deny are HTTP `200`:

```json
{ "code": "SUCCESS", "message": "Request successful", "data": { "allowed": true, "reason": "role", "by": "manager" }, "errors": [] }
```

- `data.allowed`: `bool`.
- `data.reason`: one of `role`, `policy`, `denied_by_policy`, `no_grant`.
- `data.by`: present when `reason` is `role` or `policy` (the role key or policy name); absent
  otherwise.

Non-200 is never a decision, always a rejection of the *call itself*:

- `401`: the bearer token is invalid or expired.
- `403`: the token has no organization selected, or access to that organization has ended.
- Anything else (5xx, a malformed envelope): an unexpected-response error, not a `Decision`.

## Cases

Each case in `testcases/authz-check.json` gives the HTTP `status` and raw `body` the server
returned, and either `outcome: "decision"` with the expected `allowed`/`reason`/`by`, or
`outcome: "rejected"` with a `reason` of `unauthorized` (401), `forbidden` (403), or
`unexpected` (anything else, including a 200 whose envelope doesn't parse).
