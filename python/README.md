# python

Planned packages, one directory each (not a workspace, same as `vocteams/voc-libs`'s `python/`).
PyPI has no scopes, so the distribution name stays flat (`centarisone-<lib>`); the importable
module is the namespace package `centarisone.<lib>` instead of `centarisone_<lib>`, so imports
read the same shape as the Rust crate and TS package names:

- `core/` → dist `centarisone-core`, module `centarisone.core`
- `verify/` → dist `centarisone-verify`, module `centarisone.verify`
- `pkce/` → dist `centarisone-pkce`, module `centarisone.pkce`

No `pyproject.toml` yet — this is scaffolding, not an implementation.
