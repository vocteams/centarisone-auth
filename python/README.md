# python

A `uv` workspace (Astral), not independent per-package projects. `core`, `verify` and `pkce`
share one workspace lock, since `verify` and `pkce` both depend on `core` and should resolve it
the same way during local dev. Members live under `packages/`, matching Rust's `rust/crates/<lib>`
and TS's `ts/packages/<lib>` so all three languages share the shape
`<lang>/<crates|packages>/<lib>/`:

```
python/
├── pyproject.toml                 # workspace root: [tool.uv.workspace]
│                                  #   members = ["packages/core", "packages/verify", "packages/pkce"]
├── uv.lock                        # one lockfile for the whole workspace
└── packages/
    ├── core/pyproject.toml    → dist centarisone-core, module centarisone.core
    ├── verify/pyproject.toml  → dist centarisone-verify, module centarisone.verify
    └── pkce/pyproject.toml    → dist centarisone-pkce, module centarisone.pkce
```

PyPI has no scopes, so each distribution name stays flat (`centarisone-<lib>`); the importable
module is the namespace package `centarisone.<lib>` instead of `centarisone_<lib>`, so imports
read the same shape as the Rust crate and TS package names. The package's own directory stays
`packages/<lib>` only as a path; the release tag is still the flat `python/<lib>/vX.Y.Z` —
same as Rust's `rust/<lib>/vX.Y.Z` tag despite living in `rust/crates/<lib>/`.

Commands: `uv sync` from `python/` syncs the whole workspace; `uv run --package
centarisone-<lib> pytest` or `cd python/packages/<lib> && uv run pytest` runs one member; `uv
build --package centarisone-<lib>` builds its wheel/sdist. No `pip install -e` or manual
`poetry`/`setuptools` flow.

Publishing: not wired. Consumers pin the git tag directly (see each package's README). If this
ever goes to PyPI, still an open question whether that's `uv publish` or `uv build` + `twine
upload`.
