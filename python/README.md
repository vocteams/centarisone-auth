# python

A `uv` workspace (Astral), not independent per-package projects like `vocteams/voc-libs`'s
`python/` (each of its packages has its own `uv.lock`). Here `core`, `verify` and `pkce` share
one workspace lock, since `verify` and `pkce` both depend on `core` and should resolve it the
same way during local dev. Members live under `packages/`, matching Rust's `rust/crates/<lib>`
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

Commands (once a member exists): `uv sync` from `python/` syncs the whole workspace;
`uv run --package centarisone-<lib> pytest` or `cd python/packages/<lib> && uv run pytest` runs
one member; `uv build --package centarisone-<lib>` builds its wheel/sdist. No `pip install -e`
or manual `poetry`/`setuptools` flow.

Publishing (open question, decide when CI for this module is actually wired): `uv publish`
(uv's own PyPI upload) vs. `uv build` + `twine upload` — pick whichever the CI tooling
(`voc-common-actions`, once it has a Python-publish workflow) ends up standardizing on; nothing
here depends on the choice yet since no package has a release workflow.

No `pyproject.toml` exists yet anywhere in this tree — this is still scaffolding, not an
implementation.
