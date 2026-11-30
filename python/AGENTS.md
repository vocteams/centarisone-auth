# python/AGENTS.md

Commands: `cd python && uv sync --locked && uv run ruff format --check . && uv run ruff check . && uv run pytest`

A single `uv` workspace (`python/pyproject.toml`, `[tool.uv.workspace] members =
["packages/core", "packages/verify", "packages/pkce"]`, one `python/uv.lock`) rather than
independent per-package locks, since `verify` and `pkce` both depend on `core` and should
resolve it the same way locally. `uv sync`/`uv run`/`uv build` only; never `pip install -e` or a
poetry/setuptools flow.

See [`python/README.md`](README.md) for the workspace layout and [root `AGENTS.md`](../AGENTS.md)
for the rules shared across all three languages.
