# Slugline for Python

`python/` is a PyO3 (`abi3-py311`) + `maturin` binding over `../rust`, not a separate parser port.
Changes to `rust/` must keep the Python checks green.

## Commands

- `just check`: builds the editable extension via `maturin develop`, then runs Ruff format/lint,
  strict mypy, Cargo fmt/clippy on `python/native/`, and pytest (with `SLUGLINE_REQUIRE_FIXTURES=1`).
- `just check-package`: builds a release wheel, inspects its contents, installs it in a fresh venv,
  and runs a typed consumer probe + strict mypy against it.
- `just format`, `just lint`, `just test`, `just build`, `just lock`.
- `just release python --dry-run` (from repo root) previews a release. See the root `AGENTS.md` for
  the release steps and who may release.

## Conventions

- Target Python 3.11+, Ruff at 100 columns, strict mypy, frozen dataclasses (`slots=True`), `StrEnum`s.
- Keep caches under repository `.cache/` (`check.py` configures `UV_CACHE_DIR` and `CARGO_HOME`).
- Library calls release the GIL on filesystem/SQLite I/O, never print, and never touch real user
  session stores in tests.
- All shared fixtures in `../spec/fixtures/` must run and pass (`tests/test_conformance.py`).
