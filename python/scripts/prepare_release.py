from __future__ import annotations

import re
import sys
from pathlib import Path


def _replace_once(path: Path, pattern: str, replacement: str) -> str:
    content, count = re.subn(
        pattern, replacement, path.read_text(encoding="utf-8"), flags=re.MULTILINE
    )
    if count != 1:
        raise SystemExit(f"Expected one version reference in {path}, found {count}.")
    return content


def main() -> int:
    if (
        len(sys.argv) != 2
        or re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", sys.argv[1]) is None
    ):
        raise SystemExit("usage: prepare_release.py MAJOR.MINOR.PATCH")
    version = sys.argv[1]
    targets = [
        (
            Path("python/pyproject.toml"),
            r'(^\[project\]\n(?:[^\[\n].*\n)*?)version = "[^"]+"$',
            rf'\g<1>version = "{version}"',
        ),
        (
            Path("python/native/Cargo.toml"),
            r'(^\[package\]\n(?:[^\[\n].*\n)*?)version = "[^"]+"$',
            rf'\g<1>version = "{version}"',
        ),
    ]
    prepared = [(path, _replace_once(path, pattern, repl)) for path, pattern, repl in targets]
    for path, content in prepared:
        path.write_text(content, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
