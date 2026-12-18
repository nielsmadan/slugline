import re
import sys
from pathlib import Path

if len(sys.argv) != 2 or re.fullmatch(r"(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*)){2}", sys.argv[1]) is None:
    raise SystemExit("usage: prepare_release.py MAJOR.MINOR.PATCH")
version = sys.argv[1]
path = Path("rust/Cargo.toml")
content, count = re.subn(
    r'(^\[package\]\n(?:[^\[\n].*\n)*?)version = "[^"]+"$',
    rf'\g<1>version = "{version}"',
    path.read_text(),
    flags=re.MULTILINE,
)
if count != 1:
    raise SystemExit(f"Expected one version reference in {path}.")
path.write_text(content)
