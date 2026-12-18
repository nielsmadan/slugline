from __future__ import annotations

import os
import subprocess
import tarfile
import tomllib
from pathlib import Path

RUST = Path(__file__).resolve().parents[1]
REPO = RUST.parent


def main() -> None:
    version = tomllib.loads((RUST / "Cargo.toml").read_text())["package"]["version"]
    target = REPO / ".cache" / "package-qa-target"
    subprocess.run(
        ["cargo", "package", "--allow-dirty", "--locked", "--target-dir", str(target)],
        cwd=RUST,
        env=os.environ,
        check=True,
        timeout=600,
    )
    archive = target / "package" / f"slugline-{version}.crate"
    prefix = f"slugline-{version}/"
    with tarfile.open(archive) as package:
        names = set(package.getnames())
        license_member = package.extractfile(prefix + "LICENSE")
        assert license_member is not None
        assert license_member.read() == (RUST / "LICENSE").read_bytes()
    for required in ("Cargo.toml", "Cargo.lock", "README.md", "src/lib.rs"):
        assert prefix + required in names, f"{required} missing from the package"
    leaked = [
        n
        for n in names
        if "/.cache/" in n
        or "/scripts/" in n
        or n.endswith((".DS_Store", "/Justfile"))
    ]
    assert not leaked, f"unexpected files packaged: {leaked}"
    print(f"{archive.name}: ok")


if __name__ == "__main__":
    main()
