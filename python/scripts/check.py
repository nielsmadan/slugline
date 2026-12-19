from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
CACHE = REPOSITORY / ".cache"


def _uv() -> str:
    found = shutil.which("uv")
    if found is None:
        raise SystemExit("uv is required on PATH")
    return found


def _env() -> dict[str, str]:
    env = os.environ.copy()
    dirs = {
        "UV_CACHE_DIR": CACHE / "uv",
        "UV_PYTHON_INSTALL_DIR": CACHE / "python",
        "UV_TOOL_DIR": CACHE / "uv-tools",
        "UV_TOOL_BIN_DIR": CACHE / "uv-bin",
        "CARGO_HOME": CACHE / "cargo-home",
        "XDG_CACHE_HOME": CACHE,
        "PYTHONPYCACHEPREFIX": CACHE / "pycache",
        "TMPDIR": CACHE / "tmp",
        "TMP": CACHE / "tmp",
        "TEMP": CACHE / "tmp",
    }
    for key, path in dirs.items():
        path.mkdir(parents=True, exist_ok=True)
        env[key] = str(path)
    venv = ROOT / ".venv"
    env["UV_PROJECT_ENVIRONMENT"] = str(venv)
    env["VIRTUAL_ENV"] = str(venv)
    env.pop("CONDA_PREFIX", None)
    env["UV_PYTHON"] = env.get("UV_PYTHON", "3.11")
    env["SLUGLINE_REQUIRE_FIXTURES"] = env.get("SLUGLINE_REQUIRE_FIXTURES", "1")
    return env


def _run(args: list[str], *, cwd: Path = ROOT, env: dict[str, str] | None = None) -> None:
    result = subprocess.run(args, cwd=cwd, env=env, check=False)
    if result.returncode != 0:
        raise SystemExit(result.returncode)


def _venv_bin(name: str) -> str:
    return str(ROOT / ".venv" / "bin" / name)


def _ensure_venv(env: dict[str, str]) -> None:
    _run([_uv(), "sync", "--locked", "--no-install-project", "--group", "dev"], env=env)


def _develop(env: dict[str, str]) -> None:
    _ensure_venv(env)
    _run(
        [
            _venv_bin("maturin"),
            "develop",
            "--manifest-path",
            str(ROOT / "native" / "Cargo.toml"),
            "--locked",
        ],
        env=env,
    )


def _static_checks(env: dict[str, str]) -> None:
    _run([_venv_bin("ruff"), "format", "--check", "src", "tests", "scripts"], env=env)
    _run([_venv_bin("ruff"), "check", "src", "tests", "scripts"], env=env)
    _run([_venv_bin("mypy")], env=env)
    _run(
        ["cargo", "fmt", "--manifest-path", str(ROOT / "native" / "Cargo.toml"), "--", "--check"],
        env=env,
    )


def _native_lints(env: dict[str, str]) -> None:
    _run(
        [_venv_bin("python"), "-m", "mypy.stubtest", "slugline._native"],
        env=env,
    )
    _run(
        [
            "cargo",
            "clippy",
            "--manifest-path",
            str(ROOT / "native" / "Cargo.toml"),
            "--locked",
            "--all-targets",
            "--features",
            "pyo3/extension-module",
            "--",
            "-D",
            "warnings",
        ],
        env=env,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Slugline Python checks.")
    parser.add_argument(
        "action",
        choices=(
            "sync",
            "lock",
            "format",
            "lint-static",
            "lint",
            "test",
            "check",
            "build",
            "check-package",
        ),
    )
    args = parser.parse_args()
    env = _env()

    if args.action == "sync":
        _develop(env)
    elif args.action == "lock":
        _run([_uv(), "lock"], env=env)
    elif args.action == "format":
        _ensure_venv(env)
        _run([_venv_bin("ruff"), "format", "src", "tests", "scripts"], env=env)
        _run(["cargo", "fmt", "--manifest-path", str(ROOT / "native" / "Cargo.toml")], env=env)
    elif args.action == "lint-static":
        _ensure_venv(env)
        _static_checks(env)
    elif args.action == "lint":
        _develop(env)
        _static_checks(env)
        _native_lints(env)
    elif args.action == "test":
        _develop(env)
        _run([_venv_bin("pytest")], env=env)
    elif args.action == "check":
        _develop(env)
        _static_checks(env)
        _native_lints(env)
        _run([_venv_bin("pytest")], env=env)
    elif args.action == "build":
        _ensure_venv(env)
        out = ROOT / "dist"
        out.mkdir(parents=True, exist_ok=True)
        _run(
            [
                _venv_bin("maturin"),
                "build",
                "--release",
                "--manifest-path",
                str(ROOT / "native" / "Cargo.toml"),
                "--out",
                str(out),
                "--locked",
            ],
            env=env,
        )
    elif args.action == "check-package":
        _ensure_venv(env)
        _run([sys.executable, str(ROOT / "scripts" / "package_qa.py")], env=env)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
