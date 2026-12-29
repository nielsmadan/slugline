from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPOSITORY = ROOT.parent
CACHE = REPOSITORY / ".cache"

PROBE = """
from __future__ import annotations
import json
import tempfile
from pathlib import Path
import slugline
from slugline.usage import (
    ExclusionMatches, UsageAdmission, UsageCode, UsageCounterScope, UsageExclusionRead,
    UsageKind, UsageRead, UsageSource, read_usage, read_usage_with_exclusions,
)

assert slugline.SCHEMA_VERSION == 1
assert slugline.TAIL_CHECK_BYTES == 4096

with tempfile.TemporaryDirectory() as tmp:
    home = Path(tmp)
    transcript = home / ".claude" / "projects" / "demo" / "s1.jsonl"
    transcript.parent.mkdir(parents=True, exist_ok=True)
    transcript.write_text(
        json.dumps(
            {
                "type": "user",
                "uuid": "u1",
                "sessionId": "s1",
                "timestamp": "2026-08-10T10:00:00Z",
                "message": {"role": "user", "content": "hello from wheel"},
            }
        )
        + "\\n",
        encoding="utf-8",
    )
    ctx = slugline.DiscoveryContext(
        roots=slugline.resolve_roots(home, {}),
        now_ms=1_786_400_000_000,
    )
    listed = slugline.list_sessions(ctx)
    assert len(listed.sessions) == 1
    assert listed.sessions[0].title == "hello from wheel"
    read = slugline.read_session(ctx, "claude:s1")
    assert read.complete is True
    assert read.transcript is not None
    assert [e.origin for e in read.transcript.entries] == [slugline.EntryOrigin.HUMAN]
    tail = slugline.read_from_offset(slugline.Agent.CLAUDE, transcript, now_ms=1_786_400_000_000)
    assert len(tail.entries) == 1

    codex = home.resolve() / "codex"
    log = (codex / "sessions/2026/12/20" /
           "rollout-2026-12-20T23-58-00-11111111-1111-4111-8111-111111111111.jsonl")
    log.parent.mkdir(parents=True)
    rows = [{"type": "session_meta", "payload": {"id": "exact-id"}}]
    for seconds, observed in [(0, 100), (1, 3)]:
        rows.append({
            "type": "event_msg",
            "timestamp": f"2026-12-20T23:59:0{seconds}Z",
            "payload": {
                "type": "token_count",
                "info": {"total_token_usage": {"input_tokens": observed, "cached_input_tokens": 0}},
            },
        })
    log.write_text("".join(json.dumps(row) + "\\n" for row in rows), encoding="utf-8")
    admitted = UsageSource(slugline.Agent.CODEX, codex, UsageAdmission.EXCLUSIVE)
    usage: UsageRead = read_usage([admitted])
    assert usage.complete
    assert [fact.counts.input_tokens for fact in usage.facts] == [100, 3]
    assert [fact.record_line for fact in usage.facts] == [2, 3]
    assert [fact.session.id for fact in usage.facts] == ["exact-id", "exact-id"]
    assert usage.facts[0].counts.cache_read_input_tokens == 0
    assert usage.facts[0].counts.output_tokens is None
    assert usage.facts[0].kind is UsageKind.CUMULATIVE
    series = usage.facts[0].counter_series
    assert series is not None and series.scope is UsageCounterScope.REPORTED_SESSION_IN_SOURCE
    assert series == usage.facts[1].counter_series
    refused = read_usage([
        admitted,
        UsageSource(slugline.Agent.PI, home / "shared", UsageAdmission.MIXED_OR_UNKNOWN),
    ])
    assert refused.facts == () and not refused.complete
    assert refused.coverage[0].diagnostics[0].code is UsageCode.CONFLICTING_ADMISSION
    assert refused.coverage[1].diagnostics[0].code is UsageCode.MIXED_OR_UNKNOWN
    exclude_file = home / "exclude.json"
    exclude_file.write_text(
        json.dumps({"version": 1, "sessions": [], "paths": [str(log)]}), encoding="utf-8"
    )
    held = read_usage([admitted], exclude_file=exclude_file)
    assert held.facts == () and not held.complete
    assert held.coverage[0].diagnostics[0].code is UsageCode.EXCLUDED
    report: UsageExclusionRead = read_usage_with_exclusions([admitted], exclude_file)
    assert report.read == held
    assert report.matches == ExclusionMatches(entries=(str(log),), folders=False, left_out=True)
    assert report.unmatched == ()
    overlapping = read_usage([admitted, admitted])
    assert overlapping.facts == () and not overlapping.complete
    assert [row.diagnostics[0].code for row in overlapping.coverage] == [
        UsageCode.CONFLICTING_ADMISSION, UsageCode.CONFLICTING_ADMISSION,
    ]
"""


def _run(args: list[str], *, cwd: Path, env: dict[str, str]) -> None:
    result = subprocess.run(args, cwd=cwd, env=env, check=False)
    if result.returncode != 0:
        raise SystemExit(result.returncode)


def _check_wheel(wheel: Path, *, require_manylinux2014: bool) -> None:
    if "-cp311-abi3-" not in wheel.name:
        raise SystemExit(f"expected cp311-abi3 wheel tag, got {wheel.name}")
    if (
        sys.platform.startswith("linux")
        and require_manylinux2014
        and ("manylinux_2_17_" not in wheel.name and "manylinux2014_" not in wheel.name)
    ):
        raise SystemExit(
            f"Linux wheel must target manylinux2014 / manylinux_2_17, got {wheel.name}"
        )
    with zipfile.ZipFile(wheel) as archive:
        names = set(archive.namelist())
        required = {
            "slugline/__init__.py",
            "slugline/py.typed",
            "slugline/_native.pyi",
            "slugline/models.py",
            "slugline/errors.py",
            "slugline/usage.py",
        }
        missing = sorted(required - names)
        if missing:
            raise SystemExit(f"wheel {wheel.name} missing required files: {missing}")
        if not any(
            name.startswith("slugline/_native") and name.endswith((".so", ".pyd")) for name in names
        ):
            raise SystemExit(f"wheel {wheel.name} missing compiled _native extension")
        metadata_files = [name for name in names if name.endswith(".dist-info/METADATA")]
        if len(metadata_files) != 1:
            raise SystemExit(f"wheel {wheel.name} missing METADATA")
        metadata = archive.read(metadata_files[0]).decode("utf-8")
        if "Requires-Python: >=3.11" not in metadata:
            raise SystemExit(f"wheel {wheel.name} missing Requires-Python >=3.11")
        if "License-Expression: MIT" not in metadata and "License: MIT" not in metadata:
            raise SystemExit(f"wheel {wheel.name} missing MIT license metadata")


def _probe_wheel(uv: str, wheel: Path, py_version: str, tmp: Path, env: dict[str, str]) -> None:
    venv = tmp / f"venv-{py_version}"
    _run([uv, "venv", "--python", py_version, str(venv)], cwd=tmp, env=env)
    venv_python = venv / "bin" / "python"
    _run(
        [uv, "pip", "install", "--python", str(venv_python), str(wheel), "mypy==2.4.1"],
        cwd=tmp,
        env=env,
    )
    probe_path = tmp / "probe.py"
    probe_path.write_text(PROBE, encoding="utf-8")
    _run([str(venv_python), str(probe_path)], cwd=tmp, env=env)
    _run([str(venv / "bin" / "mypy"), "--strict", str(probe_path)], cwd=tmp, env=env)


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify built slugline Python wheels.")
    parser.add_argument(
        "--dist", type=Path, help="Verify prebuilt wheel(s) in DIR instead of building"
    )
    parser.add_argument(
        "--require-manylinux2014",
        action="store_true",
        help="Require Linux wheels to carry manylinux_2_17 / manylinux2014 tags",
    )
    parser.add_argument(
        "--metadata-only",
        action="store_true",
        help="Inspect wheel tags and metadata without installing (for cross-compiled wheels)",
    )
    args = parser.parse_args()

    uv = shutil.which("uv")
    if uv is None:
        raise SystemExit("uv is required on PATH")

    tmp_root = CACHE / "tmp"
    tmp_root.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["UV_CACHE_DIR"] = str(CACHE / "uv")
    env["CARGO_HOME"] = str(CACHE / "cargo-home")
    env["TMPDIR"] = str(tmp_root)
    env.pop("VIRTUAL_ENV", None)
    env.pop("CONDA_PREFIX", None)
    primary_py = env.get("UV_PYTHON", "3.11")

    with tempfile.TemporaryDirectory(dir=tmp_root) as tmp_raw:
        tmp = Path(tmp_raw)
        if args.dist is not None:
            dist = args.dist.resolve()
        else:
            maturin = ROOT / ".venv" / "bin" / "maturin"
            if not maturin.is_file():
                raise SystemExit(f"missing {maturin}; run `just -f python/Justfile setup` first")
            dist = tmp / "dist"
            dist.mkdir()
            _run(
                [
                    str(maturin),
                    "build",
                    "--release",
                    "--manifest-path",
                    str(ROOT / "native" / "Cargo.toml"),
                    "--out",
                    str(dist),
                    "--locked",
                ],
                cwd=ROOT,
                env=env,
            )
        wheels = sorted(dist.glob("slugline-*.whl"))
        if not wheels:
            raise SystemExit(f"no slugline wheel found in {dist}")
        for wheel in wheels:
            _check_wheel(wheel, require_manylinux2014=args.require_manylinux2014)
            if not args.metadata_only:
                _probe_wheel(uv, wheel, primary_py, tmp, env)
            print(f"{wheel.name}: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
