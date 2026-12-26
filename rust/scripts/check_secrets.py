import argparse
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path


def scan(root, mode):
    environment = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("BETTERLEAKS_", "GITLEAKS_"))
        and key not in ("GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES")
    }
    with tempfile.TemporaryDirectory(prefix="slugline-secrets-") as directory:
        temporary = Path(directory).resolve()
        resolved = subprocess.run(
            ["betterleaks", "config", "show", "toml"],
            env=environment,
            cwd=temporary,
            timeout=30,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout.decode("utf-8")
        expected = tomllib.loads(resolved)
        exclusion = r"bun\.lockb?|"
        prefilter = expected.get("prefilter", "")
        if prefilter.count(exclusion) != 1:
            raise ValueError("cannot safely narrow embedded prefilter")
        expected["prefilter"] = prefilter.replace(exclusion, "", 1)

        def narrow(match):
            return match.group().replace(exclusion, "", 1)

        config, count = re.subn(
            r"(?ms)^prefilter = '''\n.*?^'''\n", narrow, resolved, count=1
        )
        if count != 1 or tomllib.loads(config) != expected:
            raise ValueError("cannot safely narrow embedded prefilter")
        config_path = temporary / "config.toml"
        config_path.write_text(config)
        flags = [
            "--config",
            str(config_path),
            "--no-allow-signatures",
            "--redact",
            "--silent",
            "--no-color",
            "--log-level=warn",
            "--exit-code=23",
        ]
        if mode == "history":
            command = [
                "betterleaks",
                "git",
                str(root),
                "--include=merges,notes",
                "--git-max-blob-mib=128",
                *flags,
            ]
        else:
            source = temporary / "source"
            source.mkdir()
            if mode == "staged":
                entries = subprocess.check_output(
                    ["git", "ls-files", "--stage", "-z"],
                    cwd=root,
                    env=environment,
                    timeout=30,
                    stderr=subprocess.DEVNULL,
                )
                for entry in filter(None, entries.split(b"\0")):
                    metadata, name = entry.split(b"\t", 1)
                    kind, blob, stage = metadata.split()
                    if stage != b"0":
                        raise RuntimeError("cannot scan an unmerged index")
                    if kind not in (b"100644", b"100755"):
                        continue
                    target = source / os.fsdecode(name)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(
                        subprocess.check_output(
                            ["git", "cat-file", "blob", os.fsdecode(blob)],
                            cwd=root,
                            env=environment,
                            timeout=30,
                            stderr=subprocess.DEVNULL,
                        )
                    )
            else:
                names = subprocess.check_output(
                    [
                        "git",
                        "ls-files",
                        "--cached",
                        "--others",
                        "--exclude-standard",
                        "-z",
                    ],
                    cwd=root,
                    env=environment,
                    timeout=30,
                    stderr=subprocess.DEVNULL,
                )
                tracked = set(
                    filter(
                        None,
                        subprocess.check_output(
                            ["git", "ls-files", "--cached", "-z"],
                            cwd=root,
                            env=environment,
                            timeout=30,
                            stderr=subprocess.DEVNULL,
                        ).split(b"\0"),
                    )
                )
                for name in set(filter(None, names.split(b"\0"))):
                    relative = Path(os.fsdecode(name))
                    path = root / relative
                    if name not in tracked and path.is_relative_to(temporary):
                        continue
                    if any(
                        (root / part).is_symlink()
                        for part in [relative, *relative.parents]
                    ):
                        continue
                    if not path.is_file():
                        continue
                    target = source / relative
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)
            command = ["betterleaks", "filesystem", str(source), *flags]
        result = subprocess.run(
            command,
            env=environment,
            cwd=temporary,
            timeout=240,
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        if result.returncode == 23:
            print("secret scan detected a finding; output suppressed")
            return 1
        if result.returncode or b"skipped Git content over a limit" in result.stderr:
            print("secret scan incomplete or failed; output suppressed")
            return 2
        return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["worktree", "staged", "history"])
    args = parser.parse_args()
    try:
        raise SystemExit(scan(Path(__file__).resolve().parents[2], args.mode))
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        print("secret scan incomplete or failed; output suppressed")
        raise SystemExit(2) from None
