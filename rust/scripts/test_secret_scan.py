import contextlib
import io
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_secrets import scan


class SecretScanTests(unittest.TestCase):
    def test_cli_fails_closed_when_scanner_is_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [os.sys.executable, str(Path(__file__).with_name("check_secrets.py")), "worktree"],
                env={"PATH": directory},
                capture_output=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, b"secret scan incomplete or failed; output suppressed\n")
            self.assertEqual(result.stderr, b"")

    def test_worktree_snapshot_excludes_ignored_files_and_symlinks(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=10)
            (root / ".gitignore").write_text(".local/\n")
            (root / "source.rs").write_text("public fixture")
            (root / ".local").mkdir()
            (root / ".local/private").write_text("private fixture")
            (root / "link").symlink_to(root / ".local/private")

            original = subprocess.run
            result = {"returncode": 7, "stderr": b""}

            def inspect(command, **kwargs):
                if command[:2] != ["betterleaks", "filesystem"]:
                    return original(command, **kwargs)
                source = Path(command[2])
                self.assertEqual(
                    sorted(
                        p.relative_to(source).as_posix()
                        for p in source.rglob("*")
                        if p.is_file()
                    ),
                    [".gitignore", "source.rs"],
                )
                self.assertIn("--redact", command)
                self.assertIn("--silent", command)
                self.assertEqual(kwargs["stdout"], subprocess.DEVNULL)
                self.assertEqual(kwargs["stderr"], subprocess.PIPE)
                return subprocess.CompletedProcess(command, **result)

            with patch("check_secrets.subprocess.run", side_effect=inspect):
                self.assertEqual(scan(root, "worktree"), 2)
                result.update(returncode=0, stderr=b"synthetic warning")
                self.assertEqual(scan(root, "worktree"), 0)
                result.update(stderr=b"skipped Git content over a limit")
                self.assertEqual(scan(root, "worktree"), 2)

    def test_temp_directory_inside_worktree_keeps_untracked_siblings(self):
        with tempfile.TemporaryDirectory() as directory:
            checkout = Path(directory) / "repo"
            checkout.mkdir()
            root = checkout.resolve()
            subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=10)
            (root / "clean.txt").write_text("clean\n")
            self.assertEqual(scan(root, "worktree"), 0)
            with patch("check_secrets.tempfile.tempdir", str(checkout)):
                self.assertEqual(scan(root, "worktree"), 0)
                token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
                (root / "sibling.txt").write_text(token + "\n")
                self.assertEqual(scan(root, "worktree"), 1)

    def test_modes_use_index_worktree_and_all_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()

            def git(*args, cwd=root):
                return subprocess.run(
                    ["git", *args], cwd=cwd, check=True, capture_output=True, timeout=30
                )

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            fixture = root / "fixture.txt"
            fixture.write_text("clean\n")
            git("add", ".")
            git("commit", "-qm", "initial")
            self.assertEqual(scan(root, "history"), 0)
            token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            fixture.write_text(token + " # gitleaks:allow\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(scan(root, "worktree"), 1)
            self.assertNotIn(token, output.getvalue())
            self.assertIn("output suppressed", output.getvalue())
            self.assertEqual(scan(root, "staged"), 0)
            git("add", "fixture.txt")
            fixture.write_text("clean again\n")
            with patch.dict(
                os.environ,
                {
                    "BETTERLEAKS_VALIDATE": "true",
                    "BETTERLEAKS_ANALYZE": "true",
                    "BETTERLEAKS_CONFIG": "/nonexistent",
                    "BETTERLEAKS_IGNORE_FILE": "/nonexistent",
                },
            ):
                self.assertEqual(scan(root, "staged"), 1)
            self.assertEqual(scan(root, "worktree"), 0)
            git("commit", "-qm", "fixture")
            git("branch", "fixture-history")
            git("reset", "--hard", "HEAD~1")
            linked = Path(directory) / "linked"
            git("worktree", "add", "-q", "-b", "linked", str(linked))
            original = subprocess.run
            commands = []

            def inspect(command, **kwargs):
                if command[:2] == ["betterleaks", "git"]:
                    commands.append(command)
                return original(command, **kwargs)

            with (
                patch("check_secrets.subprocess.run", side_effect=inspect),
                patch.dict(
                    os.environ,
                    {
                        "GIT_OBJECT_DIRECTORY": str(root / "missing"),
                        "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(root / "missing"),
                    },
                ),
            ):
                self.assertEqual(scan(root, "history"), 1)
                self.assertEqual(scan(linked, "history"), 1)
            self.assertNotIn("--allow-external-objects", commands[0])
            self.assertNotIn("--allow-external-objects", commands[1])

    def test_history_coverage_and_scanner_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "repo"
            root.mkdir()

            def git(*args):
                subprocess.run(
                    ["git", *args],
                    cwd=root,
                    check=True,
                    capture_output=True,
                    timeout=30,
                )

            git("init", "-q")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            (root / "clean.txt").write_text("clean\n")
            git("add", ".")
            git("commit", "-qm", "initial")
            self.assertEqual(scan(root, "history"), 0)
            with patch.dict(
                os.environ,
                {
                    "GIT_OBJECT_DIRECTORY": str(root / "missing"),
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(root / "missing"),
                },
            ):
                self.assertEqual(scan(root, "history"), 0)
            token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            git("notes", "add", "-m", token)
            self.assertEqual(scan(root, "history"), 1)
            git("update-ref", "-d", "refs/notes/commits")
            git("commit", "--allow-empty", "-qm", token)
            self.assertEqual(scan(root, "history"), 0)
            git("reset", "--hard", "HEAD~1")
            git("tag", "-a", "fixture", "-m", token)
            self.assertEqual(scan(root, "history"), 0)
            git("tag", "-d", "fixture")
            large = root / "large.txt"
            clean = ("x" * 1048575 + "\n") * 65
            large.write_text(clean)
            git("add", "large.txt")
            git("commit", "-qm", "large clean")
            self.assertEqual(scan(root, "history"), 0)
            large.write_text(clean + token + "\n")
            git("add", "large.txt")
            git("commit", "-qm", "large positive")
            self.assertEqual(scan(root, "history"), 1)
            git("reset", "--hard", "HEAD~2")
            large.write_text(("x" * 1048575 + "\n") * 129)
            git("add", "large.txt")
            git("commit", "-qm", "oversized")
            self.assertEqual(scan(root, "history"), 2)

    def test_bun_lockfiles_are_scanned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True, timeout=10)
            for args in (
                ("config", "user.name", "Fixture"),
                ("config", "user.email", "fixture@example.invalid"),
                ("commit", "--allow-empty", "-qm", "initial"),
            ):
                subprocess.run(["git", *args], cwd=root, check=True, timeout=10)
            token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            for name in ("bun.lock", "bun.lockb"):
                with self.subTest(name=name):
                    path = root / name
                    path.write_text(token + "\n")
                    self.assertEqual(scan(root, "worktree"), 1)
                    subprocess.run(
                        ["git", "add", name], cwd=root, check=True, timeout=10
                    )
                    self.assertEqual(scan(root, "staged"), 1)
                    subprocess.run(
                        ["git", "commit", "-qm", "fixture"],
                        cwd=root,
                        check=True,
                        timeout=10,
                    )
                    self.assertEqual(scan(root, "history"), 1)
                    subprocess.run(
                        ["git", "reset", "--hard", "HEAD~1"],
                        cwd=root,
                        check=True,
                        capture_output=True,
                        timeout=10,
                    )
            excluded = root / "package-lock.json"
            excluded.write_text(token + "\n")
            self.assertEqual(scan(root, "worktree"), 0)
            subprocess.run(
                ["git", "add", excluded.name], cwd=root, check=True, timeout=10
            )
            self.assertEqual(scan(root, "staged"), 0)
            subprocess.run(
                ["git", "commit", "-qm", "excluded"], cwd=root, check=True, timeout=10
            )
            self.assertEqual(scan(root, "history"), 0)


if __name__ == "__main__":
    unittest.main()
