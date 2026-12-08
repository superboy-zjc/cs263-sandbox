"""Runs the documented example programs and the command that runs them."""

import contextlib
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from sandbox.integrations import run_file


EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
MANIFEST = json.loads((EXAMPLES / "manifest.json").read_text())["programs"]
POSIX = sys.platform in ("linux", "darwin")


def _has(module: str) -> bool:
    return importlib.util.find_spec(module) is not None


def _command(arguments: list[str], stdin: bytes = b"") -> tuple[int, str, str]:
    """Runs the command in this process; returns status, output, errors."""
    output, errors = io.StringIO(), io.StringIO()
    # A real text stream: libraries read its encoding when they load.
    source = io.TextIOWrapper(io.BytesIO(stdin), encoding="utf-8")
    with (
        contextlib.redirect_stdout(output),
        contextlib.redirect_stderr(errors),
        mock.patch.object(run_file.sys, "stdin", source),
    ):
        try:
            status = run_file.main(arguments)
        except SystemExit as stop:  # Raised by argparse for a usage error.
            status = stop.code
    return status, output.getvalue(), errors.getvalue()


@unittest.skipUnless(POSIX, "the isolated worker needs fork")
class ExampleProgramsTest(unittest.TestCase):
    def test_manifest_lists_every_example_program(self):
        listed = sorted(entry["file"] for entry in MANIFEST)
        present = sorted(
            str(path.relative_to(EXAMPLES)) for path in EXAMPLES.glob("*/*.py")
        )
        self.assertEqual(listed, present)

    def test_every_example_ends_as_documented(self):
        data = EXAMPLES / "data"
        before = hashlib.sha256((data / "orders.csv").read_bytes()).hexdigest()
        for entry in MANIFEST:
            libraries = entry.get("libraries", [])
            if not all(_has(name) for name in libraries):
                continue
            with self.subTest(example=entry["file"]):
                with tempfile.TemporaryDirectory() as out:
                    arguments = [str(EXAMPLES / entry["file"]), "--json"]
                    arguments += ["--verbose", *entry.get("options", [])]
                    for name in libraries:
                        arguments += ["--library", name]
                    if entry.get("read"):
                        arguments += ["--read-dir", f"data={data}"]
                    if entry.get("write"):
                        arguments += ["--write-dir", f"out={out}"]
                    status, output, errors = _command(arguments)
                    self.assertEqual(errors, "")
                    result = json.loads(output)
                    self.assertIn(result["status"], entry["status"])
                    completed = result["status"] == "ok"
                    self.assertEqual(status, 0 if completed else 1)
                    if completed:
                        self.assertNotIn("explanation", result)
                    else:
                        self.assertEqual(
                            result["explanation"]["rule_id"], entry["rule"]
                        )
                    for name in entry.get("writes", []):
                        self.assertIn(name, result["files_written"])
                        written = Path(out) / name.split("/", 1)[1]
                        self.assertGreater(written.stat().st_size, 0)
        after = hashlib.sha256((data / "orders.csv").read_bytes()).hexdigest()
        self.assertEqual(before, after, "an example changed the sample data")


@unittest.skipUnless(POSIX, "the isolated worker needs fork")
class RunFileCommandTest(unittest.TestCase):
    def test_program_from_standard_input_and_text_output(self):
        status, output, errors = _command(["-"], b"print('hi')\n6 * 7\n")
        self.assertEqual((status, errors), (0, ""))
        self.assertEqual(output, "status: ok\nstdout:\n  hi\nvalue: 42\n")

    def test_refusal_is_explained_only_when_verbose(self):
        program = b"import os\nos.system('id')\n"
        status, plain, _ = _command(["-"], program)
        self.assertEqual(status, 1)
        self.assertIn("status: policy_rejected", plain)
        self.assertNotIn("rule:", plain)
        status, verbose, _ = _command(["-", "--verbose"], program)
        self.assertEqual(status, 1)
        self.assertIn("decision: blocked", verbose)
        self.assertIn("rule: Import allowlist (import-allowlist)", verbose)
        self.assertIn("  line 1: import os", verbose)

    def test_unusable_input_ends_with_status_two(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "binary.py"
            binary.write_bytes(b"\xff\xfe\x00")
            cases = {
                "missing file": [str(Path(folder) / "none.py")],
                "a directory": [folder],
                "not text": [str(binary)],
                "unknown library": ["-", "--library", "requests"],
                "missing folder": ["-", "--read-dir", f"data={folder}/none"],
                "bad folder form": ["-", "--read-dir", "data"],
                "unknown option": ["-", "--allow-everything"],
            }
            for name, arguments in cases.items():
                with self.subTest(case=name):
                    status, output, errors = _command(arguments, b"1\n")
                    self.assertEqual(status, 2)
                    self.assertEqual(output, "")
                    self.assertTrue(errors.strip())

    def test_oversized_program_is_not_read_whole(self):
        with mock.patch.object(run_file, "MAX_PROGRAM_BYTES", 8):
            status, output, errors = _command(["-"], b"x = 1\n" * 4)
        self.assertEqual((status, output), (2, ""))
        self.assertIn("larger than 8 bytes", errors)


if __name__ == "__main__":
    unittest.main()
