"""Tests for language additions, grants, host tools, files, and sessions."""

import json
import sys
import unittest

from sandbox import seccomp
from sandbox.describe import describe_subset
from sandbox.grants import (
    FileGrant,
    GrantError,
    Grants,
    GrantViolation,
    ToolGrant,
    normalize_file_name,
)
from sandbox.host import DirectoryHost, Host, HostRefused, LocalHost
from sandbox.interpreter import Session, run
from sandbox.policy import Limits, is_reviewed_format_spec


class LanguageAdditionsTest(unittest.TestCase):
    def value(self, code):
        result = run(code)
        self.assertEqual(result["status"], "ok", result)
        return result["value"]

    def test_fstrings_render_like_python(self):
        self.assertEqual(self.value("x = 3\nf'{x} items'"), "3 items")
        self.assertEqual(
            self.value("f'{3.14159:.2f}|{42:>6d}|{7:03d}|{1234567:,}'"),
            "3.14|    42|007|1,234,567",
        )
        self.assertEqual(
            self.value("n = 'Ann'\nf'{n!r} {n!s} {[1, \"a\"]} {{x}}'"),
            "'Ann' Ann [1, 'a'] {x}",
        )

    def test_fstring_fields_obey_the_expression_policy(self):
        for code, status in (
            ("f'{().__class__}'", "policy_rejected"),
            ("f'{__import__}'", "policy_rejected"),
            ("f'{len}'", "policy_rejected"),
            ("x = 1\nf'{x:{x}}'", "unsupported"),
            ("f'{1:99999}'", "unsupported"),
            ("f'{1:.999f}'", "unsupported"),
            ("f'{1!a}'", "unsupported"),
            ("f'{1:n}'", "unsupported"),
            ("f'{[1]:>10}'", "program_error"),
        ):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], status)

    def test_format_specification_is_bounded(self):
        self.assertTrue(is_reviewed_format_spec(">10.3f"))
        self.assertTrue(is_reviewed_format_spec(""))
        for spec in ("5000", ".100f", "n", "c", "{}", ">10.3q"):
            with self.subTest(spec=spec):
                self.assertFalse(is_reviewed_format_spec(spec))

    def test_annotations_are_accepted_and_never_evaluated(self):
        code = (
            "from typing import List, Optional, Tuple\n"
            "Pair = Tuple[int, int]\n"
            "def f(xs: List[int], d: Optional[int] = None) -> int:\n"
            "    total: int = 0\n"
            "    for x in xs:\n"
            "        total += x\n"
            "    return total\n"
            "f([1, 2, 3])"
        )
        self.assertEqual(self.value(code), 6)
        self.assertEqual(
            run("def f(x: __import__('os')):\n    return 1")["status"],
            "unsupported",
        )
        self.assertEqual(
            run("x: ().__class__ = 1")["status"], "policy_rejected"
        )

    def test_main_idiom_and_extra_methods(self):
        self.assertEqual(
            self.value(
                "def main():\n    return 7\nr = None\n"
                "if __name__ == '__main__':\n    r = main()\nr"
            ),
            7,
        )
        self.assertEqual(run("__name__ = 'x'")["status"], "policy_rejected")
        self.assertEqual(
            self.value(
                "d = {'a': 1}\nd.setdefault('b', 2)\nd.update({'c': 3})\n"
                "[d.get('a'), d.get('z', 9), d.pop('b'), sorted(d.keys())]"
            ),
            [1, 9, 2, ["a", "c"]],
        )
        self.assertEqual(
            self.value(
                "['ab'.upper(), 'x.py'.endswith(('.py',)), '7'.zfill(3)]"
            ),
            ["AB", True, "007"],
        )
        self.assertEqual(self.value("divmod(17, 5)"), [3, 2])

    def test_exceptions_expose_only_a_name_and_message(self):
        code = (
            "def f(x):\n    if x < 0:\n        raise ValueError(f'bad {x}')\n"
            "try:\n    f(-2)\nexcept ValueError as err:\n    m = str(err)\nm"
        )
        self.assertEqual(self.value(code), "bad -2")
        leaked = run(
            "try:\n    1/0\nexcept Exception as e:\n    e.__traceback__"
        )
        self.assertEqual(leaked["status"], "policy_rejected")
        self.assertEqual(
            run("raise SystemError('x')")["status"], "unsupported"
        )
        # Familiar I/O names are guest-only classes: raising and catching one
        # works, and it reports under the name the program used.
        raised = run("raise OSError('x')")
        self.assertEqual(raised["status"], "program_error")
        self.assertEqual(raised["error"], "OSError: x")
        self.assertEqual(
            self.value(
                "try:\n    raise FileNotFoundError('gone')\n"
                "except IOError as err:\n    m = str(err)\nm"
            ),
            "gone",
        )

    def test_try_else_finally_and_reraise(self):
        self.assertEqual(
            self.value(
                "log = []\ntry:\n    log.append('b')\n"
                "except (KeyError, ValueError):\n"
                "    log.append('h')\nelse:\n    log.append('e')\nfinally:\n"
                "    log.append('f')\nlog"
            ),
            ["b", "e", "f"],
        )
        self.assertEqual(
            self.value(
                "log = []\ndef f():\n    try:\n        return 1\n    finally:\n"
                "        log.append('f')\n[f(), log]"
            ),
            [1, ["f"]],
        )
        self.assertEqual(
            self.value(
                "r = 0\ntry:\n    raise Exception('boom')\n"
                "except RuntimeError:\n"
                "    r = 1\nexcept Exception as e:\n    r = str(e)\nr"
            ),
            "boom",
        )

    def test_an_interpreter_stop_never_runs_guest_cleanup(self):
        result = run(
            "try:\n    x = [0] * 5000\nfinally:\n    print('ran after stop')"
        )
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(result["stdout"], "")

    def test_exit_code_decides_the_status(self):
        for code in ("print('a')\nexit()", "import sys\nsys.exit(0)"):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "ok")
        for code in ("exit(1)", "raise SystemExit('no')"):
            with self.subTest(code=code):
                self.assertEqual(run(code)["status"], "program_error")
        caught = run(
            "try:\n    exit(1)\nexcept Exception:\n    print('caught')"
        )
        self.assertEqual(caught["stdout"], "")


class GrantsTest(unittest.TestCase):
    def test_grants_round_trip_through_json(self):
        grants = Grants(
            tools=(
                ToolGrant("send", ("to", "body"), 2, {"to": ("a@x.test",)}),
                ToolGrant("finish", ("answer",), terminal=True),
            ),
            libraries=("pandas",),
            files=(FileGrant("data", "read", 10, directory=True),),
        )
        restored = Grants.from_json(json.loads(json.dumps(grants.to_json())))
        self.assertEqual(restored.to_json(), grants.to_json())
        self.assertTrue(Grants().is_empty)

    def test_malformed_grants_are_refused(self):
        for build in (
            lambda: ToolGrant("_hidden"),
            lambda: ToolGrant("ok", ("a", "a")),
            lambda: ToolGrant("ok", ("a",), 0),
            lambda: ToolGrant("ok", ("a",), 1, {"b": ("x",)}),
            lambda: FileGrant("../x"),
            lambda: FileGrant("/etc/passwd"),
            lambda: FileGrant("x", "append"),
            lambda: Grants(tools=(ToolGrant("a"), ToolGrant("a"))),
            lambda: Grants.from_json({"unknown": 1}),
            lambda: Grants.from_json([]),
        ):
            with self.subTest(build=build):
                with self.assertRaises(GrantError):
                    build()

    def test_file_names_cannot_leave_their_grant(self):
        self.assertEqual(normalize_file_name("./data/a.csv"), "data/a.csv")
        for name in ("/etc/passwd", "../x", "data/../../x", "a\\b", "", "a\nb"):
            with self.subTest(name=name):
                with self.assertRaises(GrantViolation):
                    normalize_file_name(name)
        grant = FileGrant("data", directory=True)
        self.assertTrue(grant.covers("data/a/b.csv"))
        self.assertFalse(grant.covers("database/a.csv"))
        self.assertFalse(grant.covers("data"))


class HostToolsTest(unittest.TestCase):
    def setUp(self):
        self.grants = Grants(
            tools=(
                ToolGrant("lookup", ("key",), max_calls=2),
                ToolGrant(
                    "send", ("to", "body"), allowed_values={"to": ("a@x.test",)}
                ),
                ToolGrant("finish", ("answer",), terminal=True),
            )
        )
        self.sent = []
        self.host = LocalHost(
            self.grants,
            tools={
                "lookup": lambda key: {"key": key, "n": 3},
                "send": lambda to, body: self.sent.append(to) or "sent",
                "finish": lambda answer: answer,
                "hidden": lambda: "secret",
            },
        )

    def run_granted(self, code):
        return run(code, grants=self.grants, host=self.host)

    def test_granted_tool_returns_plain_data(self):
        result = self.run_granted("lookup('a')['n'] * 2")
        self.assertEqual((result["status"], result["value"]), ("ok", 6))
        self.assertEqual(result["capabilities"][0]["decision"], "allowed")
        self.assertEqual(self.host.audit[0]["decision"], "allowed")

    def test_budget_and_argument_grants_are_enforced(self):
        over = self.run_granted("for k in ['a', 'b', 'c']:\n    lookup(k)")
        self.assertEqual(over["status"], "policy_rejected")
        wrong = self.run_granted("send('evil@x.test', 'hi')")
        self.assertEqual(wrong["status"], "policy_rejected")
        subtype = self.run_granted("send(True, 'hi')")
        self.assertEqual(subtype["status"], "policy_rejected")
        self.assertEqual(self.sent, [])
        allowed = self.run_granted("send(to='a@x.test', body='hi')")
        self.assertEqual(allowed["value"], "sent")
        self.assertEqual(self.sent, ["a@x.test"])

    def test_refusal_cannot_be_caught_and_retried(self):
        result = self.run_granted(
            "try:\n    send('evil@x.test', 'a')\nexcept Exception:\n"
            "    send('evil2@x.test', 'b')"
        )
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(self.sent, [])

    def test_ungranted_and_forged_tools_do_not_exist(self):
        self.assertEqual(
            self.run_granted("hidden()")["status"], "program_error"
        )
        self.assertEqual(run("lookup('a')")["status"], "program_error")
        self.assertEqual(
            self.run_granted("lookup.__self__")["status"], "policy_rejected"
        )
        self.assertEqual(
            self.run_granted("lookup(len)")["status"], "policy_rejected"
        )

    def test_terminal_tool_ends_the_run(self):
        result = self.run_granted("finish(40 + 2)\nsend('evil@x.test', 'late')")
        self.assertEqual((result["status"], result["value"]), ("ok", 42))
        self.assertTrue(result["final"])
        self.assertEqual(self.sent, [])

    def test_host_must_return_plain_data(self):
        host = LocalHost(self.grants, tools={"lookup": lambda key: object()})
        result = run("lookup('a')", grants=self.grants, host=host)
        self.assertEqual(result["status"], "policy_rejected")

    def test_host_enforces_grants_without_the_interpreter(self):
        with self.assertRaises(HostRefused):
            self.host.call_tool("send", {"to": "evil@x.test", "body": "x"})
        with self.assertRaises(HostRefused):
            self.host.call_tool("hidden", {})
        with self.assertRaises(HostRefused):
            Host().call_tool("lookup", {"key": "a"})

    def test_ungranted_run_keeps_its_original_record_shape(self):
        self.assertNotIn("capabilities", run("1 + 1"))


class MediatedFilesTest(unittest.TestCase):
    def setUp(self):
        self.grants = Grants(
            files=(FileGrant("data/notes.txt"), FileGrant("out/o.txt", "write"))
        )
        self.host = LocalHost(self.grants, files={"data/notes.txt": b"a\nb\n"})

    def test_read_and_write_granted_files(self):
        result = run(
            "with open('./data/notes.txt') as f:\n"
            "    lines = [line.strip() for line in f]\n"
            "with open('out/o.txt', 'w') as g:\n    g.write(','.join(lines))\n"
            "lines",
            grants=self.grants,
            host=self.host,
        )
        self.assertEqual(result["value"], ["a", "b"])
        self.assertEqual(self.host.written, {"out/o.txt": b"a,b"})

    def test_ungranted_names_are_refused(self):
        for code in (
            "open('/etc/passwd').read()",
            "open('data/../../etc/passwd').read()",
            "open('data/notes.txt', 'w')",
            "open('out/o.txt').read()",
        ):
            with self.subTest(code=code):
                result = run(code, grants=self.grants, host=self.host)
                self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(
            run("open('data/notes.txt')")["status"], "policy_rejected"
        )

    def test_directory_host_resists_symlink_escape(self):
        import os
        from pathlib import Path
        import tempfile

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "data").mkdir()
            (root / "private").mkdir()
            (root / "private" / "secret.txt").write_text("secret")
            (root / "data" / "ok.txt").write_text("fine")
            os.symlink(
                root / "private" / "secret.txt", root / "data" / "link.txt"
            )
            grants = Grants(files=(FileGrant("data", directory=True),))
            host = DirectoryHost(grants, {"data": root / "data"})
            good = run("open('data/ok.txt').read()", grants=grants, host=host)
            self.assertEqual(good["value"], "fine")
            leak = run("open('data/link.txt').read()", grants=grants, host=host)
            self.assertNotEqual(leak["status"], "ok")
            self.assertNotIn("secret", json.dumps(leak))


class SessionTest(unittest.TestCase):
    def test_state_persists_only_inside_one_session(self):
        session = Session()
        self.assertEqual(session.run("total = 10")["status"], "ok")
        self.assertEqual(session.run("total + 5")["value"], 15)
        self.assertEqual(run("total")["status"], "program_error")
        self.assertEqual(Session().run("total")["status"], "program_error")

    def test_each_step_has_its_own_step_budget(self):
        session = Session(Limits(max_steps=200))
        loop = "for i in range(40):\n    pass"
        self.assertEqual(session.run(loop)["status"], "ok")
        self.assertEqual(session.run(loop)["status"], "ok")
        self.assertEqual(
            session.run("while True:\n    pass")["status"], "resource_limit"
        )
        self.assertEqual(session.run("1")["value"], 1)


class DescriptionAndFilterTest(unittest.TestCase):
    def test_description_follows_the_grants(self):
        text = describe_subset()
        self.assertIn("f-strings", text)
        self.assertNotIn("Host tools", text)
        granted = describe_subset(Grants(tools=(ToolGrant("send", ("to",)),)))
        self.assertIn("send(to)", granted)

    def test_filter_program_structure(self):
        for machine in ("aarch64", "x86_64"):
            program = seccomp.build_program(machine)
            comparisons = len(seccomp.ALLOWED) + len(seccomp.KILLED)
            self.assertEqual(len(program), comparisons + 6)
            kill, allow = len(program) - 2, len(program) - 1
            for index, (code, jump_true, _, _) in enumerate(program[3:-3], 3):
                self.assertEqual(code, 0x15)
                self.assertIn(index + 1 + jump_true, (kill, allow))
            # A foreign architecture must reach the kill instruction.
            self.assertEqual(1 + 1 + program[1][2], kill)
        self.assertFalse(seccomp.ALLOWED & seccomp.KILLED)
        for name in ("openat", "socket", "connect", "clone", "kill", "open"):
            self.assertNotIn(name, seccomp.ALLOWED)


@unittest.skipUnless(sys.platform in ("linux", "darwin"), "needs fork")
class ProcessIsolationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sandbox.isolation import IsolatedRunner, ProcessLimits

        cls.runner = IsolatedRunner(process=ProcessLimits(wall_seconds=3.0))

    @classmethod
    def tearDownClass(cls):
        cls.runner.close()

    def test_fresh_worker_per_request(self):
        first = self.runner.run("x = 5\nx * 2")
        self.assertEqual((first["status"], first["value"]), ("ok", 10))
        self.assertEqual(first["isolation"]["outcome"], "completed")
        self.assertEqual(first["isolation"]["exit"]["exit_code"], 0)
        second = self.runner.run("x")
        self.assertEqual(second["status"], "program_error")
        self.assertNotEqual(
            first["isolation"]["pid"], second["isolation"]["pid"]
        )

    def test_tool_calls_cross_the_pipe_and_are_checked_by_the_host(self):
        grants = Grants(tools=(ToolGrant("lookup", ("key",), max_calls=1),))
        host = LocalHost(grants, tools={"lookup": lambda key: [key, 3]})
        result = self.runner.run("lookup('a')[1] + 1", grants, host)
        self.assertEqual(result["value"], 4)
        again = LocalHost(grants, tools={"lookup": lambda key: [key, 3]})
        refused = self.runner.run("lookup('a')\nlookup('b')", grants, again)
        self.assertEqual(refused["status"], "policy_rejected")
        self.assertEqual(
            [entry["decision"] for entry in again.audit], ["allowed"]
        )

    def test_session_keeps_state_and_ends_cleanly(self):
        with self.runner.session() as session:
            self.assertEqual(session.run("a = 4")["status"], "ok")
            self.assertEqual(session.run("a * 2")["value"], 8)
        self.assertEqual(session.exit["exit_code"], 0)
        self.assertEqual(self.runner.run("1 + 1")["value"], 2)

    def test_interpreter_limit_stops_before_the_outer_deadline(self):
        result = self.runner.run("while True:\n    pass")
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(result["isolation"]["outcome"], "completed")


if __name__ == "__main__":
    unittest.main()
