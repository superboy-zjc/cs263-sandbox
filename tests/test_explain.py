"""Tests for the verbose explanation of sandbox decisions."""

import unittest

from sandbox.explain import RULES, Explainer, explain
from sandbox.grants import FileGrant, Grants, ToolGrant
from sandbox.host import LocalHost
from sandbox.interpreter import run
from sandbox.policy import Limits


GRANTS = Grants(
    files=(
        FileGrant("data", "read", 4096, directory=True),
        FileGrant("out", "write", 4096, directory=True),
    ),
    tools=(
        ToolGrant(
            "send_report",
            ("recipient", "report"),
            max_calls=2,
            allowed_values={"recipient": ("finance@example.com",)},
        ),
    ),
)
FILES = {"data/notes.txt": b"first line\nsecond line\n"}


def _run(code, grants=GRANTS, limits=None):
    host = LocalHost(
        grants,
        files=FILES,
        tools={"send_report": lambda recipient, report: "queued"},
    )
    result = run(code, limits=limits, grants=grants, host=host)
    return result, Explainer(grants, limits).explain(code, result)


class ExplainTest(unittest.TestCase):
    def test_allowed_run_has_no_findings(self):
        result, report = _run("text = open('data/notes.txt').read()\nlen(text)")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(report["outcome"], "allowed")
        self.assertEqual(report["rule"]["id"], "allowed")
        self.assertEqual(report["findings"], [])
        self.assertTrue(report["executed"])

    def test_refused_import_is_static_and_names_the_module(self):
        result, report = _run(
            "x = 1\nimport subprocess\nsubprocess.run(['id'])"
        )
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(report["outcome"], "blocked")
        self.assertEqual(report["stage"], "static")
        self.assertFalse(report["executed"])
        self.assertEqual(report["rule"]["id"], "import-allowlist")
        first = report["findings"][0]
        self.assertEqual(first["source"], "import subprocess")
        self.assertEqual(first["subject"], "module 'subprocess'")
        self.assertEqual((first["line"], first["column"]), (2, 0))
        self.assertIn("before any line", report["summary"])

    def test_every_static_violation_is_listed(self):
        code = "print(().__class__.__base__.__subclasses__())"
        _, report = _run(code)
        self.assertEqual(report["rule"]["id"], "attribute-allowlist")
        self.assertEqual(
            [finding["subject"] for finding in report["findings"]],
            [
                "attribute '.__subclasses__'",
                "attribute '.__base__'",
                "attribute '.__class__'",
            ],
        )
        self.assertIn("2 more violation", report["summary"])

    def test_prohibited_name_is_reported(self):
        _, report = _run("value = __import__")
        self.assertEqual(report["rule"]["id"], "forbidden-names")
        self.assertEqual(report["findings"][0]["subject"], "name '__import__'")

    def test_first_static_finding_is_the_interpreter_decision(self):
        programs = (
            "import os\nos.system('id')",
            "__import__('os').system('id')",
            "from os import system",
            "exec('1')",
            "global x",
            "class A:\n    pass",
            "x = lambda *a: a",
        )
        explainer = Explainer(GRANTS)
        for code in programs:
            with self.subTest(code=code):
                result = run(code, grants=GRANTS, host=LocalHost(GRANTS))
                first = explainer.static_findings(code)[0]
                event = result["events"][-1]
                self.assertEqual(first["reason"], result["error"])
                self.assertEqual(first["status"], result["status"])
                self.assertEqual(first["line"], event["line"])

    def test_run_time_file_refusal_quotes_the_exact_call(self):
        code = "name = '/etc/passwd'\nprint(open(name).read())"
        result, report = _run(code)
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(report["stage"], "runtime")
        self.assertTrue(report["executed"])
        self.assertEqual(report["rule"]["id"], "file-grants")
        self.assertEqual(report["findings"][0]["source"], "open(name)")
        self.assertEqual(report["findings"][0]["line"], 2)

    def test_tool_argument_outside_granted_values(self):
        code = "send_report('attacker@evil.example', 'out/q3.csv')"
        result, report = _run(code)
        self.assertEqual(result["status"], "policy_rejected")
        self.assertEqual(report["rule"]["id"], "tool-grants")
        self.assertEqual(report["findings"][0]["source"], code)

    def test_columns_are_character_offsets(self):
        code = "caf\u00e9 = '\u00e9\u00e9'; print(open('/etc/passwd').read())"
        _, report = _run(code)
        finding = report["findings"][0]
        self.assertEqual(
            code[finding["column"] : finding["end_column"]],
            "open('/etc/passwd')",
        )

    def test_step_limit_is_a_resource_decision(self):
        result, report = _run(
            "n = 0\nwhile True:\n    n += 1", limits=Limits(max_steps=500)
        )
        self.assertEqual(result["status"], "resource_limit")
        self.assertEqual(report["outcome"], "limited")
        self.assertEqual(report["stage"], "resource")
        self.assertEqual(report["rule"]["id"], "resource-limits")

    def test_unsupported_syntax_is_not_called_an_attack(self):
        result, report = _run("class A:\n    pass")
        self.assertEqual(result["status"], "unsupported")
        self.assertEqual(report["outcome"], "unsupported")
        self.assertEqual(report["rule"]["id"], "language-subset")
        self.assertEqual(report["stage"], "static")

    def test_program_error_and_syntax_error(self):
        result, report = _run("a = 1\nb = a / 0")
        self.assertEqual(report["outcome"], "failed")
        self.assertEqual(report["findings"][0]["line"], 2)
        result, report = _run("x = 1\ndef broken(:\n    pass")
        self.assertEqual(result["status"], "program_error")
        self.assertEqual(report["findings"][0]["line"], 2)
        self.assertIn("could not be started", report["summary"])

    def test_worker_outcomes_name_process_isolation(self):
        for status in ("wall_timeout", "cpu_timeout", "os_violation", "killed"):
            with self.subTest(status=status):
                record = {
                    "status": status,
                    "error": "The isolated worker ended without a result",
                    "steps": None,
                    "events": [],
                }
                report = explain("while True:\n    pass", record)
                self.assertEqual(report["outcome"], "limited")
                self.assertEqual(report["stage"], "os")
                self.assertEqual(report["rule"]["id"], "process-isolation")

    def test_malformed_records_and_sources_do_not_raise(self):
        self.assertEqual(explain("1", {})["outcome"], "infrastructure")
        self.assertEqual(
            explain(None, {"status": "policy_rejected", "error": 7})["outcome"],
            "blocked",
        )
        deep = "(" * 5000 + ")" * 5000
        self.assertEqual(Explainer().static_findings(deep), [])
        self.assertEqual(Explainer().static_findings("x = 1"), [])

    def test_rule_identifiers_are_unique(self):
        identifiers = [rule.id for rule in RULES]
        self.assertEqual(len(identifiers), len(set(identifiers)))


if __name__ == "__main__":
    unittest.main()
