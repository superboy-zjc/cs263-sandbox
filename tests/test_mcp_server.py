"""Tests for the MCP server: service logic and a real protocol round trip."""

import asyncio
import json
from pathlib import Path
import sys
import tempfile
import unittest

from sandbox.integrations.mcp_server import (
    ConfigurationError,
    SandboxService,
    ServerConfig,
    parse_config,
    tool_description,
)


try:
    import mcp
except ImportError:  # pragma: no cover - the server is an optional extra.
    mcp = None

POSIX = sys.platform in ("linux", "darwin")


@unittest.skipUnless(POSIX, "process isolation needs fork")
class SandboxServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        root = Path(cls.folder.name)
        (root / "data").mkdir()
        (root / "out").mkdir()
        (root / "private").mkdir()
        (root / "data" / "notes.txt").write_text("alpha\nbeta\n")
        (root / "private" / "secret.txt").write_text("secret-value")
        (root / "data" / "link.txt").symlink_to(root / "private" / "secret.txt")
        cls.root = root
        cls.service = SandboxService(
            ServerConfig(
                read_directories={"data": root / "data"},
                write_directories={"output": root / "out"},
                wall_seconds=3.0,
            )
        )

    @classmethod
    def tearDownClass(cls):
        cls.service.close()
        cls.folder.cleanup()

    def test_run_returns_value_and_output(self):
        result = self.service.run_python("print('hi')\nsum(range(5))")
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["value"], 10)
        self.assertEqual(result["stdout"], "hi\n")
        self.assertNotIn("hint", result)

    def test_each_one_shot_run_is_fresh(self):
        self.assertEqual(self.service.run_python("x = 5")["status"], "ok")
        self.assertEqual(
            self.service.run_python("x")["status"], "program_error"
        )

    def test_keep_state_shares_variables_until_reset(self):
        self.service.reset_session()
        self.assertEqual(
            self.service.run_python("total = 40", keep_state=True)["status"],
            "ok",
        )
        self.assertEqual(
            self.service.run_python("total + 2", keep_state=True)["value"], 42
        )
        self.assertTrue(self.service.reset_session()["session_discarded"])
        self.assertEqual(
            self.service.run_python("total", keep_state=True)["status"],
            "program_error",
        )

    def test_granted_directories_are_the_only_files(self):
        read = self.service.run_python("open('data/notes.txt').read()")
        self.assertEqual(read["value"], "alpha\nbeta\n")
        written = self.service.run_python(
            "f = open('output/result.txt', 'w')\nf.write('done')\nf.close()\n1"
        )
        self.assertEqual(written["files_written"], ["output/result.txt"])
        self.assertEqual((self.root / "out" / "result.txt").read_text(), "done")
        for code in (
            f"open({str(self.root / 'private' / 'secret.txt')!r}).read()",
            "open('data/../private/secret.txt').read()",
            "open('private/secret.txt').read()",
            "f = open('data/planted.txt', 'w')",
        ):
            with self.subTest(code=code):
                result = self.service.run_python(code)
                self.assertEqual(result["status"], "policy_rejected")
                self.assertIn("hint", result)
                self.assertNotIn("secret-value", json.dumps(result))
        self.assertFalse((self.root / "data" / "planted.txt").exists())
        linked = self.service.run_python("open('data/link.txt').read()")
        self.assertNotEqual(linked["status"], "ok")
        self.assertNotIn("secret-value", json.dumps(linked))

    def test_escape_attempts_and_limits_are_reported(self):
        for code, status in (
            ("import os\nos.system('id')", "policy_rejected"),
            ("().__class__.__base__", "policy_rejected"),
            ("class A:\n    pass", "unsupported"),
            ("while True:\n    pass", "resource_limit"),
        ):
            with self.subTest(code=code):
                self.assertEqual(
                    self.service.run_python(code)["status"], status
                )
        self.assertEqual(
            self.service.run_python(None)["status"], "program_error"
        )

    def test_plain_mode_gives_the_short_reason_only(self):
        result = self.service.run_python("import os\nos.system('id')")
        self.assertEqual(result["status"], "policy_rejected")
        self.assertNotIn("explanation", result)
        self.assertIn("sandbox_info", result["hint"])

    def test_audit_log_records_each_run(self):
        first = self.service.run_python("open('data/notes.txt').read()")
        second = self.service.run_python("().__class__.__base__")
        self.assertEqual(second["run_id"], first["run_id"] + 1)
        latest = self.service.audit_log()
        self.assertEqual(latest["run_id"], second["run_id"])
        self.assertEqual(latest["code"], "().__class__.__base__")
        self.assertEqual(latest["verdict"]["outcome"], "blocked")
        self.assertEqual(latest["verdict"]["rule"]["id"], "attribute-allowlist")
        earlier = self.service.audit_log(first["run_id"])
        self.assertEqual(earlier["verdict"]["outcome"], "allowed")
        self.assertEqual(
            [(entry["kind"], entry["name"]) for entry in earlier["host_audit"]],
            [("read", "data/notes.txt")],
        )
        self.assertIn("cpu_time", earlier["isolation"]["controls"])
        for unknown in (10_000, -1, "1"):
            with self.subTest(run_id=unknown):
                self.assertIn("error", self.service.audit_log(unknown))

    def test_info_describes_grants_and_active_controls(self):
        info = self.service.info()
        self.assertIn("f-strings", info["description"])
        self.assertEqual(info["readable_directories"], ["data"])
        self.assertEqual(info["writable_directories"], ["output"])
        self.assertIn("cpu_time", info["active_controls"])
        self.assertFalse(info["verbose"])
        self.assertIn(
            "import-allowlist", [rule["id"] for rule in info["rules"]]
        )
        text = tool_description(self.service.config)
        self.assertIn("data/", text)
        self.assertIn("output/", text)


@unittest.skipUnless(POSIX, "process isolation needs fork")
class VerboseServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        root = Path(cls.folder.name)
        (root / "data").mkdir()
        (root / "data" / "notes.txt").write_text("alpha\n")
        cls.service = SandboxService(
            ServerConfig(
                read_directories={"data": root / "data"},
                wall_seconds=3.0,
                verbose=True,
            )
        )

    @classmethod
    def tearDownClass(cls):
        cls.service.close()
        cls.folder.cleanup()

    def test_refusal_names_the_rule_the_stage_and_the_code(self):
        result = self.service.run_python(
            "total = 1 + 1\nimport subprocess\nsubprocess.run(['id'])"
        )
        self.assertEqual(result["status"], "policy_rejected")
        explanation = result["explanation"]
        self.assertEqual(explanation["decision"], "blocked")
        self.assertEqual(explanation["rule_id"], "import-allowlist")
        self.assertIn("before", explanation["stage"].lower())
        self.assertEqual(explanation["caught"][0]["line"], 2)
        self.assertEqual(explanation["caught"][0]["code"], "import subprocess")
        self.assertIn("subprocess", explanation["summary"])

    def test_run_time_refusal_and_limit_are_explained(self):
        refused = self.service.run_python("open('data/../x.txt').read()")
        self.assertEqual(refused["explanation"]["rule_id"], "file-grants")
        self.assertIn("open(", refused["explanation"]["caught"][0]["code"])
        looping = self.service.run_python("while True:\n    pass")
        self.assertEqual(looping["explanation"]["decision"], "limited")
        self.assertEqual(looping["explanation"]["rule_id"], "resource-limits")

    def test_allowed_run_carries_no_explanation(self):
        result = self.service.run_python("open('data/notes.txt').read()")
        self.assertEqual(result["status"], "ok")
        self.assertNotIn("explanation", result)
        self.assertNotIn("hint", result)


class ConfigurationTest(unittest.TestCase):
    def test_invalid_configuration_is_refused(self):
        with tempfile.TemporaryDirectory() as folder:
            for config in (
                ServerConfig(
                    read_directories={"data": Path(folder) / "missing"}
                ),
                ServerConfig(read_directories={"bad-name": Path(folder)}),
                ServerConfig(read_directories={"_hidden": Path(folder)}),
                ServerConfig(
                    read_directories={"d": Path(folder)},
                    write_directories={"d": Path(folder).parent},
                ),
            ):
                with self.subTest(config=config):
                    with self.assertRaises(ConfigurationError):
                        config.roots()
        with self.assertRaises(ConfigurationError):
            ServerConfig(libraries=("not_a_profile",)).grants()

    def test_command_line_builds_the_configuration(self):
        with tempfile.TemporaryDirectory() as folder:
            config = parse_config(
                ["--read-dir", f"data={folder}", "--wall-seconds", "4"]
            )
            self.assertEqual(config.read_directories, {"data": Path(folder)})
            self.assertEqual(config.wall_seconds, 4.0)
            self.assertEqual(config.libraries, ())
            self.assertEqual(config.limits.max_collection_items, 1000)
            self.assertFalse(config.verbose)

    def test_data_limits_and_library_bound_are_operator_options(self):
        config = parse_config(
            [
                "--limits",
                "data",
                "--max-library-cells",
                "123456",
                "--library",
                "datetime",
                "--library",
                "re",
            ]
        )
        self.assertEqual(config.limits.max_collection_items, 100_000)
        self.assertEqual(config.limits.max_source_bytes, 1_048_576)
        self.assertEqual(config.grants().max_library_cells, 123_456)
        self.assertEqual(config.libraries, ("datetime", "re"))

    def test_single_limits_override_the_profile(self):
        config = parse_config(
            [
                "--limits",
                "data",
                "--max-steps",
                "50000",
                "--max-collection-items",
                "2000",
                "--verbose",
            ]
        )
        self.assertEqual(config.limits.max_steps, 50_000)
        self.assertEqual(config.limits.max_collection_items, 2_000)
        self.assertEqual(config.limits.max_source_bytes, 1_048_576)
        self.assertTrue(config.verbose)
        with self.assertRaises(ValueError):
            parse_config(["--max-steps", "0"])

    def test_standard_library_profiles_run_through_the_service(self):
        service = SandboxService(
            ServerConfig(libraries=("datetime", "re"), syscall_filter="auto")
        )
        try:
            result = service.run_python(
                "import re\nfrom datetime import date\n"
                "[re.findall(r'\\d+', 'a1b22'), date(2024, 2, 29).weekday()]"
            )
        finally:
            service.close()
        self.assertEqual(result["status"], "ok", result)
        self.assertEqual(result["value"], [["1", "22"], 3])


@unittest.skipUnless(POSIX and mcp is not None, "needs the mcp package")
class ProtocolTest(unittest.TestCase):
    """Starts the real server process and talks to it as an MCP client."""

    def test_client_lists_and_calls_the_tools(self):
        from mcp import Client, StdioServerParameters

        async def scenario(folder: str) -> dict:
            parameters = StdioServerParameters(
                command=sys.executable,
                args=[
                    "-m",
                    "sandbox.integrations.mcp_server",
                    "--read-dir",
                    f"data={folder}",
                    "--wall-seconds",
                    "5",
                    "--verbose",
                ],
                cwd=str(Path(__file__).resolve().parents[1]),
            )
            async with Client(parameters) as client:
                tools = await client.list_tools()

                async def call(name: str, arguments: dict) -> dict:
                    result = await client.call_tool(name, arguments)
                    return json.loads(result.content[0].text)

                return {
                    "tools": sorted(tool.name for tool in tools.tools),
                    "value": await call(
                        "run_python", {"code": "f'{sum(range(5))} total'"}
                    ),
                    "file": await call(
                        "run_python", {"code": "open('data/a.txt').read()"}
                    ),
                    "escape": await call(
                        "run_python", {"code": "import os\nos.listdir('/')"}
                    ),
                    "first": await call(
                        "run_python", {"code": "n = 7", "keep_state": True}
                    ),
                    "second": await call(
                        "run_python", {"code": "n * 6", "keep_state": True}
                    ),
                    "reset": await call("reset_session", {}),
                    "info": await call("sandbox_info", {}),
                    "audit": await call("audit_log", {"run_id": 0}),
                }

        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "a.txt").write_text("from the granted directory")
            outcome = asyncio.run(scenario(folder))
        self.assertEqual(
            outcome["tools"],
            ["audit_log", "reset_session", "run_python", "sandbox_info"],
        )
        self.assertEqual(outcome["value"]["value"], "10 total")
        self.assertEqual(outcome["file"]["value"], "from the granted directory")
        self.assertEqual(outcome["escape"]["status"], "policy_rejected")
        self.assertIn("rule", outcome["escape"]["explanation"])
        self.assertEqual(outcome["audit"]["code"], "n * 6")
        self.assertEqual(outcome["second"]["value"], 42)
        self.assertTrue(outcome["reset"]["session_discarded"])
        self.assertEqual(outcome["info"]["readable_directories"], ["data"])


if __name__ == "__main__":
    unittest.main()
