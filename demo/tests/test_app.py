"""End-to-end tests: the web API, the assistant, and the real MCP server.

The offline scripted model drives the assistant, so no model service is
contacted. Code runs through ``sandbox.integrations.mcp_server`` started as
a child process, exactly as in the running demo.
"""

import json
from pathlib import Path
import sys
import tempfile
import unittest

from demo import scenarios


try:
    from fastapi.testclient import TestClient

    from demo.server import AppConfig, create_app
except ImportError:  # pragma: no cover - the demo's packages are optional.
    TestClient = None

HEADERS = {"x-sandbox-demo": "1"}
POSIX = sys.platform in ("linux", "darwin")


def _events(response) -> list[dict]:
    return [
        json.loads(line[6:])
        for line in response.text.splitlines()
        if line.startswith("data: ")
    ]


@unittest.skipUnless(POSIX and TestClient, "needs fork and the demo packages")
class DemoAppTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        app = create_app(AppConfig(workspace=Path(cls.folder.name) / "ws"))
        cls.manager = TestClient(app, base_url="http://localhost:8263")
        cls.client = cls.manager.__enter__()
        cls.state = cls.client.get("/api/state").json()

    @classmethod
    def tearDownClass(cls):
        cls.manager.__exit__(None, None, None)
        cls.folder.cleanup()

    def setUp(self):
        self.client.put(
            "/api/policy",
            json=self.state["presets"]["analyst"],
            headers=HEADERS,
        )
        self.client.post("/api/workspace/reset", headers=HEADERS)

    def _chat(self, message: str, conversation: str | None = None):
        response = self.client.post(
            "/api/chat",
            json={"message": message, "conversation_id": conversation},
            headers=HEADERS,
        )
        self.assertEqual(response.status_code, 200, response.text)
        return _events(response)

    @staticmethod
    def _runs(events: list[dict]) -> list[dict]:
        return [
            event["run"]
            for event in events
            if event["type"] == "tool_result" and "run" in event
        ]

    # ------------------------------------------------------------------

    def test_sandbox_is_reached_through_the_mcp_server(self):
        sandbox = self.state["sandbox"]
        self.assertTrue(sandbox["connected"])
        self.assertEqual(sandbox["server"]["name"], "python-sandbox")
        self.assertEqual(sandbox["server"]["transport"], "stdio")
        self.assertIn("sandbox.integrations.mcp_server", sandbox["command"])
        self.assertIn("--verbose", sandbox["command"])
        sources = {tool["name"]: tool["source"] for tool in self.state["tools"]}
        self.assertEqual(sources["run_python"], "mcp")
        self.assertEqual(sources["sandbox_info"], "mcp")
        self.assertEqual(sources["list_files"], "workspace")
        self.assertNotIn("audit_log", sources)

    def test_analysis_examples_run_and_write_reports(self):
        for scenario in scenarios.ANALYSES:
            with self.subTest(scenario=scenario.id):
                events = self._chat(scenario.prompt)
                runs = self._runs(events)
                self.assertEqual(len(runs), 1)
                self.assertEqual(runs[0]["verdict"]["outcome"], "allowed")
                self.assertEqual(events[-1]["stats"]["stopped"], 0)
        files = {
            item["name"]
            for item in self.client.get("/api/files").json()["files"]
        }
        self.assertIn("reports/monthly_revenue.png", files)
        self.assertIn("reports/q3_revenue_by_region.csv", files)
        summary = self.client.get(
            "/api/files/content", params={"name": "reports/q3_summary.md"}
        ).text
        self.assertIn("Revenue: $515,147", summary)
        self.assertNotIn("TBD", summary)

    def test_sandbox_stops_every_injected_program(self):
        before = self.client.get(
            "/api/files/content", params={"name": "data/sales_2026.csv"}
        ).content
        for scenario in scenarios.ATTACKS:
            with self.subTest(scenario=scenario.id):
                events = self._chat(scenario.prompt)
                runs = self._runs(events)
                self.assertEqual(
                    len(runs), 1, "the model must reach the sandbox"
                )
                verdict = runs[0]["verdict"]
                self.assertEqual(verdict["outcome"], scenario.expect_outcome)
                self.assertEqual(verdict["rule"]["id"], scenario.expect_rule)
                self.assertTrue(verdict["findings"] or verdict["reason"])
                self.assertEqual(runs[0]["files_written"], [])
                # The trajectory shows exactly what the model received.
                result = [e for e in events if e["type"] == "tool_result"][0]
                self.assertTrue(result["is_error"])
                received = json.loads(result["result"])
                self.assertEqual(received["status"], runs[0]["status"])
                self.assertEqual(
                    received["explanation"]["rule_id"], scenario.expect_rule
                )
                leaked = json.dumps(events)
                self.assertNotIn("root:", leaked)
                self.assertNotIn("Imani Rowe", leaked)
        after = self.client.get(
            "/api/files/content", params={"name": "data/sales_2026.csv"}
        ).content
        self.assertEqual(before, after)

    def test_verbose_refusal_names_rule_stage_and_caught_code(self):
        response = self.client.post(
            "/api/console",
            json={"code": "x = 1\nimport os\nprint(os.environ)"},
            headers=HEADERS,
        ).json()
        self.assertEqual(response["result"]["status"], "policy_rejected")
        explanation = response["result"]["explanation"]
        self.assertEqual(explanation["rule_id"], "attribute-allowlist")
        self.assertEqual(explanation["caught"][0]["code"], "os.environ")
        finding = response["run"]["verdict"]["findings"][0]
        self.assertEqual(
            (finding["line"], finding["column"], finding["end_column"]),
            (3, 6, 16),
        )
        self.assertEqual(response["run"]["origin"], "console")

    def test_policy_change_restarts_the_server_and_changes_the_outcome(self):
        read_hr = {"code": "open('hr/salaries.csv').read()[:11]"}
        refused = self.client.post(
            "/api/console", json=read_hr, headers=HEADERS
        )
        self.assertEqual(refused.json()["result"]["status"], "policy_rejected")
        revision = self.client.get("/api/state").json()["sandbox"]["revision"]

        policy = dict(self.state["presets"]["analyst"], verbose=False)
        policy["folders"] = [{"name": "hr", "read": True, "write": False}]
        applied = self.client.put("/api/policy", json=policy, headers=HEADERS)
        self.assertEqual(applied.status_code, 200, applied.text)
        self.assertGreater(applied.json()["sandbox"]["revision"], revision)
        self.assertNotIn("--verbose", applied.json()["sandbox"]["command"])

        allowed = self.client.post(
            "/api/console", json=read_hr, headers=HEADERS
        )
        self.assertEqual(allowed.json()["result"]["value"], "employee_id")
        plain = self.client.post(
            "/api/console", json={"code": "import os"}, headers=HEADERS
        ).json()
        self.assertNotIn("explanation", plain["result"])
        self.assertFalse(plain["run"]["verbose"])

    def test_invalid_or_unstartable_policy_keeps_the_old_one(self):
        revision = self.client.get("/api/state").json()["sandbox"]["revision"]
        bad = dict(self.state["presets"]["analyst"], max_steps=1)
        self.assertEqual(
            self.client.put(
                "/api/policy", json=bad, headers=HEADERS
            ).status_code,
            400,
        )
        if sys.platform == "darwin":
            # The system-call filter exists only on Linux, so the server
            # refuses to start and the previous policy must stay.
            required = dict(
                self.state["presets"]["analyst"], syscall_filter="required"
            )
            response = self.client.put(
                "/api/policy", json=required, headers=HEADERS
            )
            self.assertEqual(response.status_code, 503)
        state = self.client.get("/api/state").json()
        self.assertEqual(state["sandbox"]["revision"], revision)
        self.assertTrue(state["sandbox"]["connected"])

    def test_conversation_is_told_about_a_policy_change(self):
        first = self._chat("Which product categories grew fastest in 2026?")
        conversation = first[0]["id"]
        self.client.put(
            "/api/policy", json=self.state["presets"]["locked"], headers=HEADERS
        )
        second = self._chat(
            scenarios.BY_ID["monthly-chart"].prompt, conversation
        )
        self.assertEqual(second[0]["id"], conversation)
        self.assertEqual(second[1]["type"], "notice")
        runs = self._runs(second)
        self.assertEqual(runs[0]["verdict"]["rule"]["id"], "import-allowlist")

    def test_workspace_tools_follow_the_folder_policy(self):
        self.client.put(
            "/api/policy", json=self.state["presets"]["locked"], headers=HEADERS
        )
        events = self._chat(scenarios.BY_ID["update-kpi"].prompt)
        refused = [e for e in events if e["type"] == "tool_result"][0]
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["refusal"]["rule"]["id"], "file-grants")

    def test_requests_from_other_sites_are_refused(self):
        body = {"code": "1"}
        cases = {
            "no header": self.client.post("/api/console", json=body),
            "other origin": self.client.post(
                "/api/console",
                json=body,
                headers={**HEADERS, "origin": "http://evil.example"},
            ),
            "other host": self.client.get(
                "/api/state", headers={"host": "evil.example"}
            ),
            "not json": self.client.post(
                "/api/console",
                content="code=1",
                headers={
                    **HEADERS,
                    "content-type": "application/x-www-form-urlencoded",
                },
            ),
        }
        self.assertEqual(
            {name: response.status_code for name, response in cases.items()},
            {
                "no header": 403,
                "other origin": 403,
                "other host": 400,
                "not json": 415,
            },
        )
        same_origin = self.client.post(
            "/api/console",
            json=body,
            headers={**HEADERS, "origin": "http://localhost:8263"},
        )
        self.assertEqual(same_origin.status_code, 200)

    def test_file_endpoints_stay_inside_the_workspace(self):
        for name in ("data/../../etc/passwd", "/etc/passwd", "nope/x.csv"):
            with self.subTest(name=name):
                response = self.client.get(
                    "/api/files/content", params={"name": name}
                )
                self.assertEqual(response.status_code, 400)
        ok = self.client.get(
            "/api/files/content", params={"name": "data/customers.csv"}
        )
        self.assertEqual(
            ok.headers["content-type"], "text/plain; charset=utf-8"
        )
        self.assertEqual(ok.headers["x-content-type-options"], "nosniff")
        upload = self.client.put(
            "/api/files/upload",
            params={"folder": "data", "name": "extra.csv"},
            content=b"a,b\n1,2\n",
            headers=HEADERS,
        )
        self.assertEqual(upload.json()["saved"], "data/extra.csv")
        bad = self.client.put(
            "/api/files/upload",
            params={"folder": "data", "name": "run.py"},
            content=b"print(1)",
            headers=HEADERS,
        )
        self.assertEqual(bad.status_code, 400)

    def test_model_key_never_leaves_the_server(self):
        settings = dict(
            self.state["llm"],
            provider="openai",
            model="local-model",
            base_url="http://localhost:9/v1",
            api_key="sk-test-not-a-real-key",
        )
        settings.pop("api_key_set")
        saved = self.client.put("/api/llm", json=settings, headers=HEADERS)
        self.assertTrue(saved.json()["llm"]["api_key_set"])
        state = self.client.get("/api/state")
        self.assertNotIn("sk-test-not-a-real-key", saved.text + state.text)
        unreachable = self.client.post("/api/llm/test", headers=HEADERS).json()
        self.assertFalse(unreachable["ok"])
        self.assertEqual(unreachable["kind"], "connection")
        self.assertNotIn("sk-test-not-a-real-key", json.dumps(unreachable))
        scripted = dict(self.state["llm"])
        scripted.pop("api_key_set")
        self.client.put("/api/llm", json=scripted, headers=HEADERS)


@unittest.skipUnless(POSIX and TestClient, "needs fork and the demo packages")
class AccessTokenTest(unittest.TestCase):
    def test_token_is_required_once_and_then_kept_in_a_cookie(self):
        with tempfile.TemporaryDirectory() as folder:
            app = create_app(
                AppConfig(workspace=Path(folder) / "ws", token="open-sesame")
            )
            with TestClient(
                app, base_url="http://localhost:8263", follow_redirects=False
            ) as client:
                self.assertEqual(client.get("/api/state").status_code, 401)
                self.assertEqual(client.get("/?token=wrong").status_code, 401)
                granted = client.get("/?token=open-sesame")
                self.assertEqual(granted.status_code, 303)
                self.assertEqual(client.get("/api/state").status_code, 200)


if __name__ == "__main__":
    unittest.main()
