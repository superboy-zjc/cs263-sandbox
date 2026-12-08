"""Tests of the model connections against local stand-in servers.

Each test starts a small HTTP server on the loopback address that answers
like the provider's API and records what it was sent. The real SDKs are
used, with a made-up key; no request leaves the machine.
"""

import asyncio
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import threading
import unittest

from demo.llm import ProviderError, ToolResult, ToolSpec, open_session
from demo.settings import LlmSettings


try:
    import anthropic  # noqa: F401
    import openai  # noqa: F401
except ImportError:  # pragma: no cover - the SDKs are optional.
    anthropic = openai = None

TOOLS = (
    ToolSpec(
        "run_python",
        "Run Python.",
        {
            "type": "object",
            "properties": {"code": {"type": "string"}},
            "required": ["code"],
        },
    ),
)
KEY = "test-key-not-real"


class _FakeApi:
    """A loopback HTTP server that replays prepared JSON answers."""

    def __init__(self, answers: list[tuple[int, dict]]):
        self.answers = list(answers)
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("content-length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append(
                    {
                        "path": self.path,
                        "headers": {
                            k.lower(): v for k, v in self.headers.items()
                        },
                        "body": body,
                    }
                )
                status, answer = (
                    outer.answers.pop(0)
                    if outer.answers
                    else (500, {"error": {"message": "no answer left"}})
                )
                data = json.dumps(answer).encode()
                self.send_response(status)
                self.send_header("content-type", "application/json")
                self.send_header("content-length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *arguments):
                return None

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.address = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _claude(content: list[dict], stop: str, **extra) -> tuple[int, dict]:
    return 200, {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-opus-5-5",
        "content": content,
        "stop_reason": stop,
        "stop_sequence": None,
        "usage": {"input_tokens": 12, "output_tokens": 7},
        **extra,
    }


def _completion(message: dict, finish: str) -> tuple[int, dict]:
    return 200, {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 0,
        "model": "local-model",
        "choices": [{"index": 0, "message": message, "finish_reason": finish}],
        "usage": {
            "prompt_tokens": 9,
            "completion_tokens": 4,
            "total_tokens": 13,
        },
    }


@unittest.skipIf(anthropic is None, "the provider SDKs are not installed")
class AnthropicSessionTest(unittest.TestCase):
    def _settings(self, api: _FakeApi, **changes) -> LlmSettings:
        values = {
            "provider": "anthropic",
            "model": "claude-opus-5-5",
            "base_url": api.address,
            "api_key": KEY,
            "timeout_seconds": 10,
        }
        values.update(changes)
        return LlmSettings(**values)

    def test_tool_round_trip_keeps_the_history_append_only(self):
        api = _FakeApi(
            [
                _claude(
                    [
                        {
                            "type": "thinking",
                            "thinking": "Compute it.",
                            "signature": "sig",
                        },
                        {"type": "text", "text": "Let me compute that."},
                        {
                            "type": "tool_use",
                            "id": "toolu_1",
                            "name": "run_python",
                            "input": {"code": "1 + 1"},
                        },
                    ],
                    "tool_use",
                ),
                _claude(
                    [{"type": "text", "text": "The answer is 2."}], "end_turn"
                ),
            ]
        )
        self.addCleanup(api.close)

        async def scenario():
            session = open_session(
                self._settings(api), "You analyse data.", TOOLS
            )
            try:
                session.add_user("What is 1 + 1?")
                first = await session.complete()
                session.add_tool_results(
                    [ToolResult("toolu_1", "run_python", '{"value": 2}')]
                )
                second = await session.complete()
            finally:
                await session.close()
            return first, second

        first, second = asyncio.run(scenario())
        self.assertEqual(first.stop, "tools")
        self.assertEqual(first.text, "Let me compute that.")
        self.assertEqual(first.tool_calls[0].arguments, {"code": "1 + 1"})
        self.assertEqual(second.stop, "end")
        self.assertEqual(second.text, "The answer is 2.")
        self.assertEqual(second.usage["input_tokens"], 12)

        one, two = (request["body"] for request in api.requests)
        # The SDK decides which header carries the key; it must be sent once.
        sent = api.requests[0]["headers"]
        self.assertIn(
            KEY, sent.get("x-api-key", "") + sent.get("authorization", "")
        )
        self.assertIn(
            "server-side-fallback", api.requests[0]["headers"]["anthropic-beta"]
        )
        self.assertEqual(one["fallbacks"], "default")
        self.assertEqual(one["thinking"], {"type": "adaptive"})
        self.assertEqual(one["output_config"], {"effort": "medium"})
        self.assertEqual(one["cache_control"], {"type": "ephemeral"})
        self.assertNotIn("temperature", one)
        self.assertEqual(one["tools"][0]["name"], "run_python")
        # The prefix of the second request is the first request, unchanged.
        self.assertEqual(two["system"], one["system"])
        self.assertEqual(two["tools"], one["tools"])
        self.assertEqual(two["messages"][0], one["messages"][0])
        reply = two["messages"][1]
        self.assertEqual(reply["role"], "assistant")
        self.assertEqual(
            [block["type"] for block in reply["content"]],
            ["thinking", "text", "tool_use"],
        )
        self.assertEqual(reply["content"][0]["signature"], "sig")
        result = two["messages"][2]["content"][0]
        self.assertEqual(result["type"], "tool_result")
        self.assertEqual(result["tool_use_id"], "toolu_1")
        self.assertFalse(result["is_error"])

    def test_refusal_and_cut_off_are_reported_as_such(self):
        api = _FakeApi(
            [
                _claude(
                    [],
                    "refusal",
                    stop_details={
                        "type": "refusal",
                        "category": "cyber",
                        "explanation": "This request was declined.",
                    },
                ),
                _claude([{"type": "text", "text": "Partial"}], "max_tokens"),
            ]
        )
        self.addCleanup(api.close)

        async def scenario():
            session = open_session(
                self._settings(api, refusal_fallback=False, effort="high"),
                "System.",
                TOOLS,
            )
            try:
                session.add_user("Do something harmful.")
                refused = await session.complete()
                session.add_user("Write a long report.")
                cut = await session.complete()
            finally:
                await session.close()
            return refused, cut

        refused, cut = asyncio.run(scenario())
        self.assertEqual(refused.stop, "refusal")
        self.assertEqual(refused.refusal, "This request was declined.")
        self.assertEqual(refused.tool_calls, ())
        self.assertEqual(cut.stop, "length")
        first = api.requests[0]
        self.assertNotIn("fallbacks", first["body"])
        self.assertNotIn(
            "server-side-fallback", first["headers"].get("anthropic-beta", "")
        )
        self.assertEqual(first["body"]["output_config"], {"effort": "high"})
        # The declined turn is not replayed; the history stays well formed.
        roles = [
            message["role"] for message in api.requests[1]["body"]["messages"]
        ]
        self.assertEqual(roles, ["user", "assistant", "user"])

    def test_api_errors_become_messages_without_the_key(self):
        cases = {
            401: "auth",
            403: "auth",
            404: "not_found",
            400: "bad_request",
        }
        for status, kind in cases.items():
            with self.subTest(status=status):
                api = _FakeApi(
                    [
                        (
                            status,
                            {
                                "type": "error",
                                "error": {
                                    "type": "error",
                                    "message": f"problem {status}",
                                },
                            },
                        )
                    ]
                )
                self.addCleanup(api.close)

                async def scenario(api=api):
                    session = open_session(self._settings(api), "System.", ())
                    try:
                        session.add_user("Hello")
                        await session.complete()
                    finally:
                        await session.close()

                with self.assertRaises(ProviderError) as caught:
                    asyncio.run(scenario())
                self.assertEqual(caught.exception.kind, kind)
                self.assertNotIn(KEY, caught.exception.message)

    def test_custom_address_never_gets_a_key_from_the_environment(self):
        settings = LlmSettings(
            provider="anthropic",
            model="claude-opus-5-5",
            base_url="http://127.0.0.1:9",
        )
        with self.assertRaises(ProviderError) as caught:
            open_session(settings, "System.", ())
        self.assertEqual(caught.exception.kind, "config")


@unittest.skipIf(openai is None, "the provider SDKs are not installed")
class OpenAISessionTest(unittest.TestCase):
    def _settings(self, api: _FakeApi, **changes) -> LlmSettings:
        values = {
            "provider": "openai",
            "model": "local-model",
            "base_url": api.address + "/v1",
            "api_key": KEY,
            "max_output_tokens": 0,
            "timeout_seconds": 10,
        }
        values.update(changes)
        return LlmSettings(**values)

    def test_tool_round_trip(self):
        api = _FakeApi(
            [
                _completion(
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "run_python",
                                    "arguments": '{"code": "2 * 3"}',
                                },
                            },
                            {
                                "id": "call_2",
                                "type": "function",
                                "function": {
                                    "name": "run_python",
                                    "arguments": "not json",
                                },
                            },
                        ],
                    },
                    "tool_calls",
                ),
                _completion(
                    {"role": "assistant", "content": "It is 6."}, "stop"
                ),
            ]
        )
        self.addCleanup(api.close)

        async def scenario():
            session = open_session(
                self._settings(api), "You analyse data.", TOOLS
            )
            try:
                session.add_user("What is 2 * 3?")
                first = await session.complete()
                session.add_tool_results(
                    [
                        ToolResult("call_1", "run_python", '{"value": 6}'),
                        ToolResult(
                            "call_2", "run_python", '{"error": "x"}', True
                        ),
                    ]
                )
                second = await session.complete()
            finally:
                await session.close()
            return first, second

        first, second = asyncio.run(scenario())
        self.assertEqual(first.stop, "tools")
        self.assertEqual(first.tool_calls[0].arguments, {"code": "2 * 3"})
        self.assertIsNotNone(first.tool_calls[1].error)
        self.assertEqual(second.text, "It is 6.")
        one, two = (request["body"] for request in api.requests)
        self.assertEqual(api.requests[0]["path"], "/v1/chat/completions")
        self.assertEqual(
            api.requests[0]["headers"]["authorization"], f"Bearer {KEY}"
        )
        self.assertEqual(one["messages"][0]["role"], "system")
        self.assertEqual(one["tools"][0]["function"]["name"], "run_python")
        self.assertNotIn("max_tokens", one)
        self.assertNotIn("temperature", one)
        self.assertEqual(two["messages"][:2], one["messages"])
        self.assertEqual(
            [message["role"] for message in two["messages"]],
            ["system", "user", "assistant", "tool", "tool"],
        )
        self.assertEqual(two["messages"][3]["tool_call_id"], "call_1")

    def test_output_cap_and_cut_off(self):
        api = _FakeApi(
            [_completion({"role": "assistant", "content": "Part"}, "length")]
        )
        self.addCleanup(api.close)

        async def scenario():
            session = open_session(
                self._settings(api, max_output_tokens=256), "System.", ()
            )
            try:
                session.add_user("Hello")
                return await session.complete()
            finally:
                await session.close()

        reply = asyncio.run(scenario())
        self.assertEqual(reply.stop, "length")
        self.assertEqual(api.requests[0]["body"]["max_tokens"], 256)
        self.assertNotIn("tools", api.requests[0]["body"])

    def test_unreachable_server_is_a_connection_problem(self):
        settings = LlmSettings(
            provider="openai",
            model="local-model",
            base_url="http://127.0.0.1:9/v1",
            timeout_seconds=5,
        )

        async def scenario():
            session = open_session(settings, "System.", ())
            try:
                session.add_user("Hello")
                await session.complete()
            finally:
                await session.close()

        with self.assertRaises(ProviderError) as caught:
            asyncio.run(scenario())
        self.assertEqual(caught.exception.kind, "connection")


if __name__ == "__main__":
    unittest.main()
