"""Tests of the assistant's conversation bookkeeping."""

import asyncio
import unittest

from demo import agent
from demo.llm import ProviderError
from demo.settings import LlmSettings, policy_presets


class _Sandbox:
    policy = policy_presets(("data", "reports"))["analyst"]
    info = {"description": ""}
    revision = 1


class _Toolbox:
    @staticmethod
    def specs():
        return ()


class _Session:
    def __init__(self):
        self.closed = False

    async def close(self):
        self.closed = True


class ConversationLimitTest(unittest.TestCase):
    def setUp(self):
        self.assistant = agent.Assistant(_Sandbox(), _Toolbox())
        self.sessions = []
        original = agent.open_session

        def fake_open(settings, system, tools):
            session = _Session()
            self.sessions.append(session)
            return session

        agent.open_session = fake_open
        self.addCleanup(setattr, agent, "open_session", original)

    def _open(self):
        return asyncio.run(self.assistant.open(LlmSettings()))

    def test_oldest_idle_conversation_is_closed_first(self):
        first = self._open()
        for _ in range(agent.MAX_CONVERSATIONS - 1):
            self._open()
        asyncio.run(first.lock.acquire())
        self._open()
        self.assertIsNotNone(self.assistant.get(first.id))
        self.assertFalse(self.sessions[0].closed)
        self.assertTrue(self.sessions[1].closed)

    def test_running_conversations_are_never_closed(self):
        conversations = [self._open() for _ in range(agent.MAX_CONVERSATIONS)]
        for conversation in conversations:
            asyncio.run(conversation.lock.acquire())
        with self.assertRaises(ProviderError) as raised:
            self._open()
        self.assertEqual(raised.exception.kind, "busy")
        self.assertFalse(any(session.closed for session in self.sessions))


if __name__ == "__main__":
    unittest.main()
