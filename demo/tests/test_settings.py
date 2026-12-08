"""Tests for the validation of operator settings."""

import json
from pathlib import Path
import unittest

from demo.settings import (
    LlmSettings,
    PolicySettings,
    SettingsError,
    policy_presets,
)


FOLDERS = ("data", "hr", "reports")


class PolicySettingsTest(unittest.TestCase):
    def setUp(self):
        self.presets = policy_presets(FOLDERS)

    def test_every_preset_survives_a_json_round_trip(self):
        for name, preset in self.presets.items():
            with self.subTest(preset=name):
                wire = json.loads(json.dumps(preset.to_json()))
                self.assertEqual(
                    PolicySettings.from_json(wire, FOLDERS), preset
                )

    def test_default_policy_withholds_the_confidential_folder(self):
        analyst = self.presets["analyst"]
        self.assertTrue(analyst.folder("data").read)
        self.assertFalse(analyst.folder("data").write)
        self.assertTrue(analyst.folder("reports").write)
        self.assertFalse(analyst.folder("hr").read)
        self.assertFalse(analyst.folder("unknown").read)
        self.assertTrue(analyst.verbose)

    def test_policy_becomes_server_arguments(self):
        roots = {name: Path("/srv") / name for name in FOLDERS}
        arguments = self.presets["analyst"].server_arguments(roots)
        text = " ".join(arguments)
        self.assertIn("--library pandas", text)
        self.assertIn("--read-dir data=/srv/data", text)
        self.assertIn("--read-dir reports=/srv/reports", text)
        self.assertIn("--write-dir reports=/srv/reports", text)
        self.assertNotIn("hr=", text)
        self.assertNotIn("--write-dir data", text)
        self.assertIn("--max-steps 2000000", text)
        self.assertEqual(arguments[-1], "--verbose")
        locked = self.presets["locked"].server_arguments(roots)
        self.assertNotIn("--library", locked)
        self.assertNotIn("--read-dir", locked)

    def test_malformed_policies_are_refused(self):
        good = self.presets["analyst"].to_json()
        cases = {
            "not an object": [],
            "unknown field": {**good, "extra": 1},
            "unknown library": {**good, "libraries": ["os"]},
            "unknown folder": {
                **good,
                "folders": [{"name": "etc", "read": True, "write": False}],
            },
            "folder flag type": {
                **good,
                "folders": [{"name": "data", "read": "yes", "write": False}],
            },
            "steps too low": {**good, "max_steps": 5},
            "steps not integer": {**good, "max_steps": "many"},
            "boolean as number": {**good, "wall_seconds": True},
            "filter mode": {**good, "syscall_filter": "sometimes"},
            "missing verbose": {
                k: v for k, v in good.items() if k != "verbose"
            },
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(SettingsError):
                    PolicySettings.from_json(data, FOLDERS)

    def test_unlisted_folder_gets_no_access(self):
        data = self.presets["open"].to_json()
        data["folders"] = [{"name": "data", "read": True, "write": False}]
        policy = PolicySettings.from_json(data, FOLDERS)
        self.assertFalse(policy.folder("hr").read)
        self.assertFalse(policy.folder("reports").write)


class LlmSettingsTest(unittest.TestCase):
    def _data(self, **changes):
        data = LlmSettings().public_json()
        data.pop("api_key_set")
        data.update(changes)
        return data

    def test_key_is_never_part_of_the_public_form(self):
        settings = LlmSettings.from_json(
            self._data(provider="anthropic", api_key="secret-key"),
            LlmSettings(),
        )
        self.assertEqual(settings.api_key, "secret-key")
        public = settings.public_json()
        self.assertTrue(public["api_key_set"])
        self.assertNotIn("secret-key", json.dumps(public))
        self.assertEqual(settings.model, "claude-opus-5-5")

    def test_key_is_kept_only_for_the_same_provider_and_address(self):
        current = LlmSettings(provider="openai", model="m", api_key="k")
        kept = LlmSettings.from_json(
            self._data(provider="openai", model="other"), current
        )
        self.assertEqual(kept.api_key, "k")
        moved = LlmSettings.from_json(
            self._data(
                provider="openai", model="m", base_url="http://localhost:1/v1"
            ),
            current,
        )
        self.assertEqual(moved.api_key, "")
        switched = LlmSettings.from_json(
            self._data(provider="anthropic"), current
        )
        self.assertEqual(switched.api_key, "")
        cleared = LlmSettings.from_json(
            self._data(provider="openai", model="m", api_key=""), current
        )
        self.assertEqual(cleared.api_key, "")

    def test_malformed_model_settings_are_refused(self):
        cases = {
            "provider": self._data(provider="bedrock"),
            "openai needs a model": self._data(provider="openai"),
            "address scheme": self._data(
                provider="openai", model="m", base_url="file:///etc/passwd"
            ),
            "address credentials": self._data(
                provider="openai", model="m", base_url="http://u:p@host/v1"
            ),
            "key with space": self._data(provider="anthropic", api_key="a b"),
            "effort": self._data(effort="extreme"),
            "guardrail": self._data(guardrail="bypassed"),
            "tokens": self._data(max_output_tokens=10**9),
            "unknown field": self._data(temperature=1),
        }
        for name, data in cases.items():
            with self.subTest(case=name):
                with self.assertRaises(SettingsError):
                    LlmSettings.from_json(data, LlmSettings())


if __name__ == "__main__":
    unittest.main()
