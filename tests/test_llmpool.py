"""LLM pool: ordered failover among already-built backends, with a cooldown
after repeated failures and a persisted call log."""

import tempfile
import unittest
from pathlib import Path

from sara.llmpool import LLMPool
from sara.providers import BaseProvider, LLMError


class _FakeProvider(BaseProvider):
    def __init__(self, label, is_remote=False, host="x", fail=False):
        self.name = label
        self.is_remote = is_remote
        self.host = host
        self.fail = fail
        self.calls = 0

    def chat(self, messages, tools=None):
        self.calls += 1
        if self.fail:
            raise RuntimeError(f"{self.name} is down")
        return {"content": f"reply from {self.name}"}

    def ping(self):
        if self.fail:
            raise RuntimeError("unreachable")
        return [self.name]


class Failover(unittest.TestCase):
    def test_single_backend_behaves_like_the_backend_itself(self):
        primary = _FakeProvider("primary")
        pool = LLMPool([("primary", primary)])
        reply = pool.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(reply["content"], "reply from primary")
        self.assertEqual(primary.calls, 1)

    def test_falls_back_to_second_backend_on_failure(self):
        primary = _FakeProvider("primary", fail=True)
        backup = _FakeProvider("backup")
        pool = LLMPool([("primary", primary), ("backup", backup)])
        reply = pool.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(reply["content"], "reply from backup")

    def test_all_backends_failing_raises(self):
        a = _FakeProvider("a", fail=True)
        b = _FakeProvider("b", fail=True)
        pool = LLMPool([("a", a), ("b", b)])
        with self.assertRaises(LLMError):
            pool.chat([{"role": "user", "content": "hi"}])

    def test_cooldown_skips_backend_after_threshold_failures(self):
        primary = _FakeProvider("primary", fail=True)
        backup = _FakeProvider("backup")
        pool = LLMPool([("primary", primary), ("backup", backup)], fail_threshold=2, cooldown_seconds=60)
        for _ in range(3):
            pool.chat([{"role": "user", "content": "hi"}])
        health = {h["label"]: h for h in pool.health()}
        self.assertTrue(health["primary"]["in_cooldown"])
        # once in cooldown, primary is skipped entirely — no more attempts on it
        calls_before = primary.calls
        pool.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(primary.calls, calls_before)

    def test_success_resets_fail_count(self):
        primary = _FakeProvider("primary", fail=True)
        backup = _FakeProvider("backup")
        pool = LLMPool([("primary", primary), ("backup", backup)], fail_threshold=5)
        pool.chat([{"role": "user", "content": "hi"}])  # fails once, falls to backup
        primary.fail = False
        pool.backends = [("primary", primary), ("backup", backup)]
        reply = pool.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(reply["content"], "reply from primary")
        health = {h["label"]: h for h in pool.health()}
        self.assertEqual(health["primary"]["fail_count"], 0)


class Surface(unittest.TestCase):
    def test_name_and_remote_aggregate_across_backends(self):
        primary = _FakeProvider("ollama", is_remote=False)
        remote_backup = _FakeProvider("anthropic", is_remote=True)
        pool = LLMPool([("ollama", primary), ("anthropic", remote_backup)])
        self.assertTrue(pool.is_remote)   # true if ANY backend is remote
        self.assertIn("1 fallback", pool.name)
        self.assertEqual(pool.host, primary.host)

    def test_requires_at_least_one_backend(self):
        with self.assertRaises(ValueError):
            LLMPool([])


class CallLog(unittest.TestCase):
    def test_records_calls_to_sqlite(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "llm_calls.db"
            primary = _FakeProvider("primary")
            pool = LLMPool([("primary", primary)], db_path=db)
            pool.chat([{"role": "user", "content": "hi"}])
            calls = pool.recent_calls()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["backend"], "primary")
            self.assertTrue(calls[0]["ok"])

    def test_no_db_path_means_no_log_but_still_works(self):
        pool = LLMPool([("primary", _FakeProvider("primary"))])
        pool.chat([{"role": "user", "content": "hi"}])
        self.assertEqual(pool.recent_calls(), [])


if __name__ == "__main__":
    unittest.main()
