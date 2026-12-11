"""AI provider layer: Groq/OpenAI-compatible/Ollama with mocked responses (no real key, no network)."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import sys
import threading
import unittest

PACKAGE_DIR = Path(__file__).resolve().parents[1]
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

import testsupport  # noqa: E402
testsupport.activate()

from ai import GroqProvider, OllamaProvider, ProviderError, UsageTracker, build_provider, extract_json, provider_overview  # noqa: E402
from ai.agent_llm import ProviderAgentLLM  # noqa: E402
from arb_config import Secret, load_settings  # noqa: E402

KEY = "gsk_test_FAKE_KEY_0123456789abcdef"


def ok_body(text: str = "hello", model: str = "openai/gpt-oss-20b") -> bytes:
    return json.dumps({"id": "req-1", "model": model, "choices": [{"message": {"role": "assistant", "content": text},
                       "finish_reason": "stop"}], "usage": {"prompt_tokens": 11, "completion_tokens": 3, "total_tokens": 14}}).encode()


class Script:
    """Mock transport returning scripted (status, headers, body) or raising ProviderError."""

    def __init__(self, *responses) -> None:  # noqa: ANN002
        self.responses = list(responses)
        self.calls: list[dict] = []

    def __call__(self, method, url, headers, body, timeout):  # noqa: ANN001
        self.calls.append({"method": method, "url": url, "headers": headers, "body": json.loads(body) if body else None})
        r = self.responses.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def groq(transport, retries: int = 2, tracker=None, sleeps=None, key: str = KEY):  # noqa: ANN001
    sl = sleeps if sleeps is not None else []
    return GroqProvider(api_key=key, model="openai/gpt-oss-20b", base_url="https://api.groq.com/openai/v1",
                        max_retries=retries, transport=transport, tracker=tracker or UsageTracker(),
                        sleep=sl.append, source_label="mock")


class TestGroqProvider(unittest.TestCase):
    def test_success_parses_text_usage_and_labels_source(self) -> None:
        t = Script((200, {"x-ratelimit-remaining-requests": "99"}, ok_body("pong")))
        tr = UsageTracker()
        res = groq(t, tracker=tr).complete([{"role": "user", "content": "ping"}], purpose="unit")
        self.assertEqual((res.text, res.source, res.provider, res.total_tokens, res.attempts), ("pong", "mock", "groq", 14, 1))
        self.assertEqual(res.rate_limit, {"x-ratelimit-remaining-requests": "99"})
        self.assertEqual(t.calls[0]["url"], "https://api.groq.com/openai/v1/chat/completions")
        self.assertEqual(t.calls[0]["headers"]["Authorization"], f"Bearer {KEY}")
        self.assertEqual(t.calls[0]["body"]["model"], "openai/gpt-oss-20b")
        snap = tr.snapshot()[0]
        self.assertEqual((snap["requests"], snap["successes"], snap["total_tokens"]), (1, 1, 14))

    def test_default_source_is_groq_not_mock(self) -> None:
        p = GroqProvider(api_key=KEY, model="m", base_url="https://x/v1", transport=Script((200, {}, ok_body())),
                         tracker=UsageTracker())
        self.assertEqual(p.complete([{"role": "user", "content": "x"}]).source, "groq")

    def test_missing_key_is_not_configured_and_never_calls_network(self) -> None:
        t = Script()
        tr = UsageTracker()
        with self.assertRaises(ProviderError) as cm:
            groq(t, key="", tracker=tr).complete([{"role": "user", "content": "x"}])
        self.assertEqual(cm.exception.kind, "not_configured")
        self.assertEqual(t.calls, [])
        self.assertEqual(tr.snapshot()[0]["errors_by_kind"], {"not_configured": 1})

    def test_invalid_key_is_auth_error_without_retry(self) -> None:
        t = Script((401, {}, b'{"error": {"message": "Invalid API Key"}}'))
        with self.assertRaises(ProviderError) as cm:
            groq(t).complete([{"role": "user", "content": "x"}])
        self.assertEqual(cm.exception.kind, "auth")
        self.assertEqual(len(t.calls), 1)

    def test_rate_limit_honours_retry_after_then_succeeds(self) -> None:
        sleeps: list[float] = []
        t = Script((429, {"retry-after": "3"}, b'{"error": {"message": "slow down"}}'), (200, {}, ok_body("ok")))
        res = groq(t, sleeps=sleeps).complete([{"role": "user", "content": "x"}])
        self.assertEqual((res.text, res.attempts, sleeps), ("ok", 2, [3.0]))

    def test_retry_after_is_capped(self) -> None:
        sleeps: list[float] = []
        t = Script((429, {"retry-after": "9999"}, b"{}"), (200, {}, ok_body()))
        groq(t, sleeps=sleeps).complete([{"role": "user", "content": "x"}])
        self.assertEqual(sleeps, [20.0])

    def test_timeouts_are_bounded(self) -> None:
        sleeps: list[float] = []
        t = Script(*(ProviderError("timeout", "t") for _ in range(3)))
        with self.assertRaises(ProviderError) as cm:
            groq(t, retries=2, sleeps=sleeps).complete([{"role": "user", "content": "x"}])
        self.assertEqual(cm.exception.kind, "timeout")
        self.assertEqual(len(t.calls), 3)
        self.assertEqual(sleeps, [0.5, 1.0])

    def test_server_error_retried(self) -> None:
        t = Script((503, {}, b"{}"), (200, {}, ok_body("back")))
        self.assertEqual(groq(t).complete([{"role": "user", "content": "x"}]).text, "back")

    def test_invalid_responses(self) -> None:
        for body in (b"not json", json.dumps({"choices": []}).encode(),
                     json.dumps({"choices": [{"message": {"content": "  "}}]}).encode()):
            with self.subTest(body=body[:20]):
                t = Script((200, {}, body), (200, {}, body))
                with self.assertRaises(ProviderError) as cm:
                    groq(t).complete([{"role": "user", "content": "x"}])
                self.assertEqual(cm.exception.kind, "invalid_response")
                self.assertEqual(len(t.calls), 2)  # one retry for invalid responses, then stop

    def test_json_mode_dropped_when_model_rejects_it(self) -> None:
        t = Script((400, {}, b'{"error": {"message": "response_format not supported"}}'), (200, {}, ok_body('{"a": 1}')))
        res = groq(t).complete([{"role": "user", "content": "x"}], json_mode=True)
        self.assertIn("response_format", t.calls[0]["body"])
        self.assertNotIn("response_format", t.calls[1]["body"])
        self.assertEqual(res.attempts, 1)

    def test_key_never_exposed(self) -> None:
        tr = UsageTracker()
        recs: list[dict] = []
        tr.add_sink(recs.append)
        p = groq(Script((401, {}, b"{}")), tracker=tr)
        with self.assertRaises(ProviderError):
            p.complete([{"role": "user", "content": "x"}])
        for rendered in (repr(p), str(p.health.__self__), json.dumps(recs), json.dumps(tr.snapshot())):
            self.assertNotIn("0123456789abcdef", rendered)
        self.assertNotIn("0123456789abcdef", json.dumps(load_settings().public_dict()))

    def test_health_states(self) -> None:
        models = json.dumps({"data": [{"id": "openai/gpt-oss-20b"}, {"id": "llama-3.3-70b-versatile"}]}).encode()
        self.assertEqual(groq(Script((200, {}, models))).health()["status"], "ok")
        other = json.dumps({"data": [{"id": "something-else"}]}).encode()
        self.assertEqual(groq(Script((200, {}, other))).health()["status"], "model_unavailable")
        self.assertEqual(groq(Script((401, {}, b"{}"))).health()["status"], "auth_failed")
        self.assertEqual(groq(Script(), key="").health()["status"], "not_configured")
        self.assertEqual(groq(Script(ProviderError("unavailable", "down"))).health()["status"], "unreachable")

    def test_settings_offline_by_default(self) -> None:
        s = load_settings()
        self.assertEqual(s.ai.provider, "rule")
        self.assertIsNone(build_provider("rule", s))
        rows = {r["provider"]: r for r in provider_overview(s)}
        self.assertEqual(rows["groq"]["status"], "not_configured")
        self.assertEqual(rows["rule"]["status"], "ok")


class TestOllamaAndHelpers(unittest.TestCase):
    def test_ollama_complete_and_health(self) -> None:
        body = json.dumps({"message": {"content": "hi"}, "prompt_eval_count": 5, "eval_count": 2}).encode()
        t = Script((200, {}, body), (200, {}, json.dumps({"models": [{"name": "llama3:latest"}]}).encode()))
        p = OllamaProvider(model="llama3", transport=t, tracker=UsageTracker(), source_label="mock")
        res = p.complete([{"role": "user", "content": "x"}], json_mode=True)
        self.assertEqual((res.text, res.total_tokens, t.calls[0]["body"]["format"]), ("hi", 7, "json"))
        self.assertEqual(p.health()["status"], "ok")

    def test_extract_json(self) -> None:
        self.assertEqual(extract_json('```json\n{"a": [1, 2]}\n```'), {"a": [1, 2]})
        self.assertEqual(extract_json('Sure! {"x": "y {z}"} hope this helps'), {"x": "y {z}"})
        with self.assertRaises(ValueError):
            extract_json("no json here")

    def test_agent_adapter_maps_tool_role(self) -> None:
        t = Script((200, {}, ok_body("Thought: done\nFinal Answer: ok")))
        llm = ProviderAgentLLM(groq(t))
        out = llm.generate([{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
                            {"role": "tool", "content": "obs"}])
        self.assertIn("Final Answer", out)
        self.assertEqual(t.calls[0]["body"]["messages"][2], {"role": "user", "content": "Observation: obs"})

    def test_secret_masking(self) -> None:
        self.assertNotIn("FAKE", repr(Secret(KEY)))


class _OpenAIHandler(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def log_message(self, *a) -> None:  # noqa: ANN002
        pass

    def do_POST(self) -> None:  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        _OpenAIHandler.seen.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
        data = ok_body("served by local mock server")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TestRealTransportAgainstLocalServer(unittest.TestCase):
    """Exercises the real urllib transport against a controlled local mock server."""

    def test_round_trip(self) -> None:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), _OpenAIHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            p = GroqProvider(api_key=KEY, model="m", base_url=f"http://127.0.0.1:{srv.server_port}/openai/v1",
                             tracker=UsageTracker(), source_label="mock")
            res = p.complete([{"role": "user", "content": "x"}])
            self.assertEqual(res.text, "served by local mock server")
            self.assertEqual(_OpenAIHandler.seen[-1]["path"], "/openai/v1/chat/completions")
            self.assertEqual(_OpenAIHandler.seen[-1]["auth"], f"Bearer {KEY}")
        finally:
            srv.shutdown()

    def test_connection_refused_is_unavailable(self) -> None:
        p = GroqProvider(api_key=KEY, model="m", base_url="http://127.0.0.1:9/v1", max_retries=0, tracker=UsageTracker())
        with self.assertRaises(ProviderError) as cm:
            p.complete([{"role": "user", "content": "x"}])
        self.assertIn(cm.exception.kind, ("unavailable", "timeout"))


if __name__ == "__main__":
    unittest.main()
