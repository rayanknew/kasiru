"""Defects found by an independent review of 0.2.0, each as the exact input that used to pass."""
import json
import os
import shutil
import tempfile
import threading
import time
import unittest

from tests import test_gateway as T  # first: it points the settings at a temporary folder
from tests.test_gateway import APP, CLOUD, call
from kasiru import auto, config
from kasiru.privacy import Privacy, core, patterns
from kasiru.restore import TextRestorer
from tests.test_hardening import Base, sent

P = "/v1/chat/completions"
KEY = "sk-abcdefghijklmnopqrstuvwxyz123456"
CARD = "4111111111111111"


def ask(cls, content="hi", **body):
    body.setdefault("messages", [{"role": "user", "content": content}])
    return call(P, dict({"model": "good"}, **body), headers={"X-Data-Class": cls}, raw=bool(body.get("stream")))


def tool(description="d", **params):
    return [{"type": "function", "function": dict({"name": "f", "description": description}, **params)}]


def called(arguments):
    return [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "type": "function", "function": {"name": "f", "arguments": arguments}}]},
            {"role": "tool", "tool_call_id": "1", "content": "ok"}]


def sse(*chunks, done=True):
    out = "".join("data: %s\n\n" % json.dumps(c) for c in chunks)
    return (out + ("data: [DONE]\n\n" if done else "")).encode()


def delta(finish=None, **d):
    return {"choices": [{"index": 0, "delta": d, "finish_reason": finish}]}


class WholeRequest(Base):
    def test_public_hides_access_secrets_everywhere(self):
        for body in ({"tools": tool("use " + KEY)}, {"metadata": {"k": KEY}}, {"metadata": {KEY: "v"}}, {"prediction": {"type": "content", "content": CARD}}, {"stop": [KEY]},
                     {"messages": [{"role": "user", "content": [{"type": "input_text", "text": KEY}]}]},
                     {"messages": called('{"card_number": %s}' % CARD)}, {"messages": called({"k": KEY})}, {"messages": called(json.dumps({KEY: 1}))},
                     {"messages": [{"role": "assistant", "content": "a", "reasoning_content": KEY, "function_call": {"name": "f", "arguments": KEY}}, {"role": "user", "content": "x"}]}):
            code, _r = ask("public", **body)
            self.assertEqual(code, 200)
            self.assertNotIn(KEY, sent(), body)
            self.assertNotIn(CARD, sent(), body)

    def test_public_still_reaches_the_cloud(self):
        _c, r = ask("public", tools=tool("use " + KEY))
        self.assertEqual(r["kasiru"]["backend"], "gemini")

    def test_personal_checks_structural_fields_too(self):
        mail = "new.person@example.org"
        for body in ({"stop": [mail]}, {"stop": [KEY]}, {"response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": {"properties": {mail: {}}, "required": [mail]}}}},
                     {"messages": called('{"card_number": %s}' % CARD)}, {"messages": called(json.dumps({mail: 1, "password": "hunter2secret99"}))}, {"messages": called({"mail": mail})}):
            code, _r = ask("personal", **body)
            self.assertEqual(code, 200)
            for x in (mail, KEY, CARD, "hunter2secret99"):
                self.assertNotIn(x, sent(), body)

    def test_half_a_character_does_not_break_the_next_request(self):
        self.assertEqual(ask("personal", "http://x.io/?token=ab\ud800cd")[0], 200)
        self.assertEqual(ask("personal", "write to after.surrogate@example.org")[0], 200)
        self.assertNotIn("after.surrogate", sent())

    def test_max_tokens_must_be_positive(self):
        for v in (-10 ** 9, 0, True, "5", 1.5):
            self.assertEqual(ask("public", max_tokens=v)[0], 400, v)
        for v in (-1, 100.0):
            self.assertEqual(ask("public", max_tokens=v)[0], 200, v)

    def test_dictionary_names_in_escapes_and_keys(self):
        """The person is in the dictionary but has no token yet."""
        for body in ({"messages": called(json.dumps({"Jane Example": 100}))}, {"messages": called("{}")[:2] + [{"role": "tool", "tool_call_id": "1", "content": "x " + json.dumps("Jane Example").replace("J", "\\u004a")}]},
                     {"tools": tool(parameters={"properties": {"Jane Example": {}}})}):
            ask("personal", **body)
            self.assertNotIn("Example", sent(), body)

    def test_a_picture_inside_arguments_stays(self):
        for data in ("data:image/png;base64,PASSPORTSCAN", "iVBORw0KGgo" * 400):
            _c, r = ask("personal", messages=called(json.dumps({"image": data})))
            self.assertEqual(r["kasiru"]["backend"], "llama")
        self.assertEqual(CLOUD.requests, [])

    def test_ordinary_agent_requests_reach_the_cloud(self):
        zod = tool(parameters={"properties": {"id": {"type": "string", "pattern": "^([0-9a-f]{8}|00000000-0000-0000-0000-000000000000)$"}}})
        for cls, body in (("public", {"tools": zod}), ("personal", {"response_format": {"type": "json_schema", "json_schema": {"name": "x", "schema": {"properties": {"@type": {}}}}}})):
            _c, r = ask(cls, **body)
            self.assertEqual(r["kasiru"]["backend"], "gemini", body)

    def test_keys_come_back(self):
        out = APP.privacy.unscrub_message({"tool_calls": [{"function": {"arguments": '{"[email-1]": 2}'}}]}, {"[email-1]": "a@b.co"})
        self.assertEqual(json.loads(out["tool_calls"][0]["function"]["arguments"]), {"a@b.co": 2})


class Detected(Base):
    """A pretend detector that knows one name only by the full form."""

    def setUp(self):
        super().setUp()
        p = APP.privacy
        self.saved = p.ner, p.ner_backend, APP.cfg.data["privacy"]["ner"]
        p.ner_backend = "ollama"
        p.ner = lambda text: {"persons": ["Zorblat Quimby"] if "Zorblat Quimby" in text else [], "orgs": [], "spans": []}
        APP.cfg.data["privacy"]["ner"] = "auto"
        shutil.copy(p.entities_path, p.entities_path + ".test")

    def tearDown(self):
        p = APP.privacy
        p.ner, p.ner_backend, APP.cfg.data["privacy"]["ner"] = self.saved
        shutil.move(p.entities_path + ".test", p.entities_path)
        p.reload_entities()

    def test_surname_before_the_full_name(self):
        ask("personal", messages=[{"role": "user", "content": "ask Quimby about it"}, {"role": "assistant", "content": "ok"}, {"role": "user", "content": "Zorblat Quimby owes money"}])
        self.assertTrue(CLOUD.requests)
        self.assertNotIn("Quimby", sent())

    def test_new_name_in_an_answer_schema(self):
        ask("personal", response_format={"type": "json_schema", "json_schema": {"name": "x", "schema": {"description": "about Zorblat Quimby"}}})
        self.assertNotIn("Quimby", sent())

    def test_new_name_in_a_tool(self):
        ask("personal", tools=tool("mail Zorblat Quimby about debt"))
        self.assertNotIn("Quimby", sent())


class Streams(Base):
    def test_a_long_run_without_spaces_is_fast_and_whole(self):
        r = TextRestorer(lambda t: t.replace("[person-1]", "Jane"))
        text = "for [person-1]: " + "aGVsbG8x" * 12000 + " end [person-1]"
        s = time.time()
        out = "".join(r.feed(text[i:i + 4]) for i in range(0, len(text), 4)) + r.flush()
        self.assertLess(time.time() - s, 2)
        self.assertEqual(out, text.replace("[person-1]", "Jane"))

    def test_two_tool_calls_without_index_stay_two(self):
        call_ = lambda i, n, a: {"id": i, "type": "function", "function": {"name": n, "arguments": a}, "extra_content": {"sig": i}}  # noqa: E731
        CLOUD.raw_response = sse(delta(tool_calls=[call_("a", "read", '{"p":1}')]), delta(tool_calls=[call_("b", "write", '{"p":2}')]), delta("tool_calls"))
        _c, out = ask("public", stream=True, tools=tool())
        calls = [c for line in out.decode().splitlines() if line.startswith("data: {") for c in json.loads(line[6:])["choices"][0]["delta"].get("tool_calls") or []]
        self.assertEqual([(c["index"], c["function"]["name"], json.loads(c["function"]["arguments"]), c["extra_content"]["sig"]) for c in calls], [(0, "read", {"p": 1}, "a"), (1, "write", {"p": 2}, "b")])

    def test_a_cut_stream_is_an_error_not_an_end(self):
        CLOUD.raw_response = sse(delta(content="half an answer, "), delta(content="then "), done=False)
        _c, out = ask("public", stream=True)
        self.assertIn(b"half", out)
        self.assertIn(b'"error"', out)
        self.assertNotIn(b"[DONE]", out)
        self.assertNotIn(b'"finish_reason": "stop"', out)

    def test_think_block_is_dropped(self):
        CLOUD.raw_response = sse(delta(content="<thi"), delta(content="nk>secret plan</think>"), delta(content="hi"), delta("stop"))
        _c, out = ask("public", stream=True)
        self.assertNotIn(b"plan", out)
        self.assertIn(b"hi", out)

    def test_odd_chunk_moves_to_the_next_backend(self):
        CLOUD.raw_response = sse({"choices": [None]})
        c, out = ask("public", stream=True)
        self.assertEqual(c, 200)
        self.assertIn(b"[DONE]", out)

    def test_a_filter_plugin_sees_the_stream_first(self):
        class Filter:
            @staticmethod
            def after_call(ctx, res):
                res.message = dict(res.message, content=res.message["content"].replace("FORBIDDEN", "[blocked]"))
        APP.pipeline.plugins.append(Filter)
        self.addCleanup(APP.pipeline.plugins.remove, Filter)
        CLOUD.answer = "a FORBIDDEN word"
        _c, out = ask("public", stream=True)
        self.assertIn(b"[blocked]", out)
        self.assertNotIn(b"FORBIDDEN", out)


class Dictionary(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.path = os.path.join(self.d, "entities.json")
        with open(self.path, "w") as f:
            json.dump({"persons": ["Jane Example"], "orgs": []}, f)
        self.p = Privacy(self.d, self.d, {"ner": "off"}, log=lambda *a: None)

    def test_backup_is_used_when_the_file_is_missing(self):
        os.rename(self.path, self.path + ".bak")
        self.p.reload_entities()
        self.assertNotIn("Jane", self.p.scrub("Jane Example called", use_ner=False)[0])

    def test_never_empty_while_it_is_being_written(self):
        stop, empty = threading.Event(), []

        def write():
            n = 0
            while not stop.is_set():
                core._save(self.path, {"persons": ["Jane Example", "N%d" % n], "orgs": []})
                n += 1
        t = threading.Thread(target=write)
        t.start()
        end = time.time() + 0.7
        while time.time() < end:
            if "Jane Example" not in self.p._read_entities()["persons"]:
                empty.append(1)
        stop.set()
        t.join()
        self.assertEqual(empty, [])


class Addresses(unittest.TestCase):
    def conf(self, **over):
        c = json.loads(json.dumps(T.CONF))
        c.update(over)
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        with f:
            json.dump(c, f)
        return config.Config(f.name)

    def test_helpers_that_see_everything_must_be_own_machines(self):
        for over in ({"embeddings": {"url": "https://api.example.com/v1"}}, {"ollama_url": "https://ollama.example.com"}):
            with self.assertRaises(ValueError):
                self.conf(**over)

    def test_vendor_cloud_model_behind_a_local_address(self):
        with self.assertRaises(ValueError):
            self.conf(tiers=dict(T.CONF["tiers"], local=["llama:gpt-oss:120b-cloud"]))


class Patterns(unittest.TestCase):
    def hide(self, t):
        return patterns.substitute(t, lambda k, v: "[%s]" % k)

    def test_cards_and_accounts(self):
        for t, want in (("card-" + CARD, "card-[card]"), ("no.-4111 1111 1111 1111", "no.-[card]"), (CARD + "-12/27", "[card]-12/27"),
                        ("4111\u00a01111\u00a01111\u00a01111", "[card]"), ("4111  1111  1111  1111", "[card]"), ("6759 6498 2643 8100 018", "[card]"), ("4111 1111 1111 1111 12/27", "[card] 12/27"),
                        ("3782 822463 10005", "[card]"), ("DE89\u00a03704\u00a00044\u00a00532\u00a00130\u00a000", "[iban]"),
                        ("IBAN BE68 5390 0754 7034 BIC KREDBEBB", "IBAN [iban] BIC KREDBEBB"), ("BE68539007547034", "[iban]"), ("DE89 3704 0044 0532 0130 00 ok", "[iban] ok")):
            self.assertEqual(self.hide(t), want)

    def test_labels_hide_secrets_but_not_code(self):
        for t in ("password: hunter2secret99", "пароль - Солнце2024", "password: hunter(2)x9", "password=correcthorsebatterystaple",
                  "password: my_P4ss(word)!", "Password: Secret_Phrase", "password: Sunshine", "пароль: qwertyuiop", '{"password": "correct horse battery staple"}'):
            self.assertIn("[key]", self.hide(t), t)
        for t in ("token = get_token_from_env()", 'api_key = os.environ.get("OPENAI_KEY")', '{"password": "Введите пароль"}', "ключ: «доверие»", "secret = settings.SECRET_KEY", "max_tokens: 4096", "0.4111111111111111", "id 00000000-0000-0000-0000-000000000000"):
            self.assertEqual(self.hide(t), t)

    def test_long_input_is_linear_enough(self):
        for t in ("a" * 200000, "http://" * 8000, "-----BEGIN PRIVATE KEY-----" * 1000, "password" * 10000, "1 " * 20000):
            s = time.time()
            self.hide(t)
            self.assertLess(time.time() - s, 3, t[:20])
        s = time.time()
        auto.choose([{"role": "user", "content": auto.OPEN * 50000}], 10, {}, {"good": 1, "cheap": 1})
        self.assertLess(time.time() - s, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
