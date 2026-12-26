"""The promises of the firewall and of the router, each checked from the outside: what the fake cloud really received."""
import http.client
import json
import os
import threading
import time
import unittest

from tests import test_gateway as T
from tests.test_gateway import APP, CLOUD, D, LOCAL, call, chat
from kasiru import auto, backends, config
from kasiru.restore import TextRestorer, ToolCallJoiner

P = "/v1/chat/completions"
NAME = "Jane Example"


def msgs(c):
    return [{"role": "user", "content": c}]


def raw(headers, body, path=P):
    c = http.client.HTTPConnection("127.0.0.1", T.SRV.server_address[1], timeout=20)
    c.request("POST", path, json.dumps(body), dict({"Content-Type": "application/json"}, **headers))
    r = c.getresponse()
    out = r.status, json.loads(r.read() or b"null")
    c.close()
    return out


def sent():
    return json.dumps([r["body"] for r in CLOUD.requests], ensure_ascii=False)


class Base(unittest.TestCase):
    def setUp(self):
        CLOUD.requests.clear()
        LOCAL.requests.clear()
        self.addCleanup(self.calm)

    def calm(self):
        CLOUD.answer = CLOUD.fail_with = CLOUD.raw_response = LOCAL.fail_with = None
        APP.router.quota["cooldown"].clear()
        APP.router._fails.clear()
        APP.router.set_stop(None)


class DataClass(Base):
    KEY = {"Authorization": "Bearer scripts-key"}

    def test_header_name_has_no_case(self):
        for h in ("x-data-class", "X-DATA-CLASS", "X-Data-Class"):
            _c, r = raw(dict(self.KEY, **{h: "secret"}), {"model": "good", "messages": msgs("x")})
            self.assertEqual(r["kasiru"]["class"], "secret", h)
        self.assertEqual(CLOUD.requests, [])

    def test_the_stricter_of_header_and_body_wins(self):
        for a, b in (("secret", "public"), ("public", "secret")):
            _c, r = raw(dict(self.KEY, **{"X-Data-Class": a}), {"model": "good", "data_class": b, "messages": msgs("x")})
            self.assertEqual(r["kasiru"]["class"], "secret")

    def test_floor_of_the_client(self):
        c = APP.cfg["clients"]["scripts"]
        c["min_class"] = "personal"
        self.addCleanup(c.pop, "min_class")
        self.assertEqual(chat("x", data_class="public")[1]["kasiru"]["class"], "personal")
        self.assertEqual(chat("x", data_class="secret")[1]["kasiru"]["class"], "secret")

    def test_no_key_does_not_escape_the_forced_class(self):
        self.assertEqual(raw({}, {"model": "good", "messages": msgs("x")})[0], 401)

    def test_ollama_address_outside_the_network_is_not_local(self):
        conf = json.loads(json.dumps(T.CONF))
        conf["backends"]["far"] = {"kind": "ollama", "url": "http://ollama.example.com:11434"}
        p = os.path.join(D, "far.json")
        for extra, fine in (({}, False), ({"local": False}, True), ({"own_machine": True}, True)):
            conf["backends"]["far"].update(extra)
            json.dump(conf, open(p, "w"))
            if fine:
                config.Config(p)
            else:
                self.assertRaises(ValueError, config.Config, p)
        self.assertTrue(config.own_address("http://100.64.1.2:8083"))
        self.assertFalse(config.own_address("https://8.8.8.8"))


class NothingUnchecked(Base):
    def test_images_and_files_of_a_personal_request_stay(self):
        for part in ({"type": "image_url", "image_url": {"url": "data:image/png;base64,SCAN"}}, {"type": "file", "file": {"file_data": "SCAN"}},
                     {"type": "input_audio", "input_audio": {"data": "SCAN"}}):
            _c, r = chat([{"type": "text", "text": "see"}, part])
            self.assertEqual(r["kasiru"]["backend"], "llama")
            self.assertEqual(r["kasiru"]["forced_local"], "content that cannot be checked")
        self.assertEqual(CLOUD.requests, [])
        chat([{"type": "text", "text": "see"}, {"type": "image_url", "image_url": {"url": "https://x/y.png"}}], data_class="public")
        self.assertIn("y.png", sent())

    def test_other_fields_do_not_leave(self):
        for k, v in {"user": NAME, "metadata": {"n": NAME}, "prediction": {"content": NAME}, "store": NAME,
                     "response_format": {"type": "json_schema", "json_schema": {"name": "a", "schema": {"description": NAME, "enum": [NAME]}}}}.items():
            self.assertEqual(chat("x", **{k: v})[0], 200)
        call(P, {"model": "good", "messages": [{"role": "assistant", "content": "ok", "reasoning_content": NAME, "x": NAME}] + msgs("x")})
        self.assertEqual(len(CLOUD.requests), 6)
        self.assertNotIn(NAME, sent())
        _c, r = chat("x", functions=[{"name": "f", "description": NAME}])
        self.assertEqual(r["kasiru"]["backend"], "llama")

    def test_a_name_used_as_a_key_is_caught_by_the_last_barrier(self):
        chat(NAME)
        CLOUD.requests.clear()
        _c, r = chat("x", response_format={"type": "json_schema", "json_schema": {"name": "a", "schema": {"properties": {NAME: {}}}}})
        self.assertEqual(r["kasiru"]["forced_local"], "a known name is readable")
        self.assertEqual(CLOUD.requests, [])

    def test_failed_detector_keeps_the_request_home(self):
        pr = APP.privacy
        old = pr.ner_backend, pr.ner, APP.cfg.privacy["ner"]
        pr.ner_backend, pr.ner, APP.cfg.privacy["ner"] = "ollama", lambda t: {"persons": [], "orgs": [], "error": "down"}, "ollama"
        try:
            _c, r = chat("meeting with Zorblat Quimby")
        finally:
            pr.ner_backend, pr.ner, APP.cfg.privacy["ner"] = old
        self.assertEqual((r["kasiru"]["backend"], r["kasiru"]["forced_local"]), ("llama", "detector failed"))
        self.assertEqual(CLOUD.requests, [])

    def test_missing_detector_is_not_silently_off(self):
        pr, old = APP.privacy, APP.cfg.privacy["ner"]
        pr.blind, APP.cfg.privacy["ner"] = True, "auto"
        try:
            self.assertEqual(chat("hello")[1]["kasiru"]["backend"], "llama")
            self.assertFalse(call("/health", key=None)[1]["protected"])
        finally:
            pr.blind, APP.cfg.privacy["ner"] = False, old

    def test_secret_blocks_in_any_role_and_unclosed(self):
        for m in ([{"role": "system", "content": "a <secret>pin 77</secret>"}] + msgs("x"), msgs("b <secret>pin 77")):
            for c in ("personal", "public"):
                r = call(P, {"model": "good", "messages": m, "data_class": c})[1]
                self.assertEqual(r["kasiru"]["backend"], "llama")
        self.assertNotIn("77", sent())

    def test_access_keys_are_hidden_even_in_public_and_not_stored(self):
        k = "sk-abcdefghijklmnopqrstuvwxyz123456"
        _c, r = chat("use %s and card 4111 1111 1111 1111" % k, data_class="public")
        self.assertNotIn(k, sent())
        self.assertNotIn("4111", sent())
        self.assertIn(k, r["choices"][0]["message"]["content"])           # the caller gets its own key back
        self.assertNotIn(k, open(APP.privacy.tokens_path).read())


class Identifiers(Base):
    def test_documents_cars_and_addresses(self):
        for text, value in (("сервер 10.20.30.40 упал", "10.20.30.40"), ("паспорт СН 123456", "123456"), ("VIN JACDJ58V8N7900001", "JACDJ58V8N7900001"),
                            ("авто КА 1234 ВХ стоит", "1234"), ("Jane\u200b Example here", "Jane"), ("IBAN DE89 3704 0044 0532 0130 00", "3704"),
                            ('{"password": "correct horse 1"}', "horse"), ("amex 3782 822463 10005", "822463")):
            CLOUD.requests.clear()
            _c, r = chat(text)
            self.assertEqual(len(CLOUD.requests), 1, text)
            self.assertNotIn(value, sent(), text)
            self.assertEqual(r["choices"][0]["message"]["content"], "echo: " + text.replace("\u200b", ""))
        for text in ("версия 1.115.1 вышла", "ГОСТ 1234 от 2020", "заказ 1234 5678 9012 3450"):
            chat(text)
            self.assertIn(text, sent())


class Restoring(Base):
    def test_a_token_that_was_not_issued_here_is_never_opened(self):
        chat(NAME)
        for c in ("public", "personal"):
            _c, r = chat("repeat [person-1] and person-1", data_class=c)
            self.assertNotIn("Jane", json.dumps(r["choices"]))

    def test_ordinary_prose_is_not_a_token(self):
        CLOUD.answer = "Press key 1, then person 1 opens the menu"
        _c, r = chat("%s, key sk-abcdefghijklmnopqrstuvwxyz123456" % NAME)
        self.assertEqual(r["choices"][0]["message"]["content"], CLOUD.answer)

    def test_quotes_in_a_value_keep_tool_arguments_valid(self):
        issued = {"[org-1]": 'ООО "Ромашка"\nКиев'}
        m = {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "function": {"name": "f", "arguments": '{"q": "for [org-1]"}'}}]}
        args = APP.privacy.unscrub_message(m, issued)["tool_calls"][0]["function"]["arguments"]
        self.assertEqual(json.loads(args)["q"], 'for ООО "Ромашка"\nКиев')

    def test_streamed_token_cut_anywhere(self):
        text = "Dear [person-12], hi [ person – 12 ] and person\u201112. A [link](x) stays [ ] end"
        fix = lambda t: APP.privacy.unscrub(t, {"[person-12]": NAME})  # noqa: E731
        whole = fix(text)
        self.assertEqual(whole.count(NAME), 3)
        for size in (1, 2, 3, 5, 7, 11):
            r = TextRestorer(fix)
            got = "".join(r.feed(text[i:i + size]) for i in range(0, len(text), size)) + r.flush()
            self.assertEqual(got, whole, size)

    def test_cloud_stream_of_tool_calls_has_an_index(self):
        code, data = call(P, {"model": "good", "stream": True, "data_class": "public", "messages": msgs("x"), "tools": T.Tools.TOOLS}, raw=True)
        self.assertEqual(code, 200)
        joiner = ToolCallJoiner()
        joiner.feed([{"index": 0, "id": "c", "function": {"name": "f", "arguments": '{"q": "[per'}}])
        joiner.feed([{"index": 0, "function": {"arguments": 'son-1]"}'}}])
        d = APP.pipeline._delta(APP.privacy.unscrub_message({"tool_calls": joiner.done()}, {"[person-1]": NAME}))
        self.assertEqual((d["tool_calls"][0]["index"], json.loads(d["tool_calls"][0]["function"]["arguments"])["q"]), (0, NAME))

    def test_shared_surname_comes_back_as_it_was(self):
        pr = APP.privacy
        with open(pr.entities_path) as f:
            before = f.read()
        e = json.loads(before)
        e["persons"] = [NAME, "John Smithson", "Mary Smithson"]
        try:
            json.dump(e, open(pr.entities_path, "w"))
            pr.reload_entities()
            _c, r = chat("Smithson called Mary Smithson")
            self.assertNotIn("Smithson", sent())
            self.assertEqual(r["choices"][0]["message"]["content"], "echo: Smithson called Mary Smithson")
        finally:
            open(pr.entities_path, "w").write(before)
            pr.reload_entities()


class Dictionary(Base):
    def setUp(self):
        super().setUp()
        self.path = APP.privacy.entities_path
        with open(self.path) as f:
            self.before = f.read()
        self.addCleanup(self.put_back)

    def put_back(self):
        open(self.path, "w").write(self.before)
        APP.privacy.reload_entities()

    def test_a_typo_leaves_the_old_dictionary_working(self):
        chat(NAME)
        n = len(APP.privacy.tokens["map"])
        open(self.path, "w").write(self.before[:-2] + ",}")
        code, r = call("/v1/kasiru/reload", {}, key="admin-key")
        self.assertEqual((code, r["reloaded"]), (422, False))
        CLOUD.requests.clear()
        chat(NAME)
        self.assertNotIn(NAME, sent())
        self.assertEqual(len(APP.privacy.tokens["map"]), n)

    def test_names_stay_hidden_while_reloading(self):
        e = json.loads(self.before)
        e["persons"] = [NAME] + ["Aaa%d Bbbbb%d" % (i, i) for i in range(150)]
        json.dump(e, open(self.path, "w"))
        APP.privacy.reload_entities()
        stop, seen = threading.Event(), []

        def spin():
            while not stop.is_set():
                APP.privacy.reload_entities()
                time.sleep(0.002)               # leave the interpreter to the other thread
        t = threading.Thread(target=spin)
        t.start()
        try:
            for _ in range(60):
                seen.append(NAME in APP.privacy.scrub("tell %s" % NAME, use_ner=False)[0])
        finally:
            stop.set()
            t.join()
        self.assertEqual(sum(seen), 0)

    def test_learning_keeps_the_owners_edit(self):
        e = json.loads(self.before)
        e["ignore"] = ["Owner Edit"]
        json.dump(e, open(self.path, "w"))                       # edited by hand, reload not called yet
        APP.privacy._learn([("persons", "New Person", True), ("persons", "Owner Edit", True)])
        now = json.load(open(self.path))
        self.assertIn("Owner Edit", now["ignore"])
        self.assertIn("New Person", now["persons"])
        self.assertNotIn("Owner Edit", now["persons"])

    def test_reload_applies_privacy_options(self):
        p = os.path.join(D, "kasiru.json")
        before = open(p).read()
        conf = json.loads(before)
        conf["privacy"]["secret_markers"] = ["[private]"]
        try:
            json.dump(conf, open(p, "w"))
            self.assertEqual(call("/v1/kasiru/reload", {}, key="admin-key")[0], 200)
            self.assertEqual(chat("[private] pin 88")[1]["kasiru"]["backend"], "llama")
        finally:
            open(p, "w").write(before)
            call("/v1/kasiru/reload", {}, key="admin-key")


class NoTextInLogs(Base):
    def test_log_and_audit(self):
        lines = []
        old = APP.pipeline.log, APP.privacy.log, APP.privacy.scrub_messages
        APP.pipeline.log = APP.privacy.log = lines.append
        size = os.path.getsize(APP.cfg.audit_file) if os.path.exists(APP.cfg.audit_file) else 0
        try:
            chat(NAME)
            CLOUD.fail_with = (400, "bad: " + NAME)
            chat("x", stage="%s salary" % ("a" * 300))
            chat("hello", model=NAME + " salary")
            APP.privacy.scrub_messages = lambda m, c, u, i: (m, {"replaced": {}, "secret_lines": 0, "ner_new": 0, "ner_error": None, "opaque": []}, [])
            self.assertEqual(chat(NAME)[1]["kasiru"]["backend"], "llama")
        finally:
            APP.pipeline.log, APP.privacy.log, APP.privacy.scrub_messages = old
        with open(APP.cfg.audit_file) as f:
            f.seek(size)
            written = f.read() + "\n".join(lines)
        self.assertNotIn("Jane", written)
        self.assertNotIn("a" * 65, written)

    def test_stats_show_no_names(self):
        self.assertEqual(set(call("/v1/kasiru/stats")[1]["pending"].values()), {0})


class Door(Base):
    def test_a_web_page_cannot_reach_a_keyless_gateway(self):
        clients, APP.cfg.data["clients"] = APP.cfg.data["clients"], {}
        try:
            self.assertEqual(raw({}, {"model": "local", "messages": msgs("x")})[0], 200)
            self.assertEqual(raw({"Origin": "https://evil.example"}, {"model": "local", "messages": msgs("x")})[0], 403)
            self.assertEqual(raw({"Host": "evil.example"}, {"model": "local", "messages": msgs("x")})[0], 403)
        finally:
            APP.cfg.data["clients"] = clients

    def test_bad_length_and_unread_body(self):
        import socket
        for head in ("Content-Length: -1", "Content-Length: x"):
            s = socket.create_connection(("127.0.0.1", T.SRV.server_address[1]), timeout=5)
            s.sendall(("POST %s HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer scripts-key\r\n%s\r\n\r\n" % (P, head)).encode())
            self.assertIn(b" 411 ", s.recv(200))
            s.close()
        s = socket.create_connection(("127.0.0.1", T.SRV.server_address[1]), timeout=5)
        inner = "GET /v1/models HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer scripts-key\r\n\r\n"
        s.sendall(("POST %s HTTP/1.1\r\nHost: localhost\r\nContent-Length: %d\r\n\r\n%s" % (P, len(inner), inner)).encode())
        data = b""
        try:
            while True:
                got = s.recv(4096)
                if not got:
                    break
                data += got
        except OSError:
            pass
        self.assertEqual(data.count(b"HTTP/1.1"), 1)

    def test_raw_ollama_paths_are_closed(self):
        APP.cfg.data["ollama_url"] = LOCAL.url[:-3]
        try:
            for p in ("/api/chat", "/./api/pull", "/api/pull", "/api/generate"):
                self.assertEqual(raw({"Authorization": "Bearer scripts-key"}, {}, p)[0], 404, p)
        finally:
            APP.cfg.data["ollama_url"] = None

    def test_allowed_tiers_and_budget_of_a_client(self):
        c = APP.cfg["clients"]["scripts"]
        c.update(tiers=["good"], daily_cost=0.000001)
        try:
            self.assertEqual(chat("x", model="pub")[0], 403)
            self.assertEqual(chat("x", model="pubonly:p")[0], 403)
            _c, r = chat("x")
            self.assertEqual(r["kasiru"]["backend"], "llama")
            self.assertTrue(any("client budget" in x.get("skip", "") for x in r["kasiru"]["route"]))
        finally:
            c.pop("tiers")
            c.pop("daily_cost")

    def test_stop_switch(self):
        self.assertEqual(call("/v1/kasiru/stop", {"mode": "cloud"})[0], 403)
        call("/v1/kasiru/stop", {"mode": "cloud"}, key="admin-key")
        self.assertEqual(chat("x")[1]["kasiru"]["backend"], "llama")
        call("/v1/kasiru/stop", {"mode": "all"}, key="admin-key")
        self.assertEqual(chat("x")[0], 503)
        self.assertEqual(call("/v1/embeddings", {"input": "x"})[0], 503)
        call("/v1/kasiru/stop", {"mode": "off"}, key="admin-key")
        self.assertEqual(chat("x")[1]["kasiru"]["backend"], "gemini")


class Routes(Base):
    def test_the_local_model_never_rests(self):
        LOCAL.fail_with = (500, "x")
        self.assertEqual(chat("x", model="local")[0], 503)
        self.assertEqual(chat("x", model="local")[0], 200)

    def test_one_failure_does_not_rest_a_cloud_model_three_do(self):
        APP.cfg.backends["gemini"]["retry_wait_s"] = 0
        for i in range(3):
            self.assertFalse(APP.router.quota["cooldown"], i)
            CLOUD.fail_with = (500, "x")
            chat("x")
        self.assertIn("gemini:g", APP.router.quota["cooldown"])
        self.assertNotIn("gemini", APP.router.quota["cooldown"])
        self.assertEqual(chat("x")[1]["kasiru"]["backend"], "llama")

    def test_whose_fault(self):
        for code, body, kind in ((400, "API key not valid", "credential"), (429, "insufficient_quota", "quota"), (429, "slow down", "rate_limit"),
                                 (400, "bad field", "caller_fault"), (404, "", "model_gone"), (503, "", "transient")):
            self.assertEqual(backends.classify(code, body), kind)
        CLOUD.fail_with = (400, "bad field")
        chat("x")
        self.assertFalse(APP.router.quota["cooldown"])
        CLOUD.fail_with = (401, "no")
        chat("x")
        self.assertIn("gemini", APP.router.quota["cooldown"])

    def test_answer_cut_in_the_middle_moves_on(self):
        import socket
        srv = socket.create_server(("127.0.0.1", 0))

        def half():
            while True:
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                c.recv(65536)
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n{\"cho")
                c.close()
        threading.Thread(target=half, daemon=True).start()
        b = APP.cfg.backends["gemini"]
        old, b["url"], b["retry_wait_s"] = b["url"], "http://127.0.0.1:%d/v1" % srv.getsockname()[1], 0
        try:
            code, r = chat("x")
            self.assertEqual((code, r["kasiru"]["backend"]), (200, "llama"))
            code, data = call(P, {"model": "good", "stream": True, "messages": msgs("x")}, raw=True)
            self.assertEqual(code, 200)
            self.assertIn(b"echo", data)
        finally:
            b["url"] = old
            srv.close()

    def test_limit_holds_under_parallel_requests(self):
        b = APP.cfg.backends["gemini"]
        APP.router.quota["days"].clear()
        b["daily_requests"] = 3
        try:
            ts = [threading.Thread(target=chat, args=("x",)) for _ in range(15)]
            [t.start() for t in ts]
            [t.join() for t in ts]
            self.assertEqual(len(CLOUD.requests), 3)
        finally:
            b["daily_requests"] = 1000
            APP.router.quota["days"].clear()

    def test_a_useless_answer_is_still_paid_for(self):
        APP.router.quota["days"].clear()
        APP.cfg.backends["gemini"]["retry_wait_s"] = 0
        CLOUD.answer = ""
        chat("x")
        row = APP.router.stats()["today"]["gemini"]
        self.assertEqual(row["requests"], 2)                  # the call and its one repeat
        self.assertGreater(row["cost"], 0)

    def test_slot_is_free_after_a_broken_stream(self):
        for bad in (b"data: {broken\n\n", b"\n"):
            LOCAL.raw_response = bad
            self.assertEqual(raw({"Authorization": "Bearer scripts-key"}, {"model": "local", "stream": True, "messages": msgs("x")})[0], 503)
        self.assertEqual(APP.router.slot("llama")._value, 1)
        self.assertTrue(all(v == [0, 0, 0.0] or v[:2] == [0, 0] for v in APP.router._inflight.values()))

    def test_unsuitable_models_are_removed_first(self):
        APP.cfg.backends["gemini"]["models"] = {"g": {"context": 100, "vision": False}}
        try:
            _c, r = chat("word " * 200)
            self.assertEqual(r["kasiru"]["route"][0]["skip"], "text is longer than the context")
            _c, r = chat([{"type": "image_url", "image_url": {"url": "https://x/y"}}], data_class="public")
            self.assertEqual(r["kasiru"]["route"][0]["skip"], "no image support")
        finally:
            del APP.cfg.backends["gemini"]["models"]

    def test_auto(self):
        tiers = {"local": 1, "cheap": 1, "good": 1, "best": 1, "long": 1}
        for text, n, want in (("Переведи на английский: привет", 10, "cheap"), ("Сравни три варианта и обоснуй выбор архитектуры", 20, "best"),
                              ("Напиши письмо поставщику о том, что поставка задерживается на неделю, попроси новый срок и предложи созвониться завтра днём, тон спокойный и деловой, без лишних слов.", 60, "good"),
                              ("x", 90000, "long")):
            self.assertEqual(auto.choose(msgs(text), n, {}, tiers)[0], want, text)
        self.assertIn("auto", chat("Переведи: hello", model="auto")[1]["kasiru"])



if __name__ == "__main__":
    unittest.main(verbosity=2)
