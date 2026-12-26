"""One request: classify -> protect -> route -> call -> restore -> audit -> respond.

The rule behind every branch: what cannot be checked does not leave the machine. A broken detector, an image in a
personal request, a value left readable - each sends the request to the local model and leaves the reason in the audit.
Plain and streamed answers share the stages; plugins (docs/plugins.md) are called on both paths.
"""
import contextlib
import datetime as dt
import importlib
import json
import re
import time
import uuid

from . import auto
from . import backends as B
from .config import strictest
from .privacy import Privacy
from .restore import TextRestorer, ThinkFilter, ToolCallJoiner

# what a cloud provider may see of a non-public request; everything else (metadata, user, ...) stays here
CLOUD_FIELDS = ("messages", "max_tokens", "max_completion_tokens", "temperature", "top_p", "stop", "seed", "frequency_penalty", "presence_penalty",
                "response_format", "tools", "tool_choice", "parallel_tool_calls", "reasoning_effort")


class Refused(Exception):
    """The request itself is wrong: an answer for the caller, no backend is tried."""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status


def label(v):
    """A caller's tag as it may be written to the audit: short, one word."""
    return re.sub(r"[^\w.:/-]+", "_", str(v or ""))[:64]


class Ctx:
    """Everything the stages share for one request."""

    def __init__(self, body, headers, client=None):
        self.body = body
        self.headers = {str(k).lower(): v for k, v in headers.items()}       # header names have no case
        self.client = client or {}
        self.client_name = self.headers.get("x-client") or ""
        self.messages = body.get("messages") or []
        if not isinstance(self.messages, list) or not all(isinstance(m, dict) for m in self.messages):
            raise Refused(400, "messages must be a list of objects")
        try:
            json.dumps(body, ensure_ascii=False).encode()
        except UnicodeEncodeError:            # half a character (a lone surrogate) cannot be stored or sent
            body = self.body = Privacy.walk(body, lambda t: t.encode("utf-8", "replace").decode())
            self.messages = body["messages"]
        for k in ("max_tokens", "max_completion_tokens"):
            v = body.get(k)
            if v == -1 and not isinstance(v, bool):       # "no limit" of some local clients
                body = self.body = {a: b for a, b in body.items() if a != k}
                continue
            if isinstance(v, float) and v.is_integer():
                v = int(v)
                body = self.body = dict(body, **{k: v})
            if v is not None and (isinstance(v, bool) or not isinstance(v, int) or v <= 0):
                raise Refused(400, "%s must be a positive whole number" % k)
        self.cloud_body = body
        self.issued = {}             # token -> value: the only source for restoring this answer
        self.secret_parts = []
        self.candidates = []
        self.result = None
        self.backend = self.model = None
        self.error = None
        self.id = uuid.uuid4().hex[:16]
        self.rec = {"ts": dt.datetime.now().isoformat(timespec="seconds"), "id": self.id, "client": label(self.client_name),
                    "replaced": {}, "secret_lines": 0, "route": [], "ner_new": 0}
        self.t0 = time.time()


class Pipeline:
    def __init__(self, config, router, privacy, audit, log=print):
        self.cfg, self.router, self.privacy, self.audit, self.log = config, router, privacy, audit, log
        self.plugins = []
        for spec in config.get("plugins") or []:
            mod, _, cls = spec.partition(":")
            obj = getattr(importlib.import_module(mod), cls) if cls else importlib.import_module(mod)
            self.plugins.append(obj() if isinstance(obj, type) else obj)

    def _hook(self, name, *a):
        for p in self.plugins:
            fn = getattr(p, name, None)
            if fn:
                fn(*a)

    def _rewrites_answers(self):
        return any(getattr(p, n, None) for p in self.plugins for n in ("after_call", "after_restore"))

    # ---------- 1. classify ----------
    def classify(self, ctx):
        h, body, c = ctx.headers, ctx.body, ctx.client
        asked = [str(x).strip().lower() for x in (h.get("x-data-class"), body.get("data_class")) if x]
        if c.get("class"):
            ctx.data_class = c["class"]
        else:                                   # header and body disagree -> the stricter one; the client's floor always holds
            ctx.data_class = strictest(*(asked or [c.get("default_class") or self.cfg["default_class"]]), c.get("min_class"))
        unknown = [x for x in asked if x not in ("secret", "personal", "public")]
        if unknown:
            ctx.rec["class_requested"] = label(unknown[0])
        ctx.stage = label(h.get("x-stage") or body.get("stage"))
        ctx.project = label(h.get("x-project") or body.get("project") or ctx.client_name)
        ctx.secret_mode = str(h.get("x-secret-mode") or body.get("secret_mode") or c.get("secret_mode") or "local").lower()
        ctx.rec.update(stage=ctx.stage, project=ctx.project, **{"class": ctx.data_class})
        text_len = sum(len(self.privacy.all_text(m.get("content"))) for m in ctx.messages)
        ctx.max_out = int(body.get("max_tokens") or body.get("max_completion_tokens") or 0)
        ctx.tokens = text_len // 3 + len(self.privacy.all_text(body.get("tools"))) // 3
        parts = [p for m in ctx.messages if isinstance(m.get("content"), list) for p in m["content"] if isinstance(p, dict)]
        needs = {"tokens": ctx.tokens + ctx.max_out, "tools": bool(body.get("tools") or body.get("functions")),
                 "vision": any(p.get("type") in ("image_url", "input_image", "image") for p in parts)}
        req = str(body.get("model") or c.get("default_tier") or "good")
        if req == "auto":
            allowed = [t for t in self.cfg.tiers if not c.get("tiers") or t in c["tiers"]]
            req, ctx.rec["auto"] = auto.choose(ctx.messages, ctx.tokens, self.cfg.get("auto"), allowed)
            req = req if req in allowed else allowed[0]
        cands, refusal = self.router.resolve(req, c)
        if refusal:
            raise Refused(*refusal)
        ctx.rec["model_req"] = req
        for (backend, model), why in self.router.eligible(cands, ctx.data_class, needs):
            if why:
                ctx.rec["route"].append({"backend": backend, "model": model, "skip": why})
            else:
                ctx.candidates.append((backend, model))
        if not ctx.candidates:
            ctx.candidates = [self.router.local_default()]
        if self.privacy.degraded:
            ctx.rec["degraded"] = list(self.privacy.degraded)
        ctx.rec["ner"] = self.privacy.ner_label

    # ---------- 2. protect ----------
    def protect(self, ctx):
        self._hook("before_protect", ctx)
        if ctx.data_class == "secret" or all(self.router.is_local(bk) for bk, _ in ctx.candidates):
            return
        tn = time.time()
        use_ner = self.cfg.privacy.get("ner") != "off" and ctx.data_class in (self.cfg.privacy.get("ner_classes") or ["personal"])
        try:
            body, rep, ctx.secret_parts = self.privacy.scrub_body(ctx.body, ctx.data_class, use_ner, ctx.issued, CLOUD_FIELDS)
            ctx.rec.update(replaced=rep["replaced"], secret_lines=rep["secret_lines"], ner_new=rep["ner_new"])
            self.log("[%s] protect %.1fs: replaced %s, new names %d, secret parts %d" % (ctx.stage, time.time() - tn, rep["replaced"], rep["ner_new"], rep["secret_lines"]))
            if ctx.secret_parts and ctx.secret_mode != "split":
                return self._keep_local(ctx, "secret markers")
            if ctx.data_class != "public":
                if rep["ner_error"]:
                    ctx.rec["ner_error"] = "detector failed"
                    return self._keep_local(ctx, "detector failed")
                if rep["opaque"]:
                    ctx.rec["opaque"] = sorted(set(label(x) for x in rep["opaque"]))
                    return self._keep_local(ctx, "content that cannot be checked")
                if ctx.body.get("functions") or ctx.body.get("function_call"):
                    return self._keep_local(ctx, "legacy functions")
            why = self.privacy.readable(body, ctx.data_class, use_ner, ctx.issued)
        except Exception as e:  # noqa: BLE001 - a protection that broke has not protected
            self.log("[%s] protection failed: %s" % (ctx.stage, type(e).__name__))
            return self._keep_local(ctx, "protection failed")
        if why:
            return self._keep_local(ctx, why)
        ctx.cloud_body = body

    def _keep_local(self, ctx, why):
        """The whole request goes to the local model, with the original text."""
        ctx.candidates = [c for c in ctx.candidates if self.router.is_local(c[0])] or [self.router.local_default()]
        ctx.cloud_body, ctx.secret_parts, ctx.issued = None, [], {}
        ctx.rec["forced_local"] = why
        self.log("[%s] local only: %s" % (ctx.stage, why))

    # ---------- 3 + 4. route and call ----------
    def _skip(self, ctx, backend, model, why):
        ctx.rec["route"].append({"backend": backend, "model": model, "skip": why})
        self.log("[%s] %s: skip (%s)" % (ctx.stage, backend, why))

    def _outgoing(self, ctx, backend, model):
        """The exact body for this backend, or None when it may not go there (the reason is recorded)."""
        ok, why = self.router.available(backend, model)
        if not ok:
            return self._skip(ctx, backend, model, why)
        if self.router.is_local(backend):
            return ctx.body
        if ctx.data_class == "secret" or ctx.cloud_body is None:
            return self._skip(ctx, backend, model, "local only")
        if ctx.data_class != "public" and ctx.cloud_body.get("tools") and not self.cfg.backends[backend].get("allow_tools"):
            return self._skip(ctx, backend, model, "tools not allowed for this class")
        return ctx.cloud_body

    @contextlib.contextmanager
    def _turn(self, ctx, backend, model):
        """A place in the backend's queue plus a reservation of its limits; both are always given back.
        The caller fills ``use`` with (tokens in, tokens out) when the provider has served the request."""
        b, sem = self.cfg.backends[backend], self.router.slot(backend)
        if sem is not None and not sem.acquire(timeout=b.get("queue_timeout_s", 600)):
            raise B.Upstream(503, "backend busy (max_parallel)", kind="busy")
        try:
            held, why = self.router.reserve(backend, model, ctx.tokens, ctx.max_out or b.get("max_output"), ctx.client_name, ctx.client)
            if held is None:
                raise B.Upstream(429, why, kind="limit")
            use = {}
            try:
                self._hook("before_call", ctx, backend, model)
                yield use
            except B.Upstream as e:
                if e.usage:
                    use.setdefault("tokens", e.usage)
                raise
            finally:
                tin, tout = use.get("tokens") or (None, None)
                ctx.rec["cost"] = round((ctx.rec.get("cost") or 0) + self.router.settle(held, tin, tout, count="tokens" in use), 6)
        finally:
            if sem is not None:
                sem.release()

    def _count(self, ctx, backend, usage, body, out_chars):
        """(tokens in, out); a provider without usage is estimated, and the audit says so, or the budget never trips."""
        tin, tout = usage
        if tin is None and not self.router.is_local(backend):
            ctx.rec["tokens_estimated"] = True
            return len(self.privacy.all_text(body.get("messages"))) // 3, out_chars // 3
        return tin, tout

    def _failed(self, ctx, backend, model, e, state):
        """Record a failure. -> "again" to repeat the same candidate, "next" to go on."""
        ctx.error = e.safe
        if e.kind == "limit":
            self._skip(ctx, backend, model, str(e))
            return "next"
        ctx.rec["route"].append({"backend": backend, "model": model, "error": e.safe})
        self.log("[%s] fail %s:%s: %s" % (ctx.stage, backend, model, e.safe))
        self.router.failed(backend, model, e.kind, e.retry_after)
        first = (backend, model) not in state
        state.add((backend, model))
        if first and not self.router.is_local(backend) and e.code in (502, 503, 529, 599):
            time.sleep(self.cfg.backends[backend].get("retry_wait_s", 2))
            return "again"
        return "again" if first and e.kind == "degenerate" and self.router.is_local(backend) else "next"

    def route_and_call(self, ctx):
        state = set()
        for backend, model in ctx.candidates:
            anti_loop = False
            while True:
                body = self._outgoing(ctx, backend, model)
                if body is None:
                    break
                if anti_loop:
                    body = dict(body, temperature=max(float(body.get("temperature") or 0.1), 0.6), repeat_penalty=1.25, frequency_penalty=0.5)
                t1 = time.time()
                self.log("[%s] -> %s:%s (%s, %d tokens)" % (ctx.stage, backend, model, ctx.data_class, ctx.tokens))
                try:
                    with self._turn(ctx, backend, model) as use:
                        res = B.call(self.cfg.backends[backend], model, body, self.cfg.env, self.cfg.get("ollama_url"))
                        res.tokens_in, res.tokens_out = use["tokens"] = self._count(ctx, backend, (res.tokens_in, res.tokens_out), body, len(res.text))
                        bad = B.degenerate(res.text) if not res.message.get("tool_calls") else None
                        if bad:
                            raise B.Upstream(498, bad)
                except B.Upstream as e:
                    if self._failed(ctx, backend, model, e, state) == "again":
                        anti_loop = e.kind == "degenerate"
                        continue
                    break
                self._served(ctx, backend, model, t1, res.tokens_in, res.tokens_out, res.finish)
                ctx.result = res
                self._hook("after_call", ctx, res)
                return
        ctx.error = ctx.error or "no backend available"

    def _served(self, ctx, backend, model, t1, tin, tout, finish, **more):
        self.router.succeeded(backend, model)
        ctx.backend, ctx.model = backend, model
        ctx.rec["route"].append(dict({"backend": backend, "model": model, "ms": int((time.time() - t1) * 1000), "in": tin, "out": tout, "finish": finish}, **more))
        ctx.rec.update(backend=backend, model=model, tokens_in=tin, tokens_out=tout, finish=finish)
        self.log("[%s] ok %s:%s %dms in %s out %s" % (ctx.stage, backend, model, ctx.rec["route"][-1]["ms"], tin, tout))

    # ---------- 5. restore ----------
    def restore(self, ctx):
        res = ctx.result
        if not self.router.is_local(ctx.backend):
            res.message = self.privacy.unscrub_message(res.message, ctx.issued)
            left = self.privacy.unrestored(self.privacy.messages_text([res.message])) if ctx.data_class != "public" else 0
            if left:
                ctx.rec["unrestored"] = left
        if ctx.secret_parts:
            self._secret_part(ctx)
        self._hook("after_restore", ctx)

    def _secret_part(self, ctx):
        """Split mode: the secret lines go to the local model separately and are appended to the answer."""
        if self.router.is_local(ctx.backend):
            return                        # the local model has already seen the whole text
        sysm = [m for m in ctx.messages if m.get("role") == "system"]
        secret_chars = sum(len(p) for p in ctx.secret_parts)
        body = {"messages": sysm + [{"role": "user", "content": "\n".join(ctx.secret_parts)}],
                "max_tokens": min(int(ctx.body.get("max_tokens") or 4096), max(512, secret_chars // 2))}
        lb, lm = self.router.local_default()
        ts, content = time.time(), ctx.result.message.get("content") or ""
        try:
            if self.router.stop == "all":
                raise B.Upstream(503, "stopped")
            with self._turn(ctx, lb, lm) as use:
                r = B.call(self.cfg.backends[lb], lm, body, self.cfg.env, self.cfg.get("ollama_url"))
                use["tokens"] = (r.tokens_in, r.tokens_out)
            ctx.result.message["content"] = content + "\n\n### Secret part (processed locally)\n\n" + r.text
            ctx.rec["route"].append({"backend": lb, "model": lm, "in": r.tokens_in, "out": r.tokens_out, "secret_part": True, "ms": int((time.time() - ts) * 1000)})
        except B.Upstream as e:
            ctx.rec["secret_error"] = e.safe
            ctx.result.message["content"] = content + "\n\n### Secret part: local model unavailable, not processed"

    # ---------- 6 + 7. audit and respond ----------
    PUBLIC = ("id", "class", "backend", "model", "replaced", "secret_lines", "route", "cost", "ms", "forced_local", "secret_error", "unrestored",
              "degraded", "class_requested", "auto", "opaque", "ner_error")

    def _close(self, ctx, error=None):
        ctx.rec["ms"] = int((time.time() - ctx.t0) * 1000)
        if error:
            ctx.rec["error"] = error
        self.audit.write(ctx.rec)

    def _prepare(self, body, headers, client):
        ctx = Ctx(body, headers, client)
        try:
            self.classify(ctx)
            self.protect(ctx)
        except Refused as e:
            self._close(ctx, "refused %d" % e.status)
            raise
        return ctx

    def handle(self, body, headers, client=None):
        return self._answer(self._prepare(body, headers, client))

    def _answer(self, ctx):
        self.route_and_call(ctx)
        if ctx.result is None:
            self._close(ctx, ctx.error)
            return 503, {"error": {"message": "all backends unavailable: " + ctx.error, "type": "kasiru_no_backend", "id": ctx.id, "route": ctx.rec["route"]}}
        self.restore(ctx)
        self._close(ctx)
        res = ctx.result
        return 200, {"id": "kasiru-" + ctx.id, "object": "chat.completion", "created": int(ctx.t0), "model": "%s:%s" % (ctx.backend, ctx.model),
                     "choices": [{"index": 0, "message": res.message, "finish_reason": res.finish or "stop"}],
                     "usage": {"prompt_tokens": res.tokens_in or 0, "completion_tokens": res.tokens_out or 0, "total_tokens": (res.tokens_in or 0) + (res.tokens_out or 0)},
                     "kasiru": {k: ctx.rec[k] for k in self.PUBLIC if k in ctx.rec}}

    # ---------- streaming ----------
    def stream(self, body, headers, client=None):
        """Generator of SSE chunk dicts. Before the first piece of the answer any failure moves on to the next candidate;
        after it nothing can be taken back, so the stream is cut and the audit says so."""
        ctx = self._prepare(body, headers, client)
        if ctx.secret_parts or self._rewrites_answers():      # a second part or a plugin may change it: collected, then sent whole
            code, resp = self._answer(ctx)
            if code != 200:
                raise B.Upstream(503, resp["error"]["message"])
            yield self._chunk(ctx, self._delta(resp["choices"][0]["message"]), resp["choices"][0]["finish_reason"], resp["usage"])
            return
        state, started = set(), False
        try:
            for backend, model in ctx.candidates:
                while True:
                    out = self._outgoing(ctx, backend, model)
                    if out is None:
                        break
                    t1 = time.time()
                    try:
                        with self._turn(ctx, backend, model) as use:
                            for chunk in self._stream_one(ctx, backend, model, out, use):
                                started = True
                                yield chunk
                        self._served(ctx, backend, model, t1, use["tokens"][0], use["tokens"][1], use.get("finish"), stream=True)
                        self._close(ctx)
                        return
                    except B.Upstream as e:
                        again = self._failed(ctx, backend, model, e, state) == "again"
                        if started:
                            ctx.rec.update(backend=backend, model=model)
                            self._close(ctx, "stream cut: " + e.safe)
                            raise
                        if not again:
                            break
        except GeneratorExit:
            self._close(ctx, "client disconnected")
            raise
        except B.Upstream:
            raise
        except Exception as e:  # noqa: BLE001
            self._close(ctx, "internal: %s" % type(e).__name__)
            raise
        self._close(ctx, ctx.error or "no backend available")
        raise B.Upstream(503, "all backends unavailable: " + (ctx.error or "no backend available"))

    def _chunk(self, ctx, delta, finish=None, usage=None):
        c = {"id": "kasiru-" + ctx.id, "object": "chat.completion.chunk", "created": int(ctx.t0), "model": "%s:%s" % (ctx.backend, ctx.model),
             "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}
        if usage:
            c["usage"] = usage
        return c

    @staticmethod
    def _delta(message):
        d = {k: v for k, v in message.items() if k in ("role", "content", "tool_calls") and v}
        if d.get("tool_calls"):
            d["tool_calls"] = [dict(tc, index=i) for i, tc in enumerate(d["tool_calls"])]
        return d

    def _stream_one(self, ctx, backend, model, body, use):
        b = self.cfg.backends[backend]
        ctx.backend, ctx.model = backend, model
        if b.get("kind") == "ollama":                # no stream from this kind: the whole answer as one chunk
            res = B.call(b, model, body, self.cfg.env, self.cfg.get("ollama_url"))
            use["tokens"] = self._count(ctx, backend, (res.tokens_in, res.tokens_out), body, len(res.text))
            use["finish"] = res.finish
            res.message = self.privacy.unscrub_message(res.message, ctx.issued)
            ctx.result = res
            yield self._chunk(ctx, self._delta(res.message), res.finish or "stop")
            return
        text, calls, finish, usage, chars = TextRestorer(lambda t: self.privacy.unscrub(t, ctx.issued)), ToolCallJoiner(), None, {}, 0
        think = ThinkFilter()
        local, parts, first = self.router.is_local(backend), [], True
        try:
            for chunk in B.stream_openai(b, model, body, self.cfg.env):
                if "_usage" in chunk:
                    usage = chunk["_usage"] or {}
                    continue
                try:
                    ch = chunk["choices"][0]
                    d = ch.get("delta") or {}
                    finish = ch.get("finish_reason") or finish
                    piece = d.get("content") or ""
                    chars += len(piece)
                    calls.feed(d.get("tool_calls"))
                    piece = think.feed(piece)
                except (AttributeError, TypeError, KeyError, IndexError) as e:
                    raise B.Upstream(502, "bad chunk shape") from e
                parts.append(piece)
                ready = piece if local else text.feed(piece)
                extra = {"reasoning_content": d["reasoning_content"]} if local and d.get("reasoning_content") else {}
                if ready or extra:
                    yield self._chunk(ctx, dict({"role": "assistant"} if first else {}, **(dict(extra, content=ready) if ready else extra)))
                    first = False
        finally:
            if chars or calls.calls or usage:          # the provider worked, even if the client has already left
                use["tokens"] = self._count(ctx, backend, (usage.get("prompt_tokens"), usage.get("completion_tokens")), body, chars)
        rest = think.flush()
        parts.append(rest)
        tail = rest if local else text.feed(rest) + text.flush()
        msg = {"role": "assistant", "content": "".join(parts)}
        if calls.calls:
            msg["tool_calls"] = [{k: v for k, v in c.items() if k != "index"} for c in calls.done()]
        if finish == "content_filter":
            raise B.Upstream(497, "provider content filter")
        if not "".join(parts) and not calls.calls:
            raise B.Upstream(502, "empty answer")
        res = B.Result(msg, finish, *use["tokens"])
        ctx.result, use["finish"] = res, finish
        if not local:
            res.message = self.privacy.unscrub_message(res.message, ctx.issued)
            left = self.privacy.unrestored(self.privacy.messages_text([res.message])) if ctx.data_class != "public" else 0
            if left:
                ctx.rec["unrestored"] = left
        if B.degenerate(msg["content"]):
            ctx.rec["looping"] = True                  # already delivered; at least the audit knows
        last = {"content": tail} if tail else {}
        if res.message.get("tool_calls"):
            last["tool_calls"] = self._delta(res.message)["tool_calls"]
        tin, tout = use["tokens"]
        yield self._chunk(ctx, dict({"role": "assistant"} if first else {}, **last), finish or "stop",
                          {"prompt_tokens": tin or 0, "completion_tokens": tout or 0, "total_tokens": (tin or 0) + (tout or 0)})
