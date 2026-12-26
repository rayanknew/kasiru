"""HTTP front: an OpenAI-compatible endpoint plus a few service paths. Standard library only.

Authentication: when any client has a key, every request needs ``Authorization: Bearer <key>``; the matching client name
becomes ``X-Client`` (a client-supplied header is ignored). A request from this machine is no exception unless
``trust_localhost`` is set. Without keyed clients the gateway trusts the network it is bound to (keep it on 127.0.0.1).
Administrative paths (entities, reload, stop) need a client with ``"admin": true``.
A web page must not reach the gateway through the owner's browser: without a key, foreign Host names and any Origin are refused.
"""
import itertools
import json
import time
from datetime import datetime
import traceback
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__
from . import backends as B
from .audit import Audit
from .config import Config, own_address
from .pipeline import Pipeline, Refused, label
from .privacy import Privacy
from .router import Router


class App:
    def __init__(self, config_path=None, log=print):
        self.log = log
        self.config_path = config_path
        self.reload()

    def reload(self):
        """All or nothing: a config or a dictionary that does not load leaves the previous ones working."""
        cfg = Config(self.config_path)
        po = dict(cfg.privacy)
        po["ollama_url"] = cfg.get("ollama_url") or po.get("ollama_url")
        first = getattr(self, "privacy", None) is None
        router = Router(cfg, self.log) if first else self.router          # counters, queues and pauses survive a reload
        privacy = Privacy(cfg.conf_dir, cfg.state_dir, po, self.log) if first else self.privacy
        audit = Audit(cfg.audit_file)
        pipeline = Pipeline(cfg, router, privacy, audit, self.log)        # loads the plugins: may fail
        if not first:
            privacy.configure(po)
        router.cfg = cfg
        self.cfg, self.router, self.privacy, self.audit, self.pipeline = cfg, router, privacy, audit, pipeline
        self.log("entity detector: %s" % self.privacy.ner_label)
        self.log("config loaded: backends %s; tiers %s; clients %s" % (", ".join(cfg.backends), ", ".join(cfg.tiers), ", ".join(cfg["clients"]) or "(none - open)"))
        for w in cfg.warnings:
            self.log("config warning: " + w)

    def stats(self):
        s = self.router.stats()
        s["entities"] = {k: len(v) for k, v in self.privacy.entities.items() if isinstance(v, list)}
        s["pending"] = {k: len(v) for k, v in self.privacy.entities["pending"].items()}
        s["version"] = __version__
        s["tokens"] = self.privacy.tokens["counters"]
        s["ner"] = self.privacy.ner_label
        s["degraded"] = list(self.privacy.degraded)
        s["config_warnings"] = list(self.cfg.warnings)
        return s

    def health(self):
        loc = {}
        for name, b in self.cfg.backends.items():
            if self.cfg.is_local(name):
                url = ((b.get("url") or self.cfg.get("ollama_url") or "http://127.0.0.1:11434").rstrip("/") + "/api/version") if b.get("kind") == "ollama" else b["url"].rstrip("/") + "/models"
                try:
                    urllib.request.urlopen(url, timeout=3)
                    loc[name] = True
                except Exception:  # noqa: BLE001
                    loc[name] = False
        lb = self.router.local_default()[0]
        # the gateway itself is healthy when it can serve; a sleeping local model is reported, not a reason to restart
        return True, {"ok": True, "version": __version__, "local_ready": bool(loc.get(lb)), "local": loc, "ner": self.privacy.ner_label,
                      "protected": not self.privacy.blind, "degraded": list(self.privacy.degraded), "stop": self.router.stop}


def make_handler(app):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 120          # a client that stops reading or sending must not hold a thread or a model slot
        ADMIN_PATHS = ("/v1/kasiru/entities", "/v1/kasiru/reload", "/v1/kasiru/stop")
        OPEN_PATHS = ("/health",)
        EMBED = ("/v1/embeddings", "/api/embed", "/api/embeddings")
        OLLAMA_READ = ("/api/tags", "/api/ps", "/api/version")
        OLLAMA_RAW = ("/api/chat", "/api/generate", "/api/show")

        def log_message(self, fmt, *args):
            pass

        def _send(self, code, obj):
            data = json.dumps(obj, ensure_ascii=False).encode()
            if code >= 400:
                self.close_connection = True      # an unread body must never be parsed as the next request
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        # ---- auth ----
        def _auth(self):
            """-> (client_name, client_dict, is_admin) or sends 401/403 and returns None.

            Order: a bearer key of a keyed client; else, from loopback, X-Client naming a keyless (proxy-trusted) client
            as set by a reverse proxy; else 401 when keyed clients exist (unless trust_localhost); otherwise the gateway
            trusts the network and X-Client is just a label."""
            path = self.path.split("?")[0]
            from_localhost = self.client_address[0] in ("127.0.0.1", "::1")
            if path in self.OPEN_PATHS:
                return "", {}, False
            auth = self.headers.get("Authorization") or ""
            key = auth[7:].strip() if auth.lower().startswith("bearer ") else ""
            xclient = self.headers.get("X-Client") or ""
            name, c = app.cfg.client_by_key(key)
            if name:
                admin = bool(c.get("admin"))
            elif self._from_browser():
                self._send(403, {"error": {"message": "requests from web pages need a key", "type": "kasiru_auth"}})
                return None
            elif from_localhost and xclient and app.cfg.proxy_client(xclient) is not None:
                name, c = xclient, app.cfg.proxy_client(xclient)
                admin = bool(c.get("admin"))
            elif from_localhost and not xclient and not key and (app.cfg["trust_localhost"] or not app.cfg.keyed_clients()):
                name, c, admin = "", {}, True
            elif app.cfg.keyed_clients():
                self._send(401, {"error": {"message": "unknown or missing API key", "type": "kasiru_auth"}})
                return None
            else:
                name, c, admin = xclient, {}, False
            if path in self.ADMIN_PATHS and not admin:
                self._send(403, {"error": {"message": "administrative path", "type": "kasiru_auth"}})
                return None
            return name, c, admin

        def _from_browser(self):
            host = (self.headers.get("Host") or "").strip().lower()
            return bool(self.headers.get("Origin")) or not (own_address("http://" + host) or host.rsplit(":", 1)[0] in app.cfg["allowed_hosts"])

        def _headers_for(self, name):
            h = {k.lower(): v for k, v in self.headers.items()}
            h["x-client"] = name
            return h

        # ---- ollama pass-through for legacy clients ----
        def _embeddings(self, body, emb, ollama_form, client=""):
            """embeddings always stay local (cfg.embeddings.url, e.g. llama-server with bge-m3). Accepts the OpenAI form
            (/v1/embeddings: input) and the Ollama form (/api/embed: input|prompt) and answers in the same form; the audit line
            carries counts only (texts, chars, ms), never the text."""
            try:
                req_body = json.loads(body or b"{}")
            except Exception:  # noqa: BLE001
                return self._send(400, {"error": {"message": "bad json", "type": "kasiru_request"}})
            inp = req_body.get("input") if req_body.get("input") is not None else req_body.get("prompt")
            texts = [inp] if isinstance(inp, str) else inp
            if not isinstance(texts, list) or not texts or not all(isinstance(t, str) for t in texts):
                return self._send(400, {"error": {"message": "input must be a text or a list of texts", "type": "kasiru_request"}})
            t0 = time.time()
            req = urllib.request.Request(emb["url"].rstrip("/") + "/embeddings",
                                         data=json.dumps({"model": emb.get("model", "bge-m3"), "input": texts}).encode(),
                                         headers={"Content-Type": "application/json"})
            try:
                with B._open(req, 600, local=True) as up:
                    r = json.load(up)
            except Exception as e:  # noqa: BLE001
                return self._send(502, {"error": {"message": "embeddings: %s" % (e.safe if isinstance(e, B.Upstream) else type(e).__name__), "type": "kasiru_upstream"}})
            vecs = [d["embedding"] for d in r.get("data", [])]
            app.audit.write({"ts": datetime.now().isoformat(timespec="seconds"), "client": label(client),
                             "stage": label(self.headers.get("X-Stage") or req_body.get("stage") or "embeddings"),
                             "project": label(self.headers.get("X-Project") or req_body.get("project")),
                             "class": "local", "backend": "embeddings", "model": emb.get("model", "bge-m3"),
                             "texts": len(texts), "chars": sum(len(t) for t in texts), "ms": int((time.time() - t0) * 1000)})
            if ollama_form:
                return self._send(200, {"model": emb.get("model", "bge-m3"), "embeddings": vecs})
            return self._send(200, {"object": "list", "model": emb.get("model", "bge-m3"),
                                    "data": [{"object": "embedding", "index": i, "embedding": v} for i, v in enumerate(vecs)],
                                    "usage": r.get("usage", {"prompt_tokens": 0, "total_tokens": 0})})

        def _other(self, body, client, admin):
            """Embeddings and the few Ollama paths; an exact list, everything else does not exist."""
            path = self.path.split("?")[0]
            if app.router.stop == "all":
                return self._send(503, {"error": {"message": "stopped by the owner", "type": "kasiru_stop"}})
            emb = app.cfg.get("embeddings") or {}
            if path in self.EMBED and emb.get("url") and body is not None:
                return self._embeddings(body, emb, path.startswith("/api/"), client)
            base = app.cfg.get("ollama_url")
            if not base or path not in self.EMBED + self.OLLAMA_READ + (self.OLLAMA_RAW if app.cfg["ollama_passthrough"] or admin else ()):
                return self._send(404, {"error": {"message": "unknown path", "type": "kasiru_path"}})
            url = base.rstrip("/") + path
            req = urllib.request.Request(url, data=body, method=self.command,
                                         headers={"Content-Type": self.headers.get("Content-Type", "application/json")})
            try:
                r = B._direct.open(req, timeout=7200)
                self.send_response(r.status)
                for k, v in r.getheaders():
                    if k.lower() not in ("transfer-encoding", "connection"):
                        self.send_header(k, v)
                self.send_header("Connection", "close")
                self.end_headers()
                while True:
                    chunk = r.read(8192)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    self.wfile.flush()
            except urllib.error.HTTPError as e:
                self._send(e.code, {"error": {"message": "local server refused the request", "type": "kasiru_upstream"}})
            except Exception as e:  # noqa: BLE001
                self._send(502, {"error": {"message": type(e).__name__, "type": "kasiru_upstream"}})

        def do_GET(self):
            a = self._auth()
            if a is None:
                return
            name, _client, admin = a
            path = self.path.split("?")[0]
            if path == "/health":
                ok, body = app.health()
                return self._send(200 if ok else 503, body)
            if path == "/v1/models":
                tiers = [t for t in app.cfg.tiers if not _client.get("tiers") or t in _client["tiers"]]
                ids = ["auto"] + tiers + [c for t in tiers for c in app.cfg.tiers[t]]
                data = [{"id": i, "object": "model", "owned_by": "kasiru"} for i in ids]
                return self._send(200, {"object": "list", "data": list({d["id"]: d for d in data}.values())})
            if path == "/v1/kasiru/stats":
                return self._send(200, app.stats())
            if path == "/v1/kasiru/entities":
                return self._send(200, app.privacy.entities)
            return self._other(None, name, admin)

        def do_POST(self):
            a = self._auth()
            if a is None:
                return
            name, client, admin = a
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or self.headers.get("Transfer-Encoding"):
                return self._send(411, {"error": {"message": "a valid Content-Length is required", "type": "kasiru_request"}})
            if n > app.cfg["max_body_mb"] * 1024 * 1024:
                return self._send(413, {"error": {"message": "body too large", "type": "kasiru_request"}})
            raw = self.rfile.read(n) if n else b""
            path = self.path.split("?")[0]
            if path == "/v1/kasiru/reload":
                try:
                    app.reload()
                except Exception as e:  # noqa: BLE001
                    app.log("reload refused: %s" % e)
                    return self._send(422, {"reloaded": False, "error": {"message": "%s" % e, "type": "kasiru_config"}})
                return self._send(200, {"reloaded": True, "tokens_purged": app.privacy.purge_tokens()})
            if path.rstrip("/") == "/v1/chat/completions":
                try:
                    body = json.loads(raw or b"{}")
                    if not isinstance(body, dict):
                        raise ValueError
                except ValueError:
                    return self._send(400, {"error": {"message": "bad json", "type": "kasiru_request"}})
                headers = self._headers_for(name)
                try:
                    if body.get("stream"):
                        return self._stream(body, headers, client)
                    return self._send(*app.pipeline.handle(body, headers, client))
                except Refused as e:
                    return self._send(e.status, {"error": {"message": str(e), "type": "kasiru_request"}})
                except Exception as e:  # noqa: BLE001 - the trace shows code lines only, the message could show the text
                    app.log("handler error: %s\n%s" % (type(e).__name__, "".join(traceback.format_tb(e.__traceback__))))
                    app.audit.write({"ts": datetime.now().isoformat(timespec="seconds"), "client": label(name), "stage": label(headers.get("x-stage")), "error": "internal: %s" % type(e).__name__})
                    return self._send(500, {"error": {"message": "internal error", "type": "kasiru_internal"}})
            if path == "/v1/kasiru/stop":
                try:
                    mode = json.loads(raw or b"{}").get("mode")
                except (ValueError, AttributeError):
                    mode = "?"
                if mode not in (None, "off", "cloud", "all"):
                    return self._send(400, {"error": {"message": "mode: off | cloud | all", "type": "kasiru_request"}})
                app.router.set_stop(None if mode == "off" else mode or "all")
                app.log("stop switch: %s" % (app.router.stop or "off"))
                return self._send(200, {"stop": app.router.stop})
            return self._other(raw, name, admin)

        def _stream(self, body, headers, client):
            gen = app.pipeline.stream(body, headers, client)
            try:
                first = next(gen)
            except B.Upstream as e:
                return self._send(503, {"error": {"message": str(e), "type": "kasiru_no_backend"}})
            except StopIteration:
                return self._send(502, {"error": {"message": "empty stream", "type": "kasiru_backend"}})
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for chunk in itertools.chain([first], gen):
                    self.wfile.write(("data: " + json.dumps(chunk, ensure_ascii=False) + "\n\n").encode())
                    self.wfile.flush()
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
            except OSError:                       # the client left or stopped reading
                pass
            except Exception as e:  # noqa: BLE001 - failed in the middle: already in the audit; an error event and no [DONE]
                why = e.safe if isinstance(e, B.Upstream) else type(e).__name__
                app.log("stream error: %s" % why)
                try:
                    self.wfile.write(("data: " + json.dumps({"error": {"message": "the answer was cut: %s" % why, "type": "kasiru_stream"}}) + "\n\n").encode())
                except OSError:
                    pass
            finally:
                gen.close()                       # gives the model slot back

    return Handler


def serve(config_path=None, log=print):
    app = App(config_path, log)
    host, port = app.cfg["listen"].rsplit(":", 1)
    srv = ThreadingHTTPServer((host, int(port)), make_handler(app))
    srv.daemon_threads = True
    log("kasiru listening on %s:%s, audit %s" % (host, port, app.cfg.audit_file))
    srv.serve_forever()
