"""Routing state: candidates for a tier, eligibility, daily quotas with reservation, cool-downs, concurrency.

A tier is an ordered list of ``backend:model`` candidates. The local backend from ``tiers.local[0]`` is always appended.
First the unsuitable are removed (data class, capabilities, context length), then the rest are tried in order. A cloud
model rests after several failures in a row; the whole backend rests only when its key or quota is the problem. A local
backend never rests: it is the last resort. One Router lives as long as the process; a reload only swaps ``cfg``.
"""
import datetime as dt
import os
import threading
import time

from .config import cloud_model
from .privacy.store import load as _load, save as _save

DEFAULT_MAX_OUTPUT = 1024          # used to estimate a reservation when the request does not say


class Router:
    def __init__(self, config, log=print):
        self.cfg = config
        self.log = log
        self._lock = threading.RLock()
        self._sems = {}
        self._fails = {}           # "backend" or "backend:model" -> failures in a row
        self._inflight = {}        # backend / "client/<name>" -> [requests, tokens, cost]
        self.quota_path = os.path.join(config.state_dir, "quota.json")
        self.quota = _load(self.quota_path, None)
        if self.quota is None:
            if os.path.exists(self.quota_path):
                log("quota state unreadable - daily counters and cool-downs reset")
            self.quota = {}
        for k in ("days", "cooldown", "clients"):
            self.quota.setdefault(k, {})

    # ---- quotas ----
    def _row(self, table, name):
        today = dt.date.today().isoformat()
        return self.quota[table].setdefault(today, {}).setdefault(name, {"requests": 0, "tokens": 0, "cost": 0.0})

    @property
    def stop(self):
        """Emergency switch: None | "cloud" (local models only) | "all"."""
        return self.quota.get("stop")

    def set_stop(self, mode):
        with self._lock:
            self.quota["stop"] = mode
            self._persist()

    def available(self, backend, model=None):
        b = self.cfg.backends[backend]
        if self.stop == "all":
            return False, "stopped by the owner"
        if self.is_local(backend):
            return True, ""
        if self.stop == "cloud":
            return False, "cloud stopped by the owner"
        for k in (backend, "%s:%s" % (backend, model)):
            if time.time() < self.quota["cooldown"].get(k, 0):
                return False, "cooling down after an error"
        if b.get("kind", "openai") == "openai" and b.get("key") and not self.cfg.env.get(b["key"]):
            return False, "no key %s" % b["key"]
        return True, ""

    def reserve(self, backend, model, tokens_in, max_out, client="", client_conf=None):
        """Check the limits and hold the estimated spend in one step, so parallel requests cannot overshoot.
        -> (reservation, "") or (None, reason). Every reservation must be settled exactly once."""
        b = self.cfg.backends[backend]
        tokens = (tokens_in or 0) + (max_out or DEFAULT_MAX_OUTPUT)
        cost = 0.0 if self.is_local(backend) else self.price(backend, model, tokens_in, max_out or DEFAULT_MAX_OUTPUT)
        ck = "client/" + client
        with self._lock:
            d, f = self._row("days", backend), self._inflight.setdefault(backend, [0, 0, 0.0])
            if b.get("daily_requests") and d["requests"] + f[0] >= b["daily_requests"]:
                return None, "daily request limit"
            if b.get("daily_tokens") and d["tokens"] + f[1] >= b["daily_tokens"]:
                return None, "daily token limit"
            if b.get("daily_cost") and d["cost"] + f[2] + cost > b["daily_cost"]:
                return None, "daily budget $%.2f spent" % b["daily_cost"]
            limit = (client_conf or {}).get("daily_cost")
            cf = self._inflight.setdefault(ck, [0, 0, 0.0])
            if limit is not None and cost and self._row("clients", client)["cost"] + cf[2] + cost > limit:
                return None, "client budget $%.2f spent" % limit
            for x in (f, cf):
                x[0] += 1
                x[1] += tokens
                x[2] += cost
        return (backend, model, client, tokens, cost), ""

    def settle(self, reservation, tin, tout, count=True):
        """Replace the reservation with what was really used. count=False: the provider never served the request. -> cost"""
        backend, model, client, tokens, held = reservation
        cost = 0.0 if self.is_local(backend) else self.price(backend, model, tin, tout)
        with self._lock:
            for k in (backend, "client/" + client):
                f = self._inflight[k]
                f[0] -= 1
                f[1] -= tokens
                f[2] = max(0.0, f[2] - held)
            if count:
                for row in (self._row("days", backend), self._row("clients", client)):
                    row["requests"] += 1
                    row["tokens"] += (tin or 0) + (tout or 0)
                    row["cost"] += cost
                for table in ("days", "clients"):
                    for day in sorted(self.quota[table])[:-14]:
                        del self.quota[table][day]
                self._persist()
        return cost

    def _persist(self):
        _save(self.quota_path, self.quota)

    def price(self, backend, model, tin, tout):
        b = self.cfg.backends[backend]
        pr = (b.get("prices") or {}).get(model) or {}
        return ((tin or 0) * pr.get("in", b.get("price_in", 0)) + (tout or 0) * pr.get("out", b.get("price_out", 0))) / 1e6

    # ---- failures ----
    def cooldown(self, key, seconds):
        """key: a backend or "backend:model"."""
        with self._lock:
            self.quota["cooldown"][key] = time.time() + seconds
            self._persist()

    def succeeded(self, backend, model):
        with self._lock:
            self._fails.pop("%s:%s" % (backend, model), None)

    def failed(self, backend, model, kind, retry_after=0):
        """What rests, and for how long, depends on whose fault it was."""
        if self.is_local(backend):
            return
        b = self.cfg.backends[backend]
        base, key = b.get("cooldown_s", 300), "%s:%s" % (backend, model)
        if kind in ("credential", "quota"):
            self.cooldown(backend, max(retry_after, b.get("hold_s", 3600)))
        elif kind == "rate_limit":
            self.cooldown(key, retry_after or base)
        elif kind == "model_gone":
            self.cooldown(key, b.get("hold_s", 3600))
        elif kind == "transient":
            with self._lock:
                self._fails[key] = self._fails.get(key, 0) + 1
                tripped = self._fails[key] >= int(b.get("max_failures", 3))
            if tripped:            # after the pause a single failure trips it again: the counter resets only on success
                self.cooldown(key, max(retry_after, base))
        # caller_fault, content_filter, degenerate: the backend is healthy

    # ---- concurrency ----
    def slot(self, backend):
        """A semaphore per backend when ``max_parallel`` is configured (a single-slot local server queues instead of failing)."""
        n = self.cfg.backends[backend].get("max_parallel")
        if not n:
            return None
        with self._lock:
            key = (backend, int(n))
            if key not in self._sems:
                self._sems[key] = threading.BoundedSemaphore(int(n))
            return self._sems[key]

    # ---- candidates ----
    def is_local(self, backend):
        return self.cfg.is_local(backend)

    def local_default(self):
        return tuple(self.cfg.tiers["local"][0].split(":", 1))

    def resolve(self, model_req, client_conf=None):
        """-> (list of "backend:model", None) or (None, (http status, message)). A typo is refused, never guessed."""
        tiers, c = self.cfg.tiers, client_conf or {}
        allowed = c.get("tiers")
        known = {x for cands in tiers.values() for x in cands}
        if model_req in tiers:
            if allowed is not None and model_req not in allowed:
                return None, (403, "tier %s is not allowed for this client; allowed: %s" % (model_req, ", ".join(allowed)))
            return list(tiers[model_req]), None
        cands = [x for x in known if x == model_req or x.split(":", 1)[1] == model_req]
        if not cands and c.get("any_model") and model_req.split(":", 1)[0] in self.cfg.backends and ":" in model_req:
            cands = [model_req]
        if not cands:
            return None, (400, "unknown model or tier; use auto or one of: %s" % ", ".join(allowed or tiers))
        if allowed is not None:
            reach = {x for t in allowed for x in tiers.get(t, [])}
            cands = [x for x in cands if x in reach or c.get("any_model")]
            if not cands:
                return None, (403, "this model is not allowed for this client")
        return sorted(cands, key=lambda x: not self.is_local(x.split(":", 1)[0])), None

    def model_info(self, backend, model):
        return ((self.cfg.backends.get(backend) or {}).get("models") or {}).get(model) or {}

    def eligible(self, cands, data_class, needs=None):
        """-> [((backend, model), None | skip reason)]; the local last resort is always the final candidate."""
        needs = needs or {}
        cands = list(cands)
        last = self.cfg.tiers["local"][0]
        if last not in cands:
            cands.append(last)
        out = []
        for c in cands:
            backend, model = c.split(":", 1)
            info, why = self.model_info(backend, model), None
            if data_class not in self.cfg.backends[backend].get("classes", []):
                why = "class %s not allowed" % data_class
            elif self.is_local(backend) and cloud_model(model):
                why = "a vendor cloud model behind a local address"
            elif needs.get("vision") and info.get("vision") is False:
                why = "no image support"
            elif needs.get("tools") and info.get("tools") is False:
                why = "no tool support"
            elif info.get("context") and needs.get("tokens", 0) > info["context"] * 0.95:
                why = "text is longer than the context"
            out.append(((backend, model), why))
        return out

    def stats(self):
        today, now = dt.date.today().isoformat(), time.time()
        with self._lock:
            return {"today": dict(self.quota["days"].get(today, {})), "clients": dict(self.quota["clients"].get(today, {})),
                    "cooldown": {k: int(v - now) for k, v in self.quota["cooldown"].items() if v > now},
                    "stop": self.stop, "tiers": self.cfg.tiers}
