"""Configuration and paths.

Kasiru keeps three kinds of files apart:

* config   ``$KASIRU_CONF_DIR``  (default ``~/.config/kasiru``): ``kasiru.json``, ``env`` (API keys),
           ``entities.json`` (the owner's dictionary of people / organisations / terms).
* state    ``$KASIRU_STATE_DIR`` (default ``~/.local/state/kasiru``): ``tokens.json`` (token <-> real value,
           the most sensitive file on disk), ``quota.json``, ``ner_cache.json``.
* audit    ``audit_file`` in the config (default ``<state>/audit.jsonl``): one JSON line per request,
           never the text itself.
"""
import hmac
import ipaddress
import json
import os
import urllib.parse

CONF_DIR = os.path.expanduser(os.environ.get("KASIRU_CONF_DIR", "~/.config/kasiru"))
STATE_DIR = os.path.expanduser(os.environ.get("KASIRU_STATE_DIR", "~/.local/state/kasiru"))

DATA_CLASSES = ("secret", "personal", "public")
DEFAULT_TIERS = ("local", "cheap", "good", "best", "long")

DEFAULTS = {
    "listen": "127.0.0.1:8081",
    "default_class": "personal",
    "audit_file": None,            # None -> <state>/audit.jsonl
    "ollama_url": None,            # set to proxy /api/* to an Ollama instance (legacy clients)
    "max_body_mb": 64,
    "trust_localhost": False,      # True: a keyless request from this machine is the administrator even when clients have keys
    "allowed_hosts": [],           # extra Host names the gateway answers to (its public or proxy domain)
    "ollama_passthrough": False,   # True: raw /api/chat and /api/generate are forwarded (no classes, no routing)
    "auto": {},                    # automatic tier: {"long_tokens": 24000, "map": {"simple": "cheap", ...}}
    "privacy": {
        "ner": "auto",             # auto | natasha | ollama | off
        "ner_model": None,         # Ollama model for the LLM detector (fallback when natasha is unavailable)
        "ner_classes": ["personal"],
        "protect_all": True,       # every detector hit becomes an active entity; exceptions via "ignore"
        "token_labels": {},        # {"person": "персона", ...} — labels used inside [label-N] tokens
        "secret_markers": ["[secret]", "[чувствительно]", "[конфиденциально]"],
        "phone_regions": ["US", "GB", "DE", "UA", "RU", "TR"],
        "generic_words": [],       # extra lower-case words the detector must never treat as names
    },
    "clients": {},                 # {"name": {"key" | "key_env", "class": forced, "min_class": floor, "default_class",
                                   #   "tiers": [allowed], "default_tier", "daily_cost": $, "any_model": false, "admin": false}}
                                   # a client without key / key_env is "proxy-trusted": selected by X-Client from a loopback connection
    "embeddings": None,            # {"url": "http://127.0.0.1:8084/v1"} -> /v1/embeddings is proxied there (always local)
    "backends": {},
    "tiers": {},
}


def strictest(*classes):
    """The most restrictive of the given classes; None is ignored, an unknown name counts as secret."""
    known = [c if c in DATA_CLASSES else "secret" for c in classes if c is not None]
    return min(known, key=DATA_CLASSES.index) if known else None


def own_address(url):
    """True for a loopback, private or Tailscale address, or a name that only resolves inside the owner's network."""
    host = (urllib.parse.urlsplit(url or "").hostname or "").lower()
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_loopback or ip.is_private or ip in ipaddress.ip_network("100.64.0.0/10")
    except ValueError:
        return bool(host) and ("." not in host or host.endswith((".local", ".internal", ".lan", ".ts.net", ".localhost")))


def cloud_model(model):
    """Ollama serves some models from its own cloud under a local address: gpt-oss:120b-cloud."""
    return str(model).lower().endswith(("-cloud", ":cloud"))


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(base[k], v) if isinstance(v, dict) and isinstance(base.get(k), dict) else v
    return out


def load_env(path):
    """KEY=VALUE lines; the process environment wins over the file."""
    env = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip("\"'")
    except FileNotFoundError:
        pass
    env.update({k: v for k, v in os.environ.items() if k in env or k.startswith("KASIRU_") or k.endswith("_API_KEY")})
    return env


class Config:
    def __init__(self, path=None, conf_dir=None, state_dir=None):
        self.conf_dir = conf_dir or CONF_DIR
        self.state_dir = state_dir or STATE_DIR
        self.path = path or os.path.join(self.conf_dir, "kasiru.json")
        with open(self.path, encoding="utf-8") as f:
            raw = json.load(f)
        self.data = _merge(DEFAULTS, raw)
        self.env = load_env(os.path.join(self.conf_dir, "env"))
        os.makedirs(self.state_dir, exist_ok=True)
        try:
            os.chmod(self.state_dir, 0o700)
        except OSError:
            pass
        self.validate()

    # ---- accessors ----
    def __getitem__(self, k):
        return self.data[k]

    def get(self, k, default=None):
        return self.data.get(k, default)

    @property
    def backends(self):
        return self.data["backends"]

    @property
    def tiers(self):
        return self.data["tiers"]

    @property
    def privacy(self):
        return self.data["privacy"]

    @property
    def audit_file(self):
        return os.path.expanduser(self.data.get("audit_file") or os.path.join(self.state_dir, "audit.jsonl"))

    @property
    def entities_file(self):
        return os.path.join(self.conf_dir, "entities.json")

    def validate(self):
        d = self.data
        if not d["backends"]:
            raise ValueError("config: no backends")
        if "local" not in d["tiers"] or not d["tiers"]["local"]:
            raise ValueError("config: tiers.local must list at least one local backend (the last resort)")
        for tier, cands in d["tiers"].items():
            for c in cands:
                if ":" not in c or c.split(":", 1)[0] not in d["backends"]:
                    raise ValueError("config: tier %r references unknown backend in %r" % (tier, c))
                backend, model = c.split(":", 1)
                if self.is_local(backend) and cloud_model(model):
                    raise ValueError("config: %s runs in the Ollama cloud; put it in a backend with \"local\": false" % c)
        for name, b in d["backends"].items():
            url = b.get("url") or (d.get("ollama_url") or "http://127.0.0.1:11434" if b.get("kind") == "ollama" else "")
            if self.is_local(name) and not own_address(url) and not b.get("own_machine"):
                raise ValueError("config: backend %s counts as local but its address is outside your network; "
                                 "set \"local\": false, or \"own_machine\": true if it really is yours" % name)
        for what, url in (("embeddings.url", (d.get("embeddings") or {}).get("url")), ("ollama_url", d.get("ollama_url")), ("privacy.ollama_url", d["privacy"].get("ollama_url"))):
            if url and not own_address(url):
                raise ValueError("config: %s sees texts in full and must be an address in your own network" % what)
        lb = d["tiers"]["local"][0].split(":", 1)[0]
        if not self.is_local(lb):
            raise ValueError("config: tiers.local[0] (%s) is not a local backend" % lb)
        for name, b in d["backends"].items():
            b.setdefault("classes", ["public"] if not self.is_local(name) else list(DATA_CLASSES))
            for c in b["classes"]:
                if c not in DATA_CLASSES:
                    raise ValueError("config: backend %s: unknown data class %r" % (name, c))
            if not self.is_local(name) and "secret" in b["classes"]:
                raise ValueError("config: backend %s is not local and may not accept class secret" % name)
        self.warnings = []
        for tier, cands in d["tiers"].items():
            for c in cands:
                backend, model = c.split(":", 1)
                b = d["backends"][backend]
                if not self.is_local(backend) and b.get("classes") == ["public"]:
                    self.warnings.append("tier %s: %s accepts only class public (add \"classes\" to the backend if personal data may go there)" % (tier, backend))
                if not self.is_local(backend) and b.get("daily_cost") and not ((b.get("prices") or {}).get(model) or b.get("price_in") or b.get("price_out")):
                    raise ValueError("config: backend %s has daily_cost but no price for %s (price_in/price_out or prices[model])" % (backend, model))
        for name, c in d["clients"].items():
            for k in ("class", "min_class", "default_class"):
                if c.get(k) is not None and c[k] not in DATA_CLASSES:
                    raise ValueError("config: client %s: unknown %s %r" % (name, k, c[k]))
            for t in list(c.get("tiers") or []) + [c.get("default_tier") or "auto"]:
                if t != "auto" and t not in d["tiers"] and ":" not in t:
                    raise ValueError("config: client %s: unknown tier %r" % (name, t))
            if c.get("key_env") and not self.env.get(c["key_env"]):
                raise ValueError("config: client %s: key_env %s is not set" % (name, c["key_env"]))

    def is_local(self, backend):
        b = self.backends.get(backend) or {}
        return bool(b.get("local", b.get("kind") == "ollama"))

    def client_key(self, name):
        c = self.data["clients"][name]
        return c.get("key") or self.env.get(c.get("key_env", ""))

    def keyed_clients(self):
        return [n for n in self.data["clients"] if self.client_key(n)]

    def proxy_client(self, name):
        """-> client dict for a keyless (proxy-trusted) client name, or None."""
        c = self.data["clients"].get(name)
        return c if c is not None and not self.client_key(name) else None

    def client_by_key(self, key):
        """-> (name, client dict) for a bearer key, or (None, None)."""
        for name in self.data["clients"]:
            if key and hmac.compare_digest(str(self.client_key(name) or "").encode(), key.encode()):
                return name, self.data["clients"][name]
        return None, None
