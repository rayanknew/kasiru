"""The privacy layer: what may leave the machine and in which form.

Data classes: ``secret`` - local models only; ``personal`` - to the cloud after reversible pseudonymisation;
``public`` - as is (only the secret markup is cut out).

Pseudonymisation is reversible and persistent: token <-> value lives in ``<state>/tokens.json``; one entity is one
token in every request, so a cloud model still sees who talks to whom, and the answer is restored verbatim.

Layers:
 1. patterns + validators      e-mail, phones, cards, IBAN, crypto wallets, access keys, seed phrases, addresses, ...
 2. the owner's dictionary     ``<conf>/entities.json``: persons, orgs, terms, ignore, pending, auto - matched by lemma
 3. local entity detector      Natasha (ru) + spaCy (uk) on CPU, or a local LLM; new names join the dictionary
 4. secret markup              lines with ``[secret]`` and ``<secret>...</secret>`` blocks never go to an external API

After the answer: ``unscrub()`` restores the values; before sending: ``leak_check()`` confirms nothing active is left in
clear text. Every filter is symmetric: what the substitution cannot find, the leak check does not count as a leak.
"""
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

from . import given as _given
from . import lemma as _lemma_mod
from . import patterns as P
from .store import load as _load, locked as _locked, save as _save

try:
    from . import ner_ru
    try:
        from . import ner_uk
    except Exception:  # noqa: BLE001
        ner_uk = None
except Exception:  # noqa: BLE001
    ner_ru = None
    ner_uk = None

_lock = threading.RLock()
_direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))      # the detector sees the full text: no proxy
SECRET_BLOCK = re.compile(r"<secret>.*?(?:</secret>|\Z)", re.S | re.I)      # an unclosed tag hides everything after it
LEGAL = re.compile(r"\b(ТОВ|ООО|ФОП|ФЛП|ПП|АТ|ЗАТ|ПрАТ|LLC|Ltd|Inc|GmbH|S\.?A\.?|LLP|OÜ|s\.r\.o\.)\b", re.I)
ORG_LEGAL_RX = re.compile(r"\b(ТОВ|ООО|ФОП|ФЛП|ПП|АТ|ЗАТ|ПрАТ|ТзОВ|ЧП|ИП|LLC|Ltd|Inc|GmbH)\s*(?:[«\"]([^»\"\n]{2,40})[»\"]|((?:[A-ZА-ЯЁІЇЄҐ][\w&.'-]+)(?:\s+[A-ZА-ЯЁІЇЄҐ][\w&.'-]+){0,2}))")
PERSON_FIO_RX = re.compile(r"\b([А-ЯЁІЇЄҐ][а-яёіїєґ']{2,}\s+[А-ЯЁІЇЄҐ][а-яёіїєґ']+(?:ович|евич|ьович|йович|овна|евна|ївна|івна|ична|инична)\s+[А-ЯЁІЇЄҐ][а-яёіїєґ'-]{2,})\b")
TOKEN_LIKE = re.compile(r"^\[?[^\W\d_]+[-\s]?\d*\]?$", re.U)
INVISIBLE = re.compile("[\u200b\u2060\ufeff\u00ad]")
GENERIC = {"mom", "dad", "brother", "sister", "wife", "husband", "son", "daughter", "friend", "colleague", "director", "client",
           "mail", "bank", "company", "office", "shop", "school", "clinic", "market", "site", "phone",
           "мама", "папа", "брат", "сестра", "жена", "муж", "сын", "дочь", "автор", "пацаны", "друг", "коллега", "директор", "клиент",
           "почта", "банк", "компания", "фирма", "отдел", "офис", "магазин", "школа", "клиника", "рынок", "сайт", "телефон",
           "бог", "аллах", "коран", "библия", "инвест", "крипто", "таргет", "альфа", "скорпион", "акулы", "винда", "линукс"}


def fold(s):
    return s.lower().replace("ё", "е")


def stem(word):
    """Crude stem for word-form search without morphology: Виталий -> Витали."""
    w = word.strip()
    if len(w) <= 4 or not re.search(r"[А-Яа-яЁё]", w):
        return w
    return w[: max(4, len(w) - 2)]


def _morph_bad(x, kind="persons"):
    """Any Cyrillic word of a detector hit is known to the morphology as a non-name (verb form, participle, common noun)."""
    return any(_lemma_mod.word_bad(w, kind) for w in re.findall(r"[А-ЯЁа-яё][А-ЯЁа-яё\-]+", x))


def strong(name, kind):
    """A confident hit: a person = first and last name (2+ capitalised words); an org = legal form or 2+ words."""
    if re.search(r"[,;/()\[\]{}|]", name):
        return False
    words = [w for w in re.split(r"[\s]+", name.strip()) if w]
    caps = [w for w in words if w[:1].isupper()]
    if kind == "persons":
        return len(words) >= 2 and len(caps) >= 2 and all(len(w) > 1 for w in words)
    return bool(LEGAL.search(name)) or (len(words) >= 2 and len(caps) >= 1)


def rule_entities(text):
    """Deterministic rules, no models: LLC "Name", ООО Name, First Patronymic Last."""
    orgs = [(m.group(1) + " " + (m.group(2) or m.group(3))).strip() for m in ORG_LEGAL_RX.finditer(text)]
    persons = [m.group(1) for m in PERSON_FIO_RX.finditer(text)]
    return {"persons": list(dict.fromkeys(persons)), "orgs": list(dict.fromkeys(orgs))}


def _prekey(term):
    return fold(stem(term.split()[0])) if term.split() else ""


def _esc(w):
    """ё and е are interchangeable in dictionary regexes."""
    return re.sub(r"[еёЕЁ]", lambda m: "[её]" if m.group(0).islower() else "[ЕЁ]", re.escape(w))


def _rx_word(p, morph_known):
    """One word of a term: known to the morphology -> exact form (inflections are found by lemma in find_terms);
    unknown (surnames, Latin) -> stem without the last letter plus up to three letters of ending."""
    if morph_known(p) or len(p) <= 4:
        return _esc(p)
    return _esc(p[:-1]) + r"[а-яёА-ЯЁa-zA-Z]{0,3}"


BOUNDARY_L, BOUNDARY_R = r"(?<![\w-])", r"(?![\w-])"   # one boundary for the substitution AND the leak check (symmetry)


def term_regex(term, morph_known=lambda w: False):
    parts = [_rx_word(p, morph_known) for p in term.split()]
    return re.compile(BOUNDARY_L + r"[\s«»\"']+".join(parts) + BOUNDARY_R, re.I)


BINARY = re.compile(r"data:[^,\s]{0,100};base64,|[A-Za-z0-9+/]{3000}")        # a picture or a file inside a string
SIGNATURES = ("thought_signature", "signature", "encrypted_content")


class Privacy:
    """One instance per process. ``conf_dir`` holds entities.json, ``state_dir`` holds tokens.json and ner_cache.json."""

    def __init__(self, conf_dir, state_dir, options=None, log=print):
        self.log = log
        self.entities_path = os.path.join(conf_dir, "entities.json")
        self.tokens_path = os.path.join(state_dir, "tokens.json")
        self.cache_path = os.path.join(state_dir, "ner_cache.json")
        self.tokens = _load(self.tokens_path, {"map": {}, "counters": {}}, required=True)
        self.ner_cache = _load(self.cache_path, {})
        self.configure(options)

    def configure(self, options=None):
        """Apply options and re-read the dictionary. Everything is prepared first and switched at the end: if anything
        is wrong (bad option, a typo in entities.json) it raises and the previous settings keep protecting."""
        o = dict(options or {})
        regions = tuple(o.get("phone_regions") or ("US", "GB", "DE", "UA", "RU", "TR"))
        if P.phonenumbers is not None:
            bad = [r for r in regions if r not in P.phonenumbers.SUPPORTED_REGIONS]
            if bad:
                raise RuntimeError("privacy.phone_regions: unknown region(s) %s" % ", ".join(bad))
        ner, ner_model = o.get("ner", "auto"), o.get("ner_model")
        asked = ner
        if ner == "auto":
            ner = "natasha" if (ner_ru and ner_ru.available()) else ("ollama" if ner_model else "off")
        elif ner == "natasha" and not (ner_ru and ner_ru.available()):
            raise RuntimeError("privacy.ner=natasha but natasha is not importable (pip install 'kasiru[ru]')")
        elif ner == "ollama" and not ner_model:
            raise RuntimeError("privacy.ner=ollama needs privacy.ner_model")
        elif ner not in ("natasha", "ollama", "off"):
            raise RuntimeError("privacy.ner must be auto | natasha | ollama | off, not %r" % ner)
        uk = bool(ner == "natasha" and ner_uk is not None and ner_uk.available())
        uk_broken = bool(ner == "natasha" and not uk and ner_uk is not None and ner_uk.installed())
        # what is missing: detector, optional validators, morphology - printed once and carried in every audit line
        morph = _lemma_mod.status()
        degraded = list(P.MISSING) + ["pymorphy2-%s" % l for l, ok in morph.items() if not ok and (l == "ru" or uk)]
        blind = asked == "auto" and ner == "off"      # nobody chose to work without a detector: it is broken
        if blind:
            degraded.append("name detector")
        if uk_broken:
            degraded.append("ukrainian detector (installed but does not load)")
        with _lock:
            entities = self._read_entities()
            self.ollama_url = o.get("ollama_url") or "http://127.0.0.1:11434"
            self.ner_model, self.ner_backend, self.ner_uk, self.uk_broken, self.blind = ner_model, ner, uk, uk_broken, blind
            self.ner_label = ner + ("+uk" if uk else "")
            self.protect_all = bool(o.get("protect_all", True))
            self.labels = dict(o.get("token_labels") or {})
            self.phone_regions = regions
            self.generic = GENERIC | {w.lower() for w in (o.get("generic_words") or [])}
            self.secret_line = re.compile("|".join(re.escape(m) for m in (o.get("secret_markers") or ["[secret]"])), re.I)
            self.degraded = degraded
            self._install(entities)
        if degraded:
            self.log("privacy: degraded - missing %s" % ", ".join(degraded))

    # ---------- dictionary ----------
    def _morph_known(self, w):
        try:
            a = _lemma_mod.analyze(w)
            return a["lang"] in ("ru", "uk") and a["known"] and ner_ru is not None and ner_ru.available()
        except Exception:  # noqa: BLE001
            return False

    def _read_entities(self):
        """The dictionary from disk. A file that does not parse is an error, never an empty dictionary."""
        path = self.entities_path
        if not os.path.exists(path) and os.path.exists(path + ".bak"):
            self.log("entities.json is missing: using its backup copy")
            path += ".bak"
        try:
            with open(path, encoding="utf-8") as f:
                e = json.load(f)
        except FileNotFoundError:
            e = {}
        except ValueError as x:
            raise RuntimeError("entities.json does not parse (line %s): fix it, the previous dictionary stays active" % getattr(x, "lineno", "?")) from None
        if not isinstance(e, dict):
            raise RuntimeError("entities.json must be an object")
        pend = dict(e.get("pending") or {})
        return {"persons": list(dict.fromkeys(e.get("persons", []))), "orgs": list(dict.fromkeys(e.get("orgs", []))),
                "terms": dict(e.get("terms", {})), "pending": {k: list(pend.get(k) or []) for k in ("persons", "orgs")},
                "ignore": list(e.get("ignore", [])), "auto": list(e.get("auto", []))}

    def _compile(self, ent):
        """-> (regex rows, shared surnames). A surname that belongs to several people is an entity of its own:
        nobody can tell which of them is meant, so it must come back exactly as a surname."""
        rx = lambda t: term_regex(t, self._morph_known)  # noqa: E731
        surnames = {}
        for t in ent["persons"]:
            if len(t.split()) >= 2 and len(t.split()[-1]) >= 5:
                surnames.setdefault(fold(t.split()[-1]), []).append(t)
        shared = {k for k, v in surnames.items() if len(v) > 1}
        rows = []
        for t in ent["persons"]:
            if len(t) < 3:
                continue
            rows.append((t, "person", rx(t), _prekey(t)))
            last = t.split()[-1]
            if fold(last) in surnames and len(t.split()) >= 2:            # the surname alone is the same person
                rows.append((last if fold(last) in shared else t, "person", rx(last), _prekey(last)))
        for t in ent["orgs"]:
            if len(t) < 3:
                continue
            rows.append((t, "org", rx(t), _prekey(t)))
            bare = LEGAL.sub("", t).strip(" «»\"")
            if bare and bare != t and len(bare) >= 4:              # the name without its legal form
                rows.append((t, "org", rx(bare), _prekey(bare)))
        rows += [(t, "term", rx(t), _prekey(t)) for t in ent["terms"] if len(t) >= 3]
        rows.sort(key=lambda x: -len(x[0]))              # longest first: "Иван Петров" before "Иван"
        return rows, shared

    def _install(self, ent):
        """Switch to a new dictionary in one step: requests in flight see the old one or the new one, never a half."""
        rows, shared = self._compile(ent)
        self._people = {_given.person_key(t, True)[0]: t for t in reversed(ent["persons"]) if len(t.split()) >= 2}
        self._snap = (ent, rows, shared)
        self.entities = ent

    def reload_entities(self):
        with _lock:
            self._install(self._read_entities())

    def _learn(self, found):
        """Add detector hits [(kind, name, active)]. The file is re-read first, so the owner's edits are never overwritten."""
        with _lock, _locked(self.entities_path):
            ent = self._read_entities()
            for kind, name, active in found:
                if any(fold(name) == fold(x) for x in ent["ignore"] + ent[kind] + ent["pending"][kind]):
                    continue
                if active:
                    ent[kind].append(name)
                    ent["auto"].append(name)
                else:
                    ent["pending"][kind].append(name)
            _save(self.entities_path, ent)
            self._install(ent)

    # ---------- tokens ----------
    def _token(self, kind, canonical, value=None):
        with _lock:
            for tok, rec in self.tokens["map"].items():
                if rec["kind"] == kind and fold(rec["canonical"]) == fold(canonical):
                    return tok
            n = self.tokens["counters"].get(kind, 0) + 1
            self.tokens["counters"][kind] = n
            tok = "[%s-%d]" % (self.labels.get(kind, kind), n)
            self.tokens["map"][tok] = {"kind": kind, "canonical": canonical, "value": value or canonical, "created": time.strftime("%F")}
            try:
                _save(self.tokens_path, self.tokens)
            except Exception:
                del self.tokens["map"][tok]          # what is not on disk must not be used: it could not be restored later
                raise
            return tok

    def _issue(self, issued, kind, canonical, value=None):
        """A token for this request. ``issued`` (token -> value) is the only thing an answer may be restored from.
        Keys, cards and seed phrases live in ``issued`` only: they are never written to disk."""
        if kind in P.ALWAYS:
            for tok, v in issued.items():
                if v == canonical and tok.startswith("[%s-" % self.labels.get(kind, kind)):
                    return tok
            n = 1 + sum(1 for t in issued if t.startswith("[%s-" % self.labels.get(kind, kind)))
            tok = "[%s-%d]" % (self.labels.get(kind, kind), n)
        else:
            tok = self._token(kind, canonical, value)
        issued[tok] = value or canonical
        return tok

    def _token_items(self):
        with _lock:
            return list(self.tokens["map"].items())

    # ---------- layer 3: detector ----------
    def ner(self, text, chunk=30000):
        if self.ner_backend == "off":
            return {"persons": [], "orgs": []}
        if self.uk_broken and ner_uk.is_ukrainian(text):
            return {"persons": [], "orgs": [], "error": "ukrainian detector does not load"}
        if self.ner_backend == "natasha":
            h = hashlib.sha256(text.encode()).hexdigest()[:24]
            if h in self.ner_cache:
                return self.ner_cache[h]
            r = ner_ru.detect(text)
            if r is None:                                   # the library failed at call time: an error, not "nothing found"
                return {"persons": [], "orgs": [], "error": "natasha detector unavailable"}
            if ner_uk is not None and self.ner_uk:
                ru = ner_uk.detect(text)
                if ru is None:
                    return {"persons": [], "orgs": [], "error": "ukrainian detector unavailable"}
                locs = {x.lower() for x in ru.get("locs", [])}
                for k in ("persons", "orgs"):
                    r[k] = [x for x in dict.fromkeys(list(r.get(k, [])) + list(ru.get(k, []))) if x.lower() not in locs]
                r["locs"] = sorted(locs)
            places = {x.lower() for x in r.get("locs") or []}
            spans = [s for s in list(r.get("spans") or []) + list(((ru if ner_uk is not None and self.ner_uk else None) or {}).get("spans") or [])
                     if s[1].lower() not in places and s[2].lower() not in places]
            r = {k: [x for x in r.get(k, []) if self._plausible(x, k)] for k in ("persons", "orgs")}
            r["spans"] = spans
            self._cache_put(h, r)
            return r
        found = {"persons": [], "orgs": []}
        error = None
        for i in range(0, len(text), chunk):
            part = text[i:i + chunk]
            h = hashlib.sha256(part.encode()).hexdigest()[:24]
            if h in self.ner_cache:
                r = self.ner_cache[h]
            else:
                r = self._ner_call(part)
                if r.get("error"):
                    error = r["error"]                      # never cached: the next request retries the detector
                else:
                    self._cache_put(h, r)
            for k in found:
                found[k] += [x for x in r.get(k, []) if isinstance(x, str) and 2 < len(x) < 60]
        out = {k: list(dict.fromkeys(v)) for k, v in found.items()}
        if error:
            out["error"] = error
        return out

    _CACHE_MAX = 20000

    def _cache_put(self, h, r):
        if len(self.ner_cache) >= self._CACHE_MAX:         # bounded: drop the oldest half instead of growing forever
            for k in list(self.ner_cache)[: self._CACHE_MAX // 2]:
                self.ner_cache.pop(k, None)
        with _lock:
            self.ner_cache[h] = r
            snapshot = dict(self.ner_cache)
        _save(self.cache_path, snapshot)

    def _stem_known(self, x):
        if len(x.split()) >= 2 and _given.person_key(x)[0] in self._people:
            return True
        st = {_given.bare(w) for w in x.split()}
        for lst in (self.entities["persons"], self.entities["orgs"], self.entities["ignore"], self.entities["pending"]["persons"], self.entities["pending"]["orgs"]):
            for y in lst:
                ys = {_given.bare(w) for w in y.split()}
                if (ys == st and not (lst is self.entities["persons"] and any(_given.is_given(w) for w in x.split()))) or (len(st) == 1 and len(ys) > 1 and st <= ys):
                    return True
        return False

    def _plausible(self, x, kind):
        """Junk filter for detector hits: tokens, too short, lower-case, numbers, generic words, already known."""
        if not x.strip() or len(x) < 4 or len(x) > 60 or x.lower() in {w.lower() for w in self.entities["ignore"]}:
            return False
        if TOKEN_LIKE.match(x.strip()) and re.search(r"\d", x) or x.lower().strip("[]") in self.generic or x.lower().split()[0] in self.generic:
            return False
        if re.search(r"[,;()\[\]{}|]", x):
            return False
        if self._stem_known(x):
            return False
        if not re.search(r"[А-ЯЁA-ZІЇЄҐ]", x):
            return False
        if re.fullmatch(r"[\d\W_]+", x) or x.lstrip().startswith("#"):
            return False
        if _morph_bad(x, kind):
            return False
        return True

    def _ner_call(self, part):
        prompt = ("Find mentions in the text below that identify specific private individuals.\n"
                  "persons - names, surnames, patronymics, nicknames (each in base form as it appears in the text).\n"
                  "orgs - only small companies and organisations the author personally deals with: counterparties, own firms, clients, "
                  "contractors, schools, clinics. Do NOT include well-known brands, services, software and platforms, "
                  "product brands, cities, countries, currencies, generic words.\n"
                  "At most 25 entries per list. Answer strictly as JSON {\"persons\": [\"...\"], \"orgs\": [\"...\"]} without explanations.\n\nTEXT:\n" + part)
        body = {"model": self.ner_model, "prompt": prompt, "stream": False, "format": "json", "think": False,
                "options": {"temperature": 0, "num_predict": 3000, "num_ctx": 32768 if len(part) // 2 + 4000 > 16384 else 16384}}
        try:
            try:
                req = urllib.request.Request(self.ollama_url + "/api/generate", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
                r = json.load(_direct.open(req, timeout=600))
            except urllib.error.HTTPError as e:
                if e.code != 501:
                    raise
                body.pop("format", None)
                req = urllib.request.Request(self.ollama_url + "/api/generate", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
                r = json.load(_direct.open(req, timeout=600))
            raw = r.get("response") or "{}"
            m = re.search(r"\{.*\}", raw, re.S)
            raw = m.group(0) if m else raw
            try:
                out = json.loads(raw)
            except ValueError:
                out = {}
                for key in ("persons", "orgs"):
                    m = re.search(r'"%s"\s*:\s*\[(.*?)(?:\]|$)' % key, raw, re.S)
                    out[key] = re.findall(r'"([^"\n]{3,60})"', m.group(1)) if m else []
            return {k: [x for x in (str(v).strip() for v in out.get(k, []) if v) if self._plausible(x, k)][:25] for k in ("persons", "orgs")}
        except Exception as e:  # noqa: BLE001  - the detector must never fail the request; the audit records the error
            self.log("ner error: %s" % e)
            return {"persons": [], "orgs": [], "error": str(e)}

    # ---------- main pass ----------
    def scrub(self, text, data_class="personal", use_ner=True, secret_markers=True, issued=None, learn=True):
        """-> (text for the cloud, report). ``public``: only the secret markup and access secrets are hidden.
        secret_markers=False: do not extract marker lines (system prompts, where the marker is an instruction, not data);
        <secret> blocks are cut in every role. learn=False: new names are hidden but not written to the dictionary."""
        issued = {} if issued is None else issued
        rep = {"class": data_class, "replaced": {}, "secret_lines": 0, "secret_blocks": 0, "ner_new": 0, "ner_error": None, "issued": issued}
        blocks = SECRET_BLOCK.findall(text)
        rep["secret_blocks"] = len(blocks)
        if blocks:
            text = SECRET_BLOCK.sub("[redacted]", text)
        kept = [l for l in text.split("\n") if self.secret_line.search(l)] if secret_markers else []
        rep["secret_lines"] = len(kept)
        if kept:
            text = "\n".join(l for l in text.split("\n") if not self.secret_line.search(l))
        rep["secret"] = kept + blocks

        def make(kind, canonical, value=None):
            rep["replaced"][kind] = rep["replaced"].get(kind, 0) + 1
            return self._issue(issued, kind, canonical, value)

        if data_class == "public":
            return P.substitute(text, make, P.ALWAYS), rep
        # layer 1
        text = INVISIBLE.sub("", text)                       # a zero-width character inside a name hides it from every layer
        text = P.substitute(text, make)
        phones = P.find_phones(text, self.phone_regions)
        if phones is None:
            text = P.PHONE.sub(lambda m: make("phone", m.group(0)) if P.looks_like_phone(m.group(0)) else m.group(0), text)
        else:
            for (a_, b_), raw in reversed(phones):
                text = text[:a_] + make("phone", raw) + text[b_:]
        # layer 3 feeds the dictionary, then layer 2 runs in one pass
        extra = []
        if use_ner and self.ner_backend != "off":
            found, rep["ner_error"] = self._new_names(text)
            if found:
                rep["ner_new"] = len(found)
                if learn:
                    try:
                        self._learn(found)
                    except (OSError, RuntimeError):
                        rep["ner_error"] = "the dictionary cannot be updated"
                else:
                    extra = [(n, "person" if k == "persons" else "org") for k, n, active in found if active]
            text = self._hide_spans(text, make, extra)
        elif use_ner and self.blind:
            rep["ner_error"] = "name detector is missing"
        text, error = self._dictionary(text, make, extra)
        if error:
            rep["ner_error"] = (rep.get("ner_error") or "") + " " + error
        if use_ner and self.ner_backend != "off":            # a surname nobody else recognised; not learnt, only hidden
            for a_, b_, word in reversed(self._lone(text)):
                text = text[:a_] + make("person", word) + text[b_:]
        return text, rep

    def _lone(self, text):
        ignore = {_given.bare(x) for x in self._snap[0]["ignore"]} | {_given.bare(x) for k in ("persons", "orgs") for x in self._snap[0]["pending"][k]}
        return [h for h in _given.surnames(text) if _given.bare(h[2]) not in ignore and h[2].lower() not in self.generic]

    def _dictionary(self, text, make, extra=()):
        """Layer 2: the owner's dictionary over a text -> (text, error)."""
        ent, rows, shared = self._snap                       # one consistent dictionary for the whole pass
        extra, error = list(extra), None
        # layer 2: by lemma (morphology), then by stem regex (Latin, quotes, no morphology)
        if self.ner_backend == "natasha" and ner_ru is not None:
            canon, terms = {}, []
            for t in ent["persons"]:
                terms.append((t, "person"))
                canon[t] = t
            for t in ent["persons"]:
                last = t.split()[-1]
                if len(t.split()) >= 2 and len(last) >= 5:
                    terms.append((last, "person"))
                    canon.setdefault(last, last if fold(last) in shared else t)
            for t in ent["orgs"]:
                terms.append((t, "org"))
                canon[t] = t
                if LEGAL.search(t):
                    bare = LEGAL.sub("", t).strip(" «»\"")
                    terms.append((bare, "org"))
                    canon.setdefault(bare, t)
            terms += [(t, "term") for t in ent["terms"]] + extra
            hits = ner_ru.find_terms(text, [(t, k) for t, k in terms if len(t) >= 3])
            if hits is None:
                error = "lemma matcher unavailable"
                hits = []
            for a_, b_, term, kind in reversed(hits):
                text = text[:a_] + make(kind, canon.get(term, term)) + text[b_:]
        low = fold(text)
        for term, kind, rx, key in [(t, k, term_regex(t), _prekey(t)) for t, k in extra] + rows:
            if key and key not in low:        # substring pre-filter: of ~1400 regexes only a few run
                continue
            text = rx.sub(lambda m, k=kind, t=term: make(k, t), text)   # a token is created only on a match
        return text, error

    def _entry(self, kind, name, extra=()):
        """The dictionary entry a detector hit stands for (the same words up to their endings), or None."""
        if kind == "persons":
            key = _given.person_key(name)[0]
            return self._people.get(key) or next((n for n, k in extra if k == "person" and _given.person_key(n, True)[0] == key), None)
        want = {_given.bare(w) for w in name.split()}
        for x in list(self._snap[0][kind]) + [n for n, k in extra if k == kind[:-1]]:
            if fold(x) == fold(name) or {_given.bare(w) for w in x.split()} == want:
                return x
        return None

    def _spans(self, text, r=None):
        """[(list, base form, words as written)] from the detector and from the given-name rule."""
        return list(dict.fromkeys([tuple(x) for x in (r or self.ner(text)).get("spans") or []] + [("persons", n, raw) for n, raw in _given.find(text)]))

    def _hide_spans(self, text, make, extra):
        """Hide what the detector pointed at, by the words as written: its base form of a rare name can be wrong,
        and then neither the lemma search nor the regex would find the name it came from."""
        ignore = {fold(x) for x in self._snap[0]["ignore"]}
        for kind, name, raw in sorted(self._spans(text), key=lambda s: -len(s[2])):
            if fold(raw) in ignore or fold(name) in ignore or len(raw.split()) < 2:
                continue                                    # single words belong to the dictionary layer
            if kind == "persons" and not _given.person_key(raw)[1]:
                entry = raw                                 # he or she? the words as written are always a true answer
            else:
                entry = self._entry(kind, raw, extra) or self._entry(kind, name, extra)
            if not entry and kind == "persons" and (any(_given.is_given(w) for w in raw.split()) or strong(raw, kind) and not _morph_bad(raw)):
                entry = raw                                 # nobody we know for certain: still a person
            if entry:
                text = re.sub(BOUNDARY_L + r"[\s«»\"']+".join(_esc(w) for w in raw.split()) + BOUNDARY_R, lambda m: make(kind[:-1], entry), text)
        return text

    def _new_names(self, text):
        """Names the dictionary does not know yet -> ([(list, name, active)], error)."""
        r, rr = self.ner(text), rule_entities(text)
        locs, ent, out, seen = set(r.get("locs") or []), self.entities, [], set()
        known = {fold(x) for lst in (ent["persons"], ent["orgs"], ent["ignore"], ent["pending"]["persons"], ent["pending"]["orgs"]) for x in lst}
        ours = [raw for _n, raw in _given.find(text)]          # the given-name rule keeps the gender, a detector may lose it
        theirs = {n for k, n, raw in r.get("spans") or [] if k == "persons" and any(raw in x for x in ours)}
        for k in ("persons", "orgs"):
            for name in dict.fromkeys([x for x in r.get(k, []) if k == "orgs" or x not in theirs] + [x for x in rr[k] if self._plausible(x, k) and x.lower() not in locs]):
                if fold(name) in known or fold(name) in seen or self._stem_known(name):
                    continue
                seen.add(fold(name))
                out.append((k, name, bool(strong(name, k) or self.protect_all)))
        for name, raw in _given.find(text):
            if not (fold(name) in seen or fold(raw) in {fold(x) for x in ent["ignore"]} or fold(name) in {fold(x) for x in ent["ignore"]}
                    or _given.person_key(name, True)[0] in self._people):
                seen.add(fold(name))
                out.append(("persons", name, True))
        return out, r.get("error")

    def second_look(self, text):
        """The second barrier: names still readable in a text that was already cleaned. -> (count, error)"""
        if self.ner_backend == "off":
            return 0, None
        r, ent = self.ner(re.sub(r"\[[^\W\d_]+-\d+\]", " , ", text)), self._snap[0]
        allowed = {fold(x) for x in ent["ignore"] + ent["pending"]["persons"] + ent["pending"]["orgs"]}
        left = {fold(n) for k in ("persons", "orgs") for n in r.get(k, []) if strong(n, k) or self.protect_all}
        for kind, name, raw in self._spans(re.sub(r"\[[^\W\d_]+-\d+\]", " , ", text), r):          # also names the dictionary knows but did not find in this form
            if self._entry(kind, name) or self._entry(kind, raw) or self._stem_known(raw):
                left.add(fold(raw))
        return len(left - allowed), r.get("error")

    MESSAGE_FIELDS = ("role", "content", "name", "tool_calls", "tool_call_id")

    def scrub_messages(self, messages, data_class, use_ner, issued=None):
        """Scrub an OpenAI-style message list. Returns (messages, report, secret_parts). Only known fields survive, and
        ``report["opaque"]`` lists what could not be read (images, files, audio): such a request must stay local."""
        issued = {} if issued is None else issued
        agg = {"replaced": {}, "secret_lines": 0, "ner_new": 0, "ner_error": None, "opaque": [], "issued": issued}
        secret_parts, out = [], []

        def one(text, role):
            if "\\u" in text and text.lstrip()[:1] in ("{", "["):      # json.dumps with escapes: names are invisible in it
                try:
                    text = json.dumps(json.loads(text), ensure_ascii=False)
                except ValueError:
                    pass
            clean, rep = self.scrub(text, data_class, use_ner=use_ner, secret_markers=role not in ("system", "developer"), issued=issued)
            for k, v in rep["replaced"].items():
                agg["replaced"][k] = agg["replaced"].get(k, 0) + v
            agg["secret_lines"] += rep["secret_lines"] + rep["secret_blocks"]
            agg["ner_new"] += rep.get("ner_new", 0)
            if rep.get("ner_error"):
                agg["ner_error"] = rep["ner_error"][:120]
            secret_parts.extend(rep["secret"])
            return clean

        for m in messages:
            role, c = m.get("role"), m.get("content")
            if data_class != "public":
                m = {k: v for k, v in m.items() if k in self.MESSAGE_FIELDS and v is not None}
            else:
                m = dict(m)
            if isinstance(m.get("name"), str) and m["name"]:
                m["name"] = one(m["name"], role)
            if isinstance(c, str):
                m["content"] = one(c, role)
            elif isinstance(c, list):
                parts = []
                for p in c:
                    if isinstance(p, dict) and isinstance(p.get("text"), str) and p.get("type", "text") == "text":
                        parts.append(dict(p, text=one(p["text"], role)) if data_class == "public" else {"type": "text", "text": one(p["text"], role)})
                    else:
                        agg["opaque"].append(str(p.get("type") if isinstance(p, dict) else type(p).__name__)[:20])
                        parts.append(p)
                m["content"] = parts
            elif c is not None:
                agg["opaque"].append(type(c).__name__)
            if m.get("tool_calls"):
                tcs = []
                for tc in m["tool_calls"]:
                    f = dict(tc.get("function") or {})
                    if isinstance(f.get("arguments"), str):
                        f["arguments"] = self._scrub_arguments(f["arguments"], lambda t: one(t, role), data_class, issued, agg)
                    elif f.get("arguments") is not None:
                        agg["opaque"].append("arguments")
                    tcs.append(dict(tc, function=f))
                m["tool_calls"] = tcs
            out.append(m)
        return out, agg, secret_parts

    def _scrub_arguments(self, raw, one, data_class, issued, agg):
        """Tool arguments: first as text (labels, numbers and keys are visible there), then every string inside."""
        try:
            json.loads(raw)
        except ValueError:
            return one(raw)

        def make(kind, value):
            agg["replaced"][kind] = agg["replaced"].get(kind, 0) + 1
            return self._issue(issued, kind, value)
        text = P.substitute(raw, make, P.ALWAYS if data_class == "public" else None)
        try:
            json.loads(text)
        except ValueError:                                  # a number was replaced and the JSON broke: do not send it
            agg["opaque"].append("arguments")
            return raw
        return self._in_json(text, one)

    def scrub_body(self, body, data_class, use_ner, issued, fields):
        """The whole outgoing request -> (body, report, secret_parts). Personal: only ``fields`` leave. Everything that is
        free text is cleaned; a second pass runs when the first one learnt a new name, so that a surname in an early
        message is hidden even if the full name came later. What stays structural is judged by ``readable``."""
        personal, saved, first_new = data_class != "public", dict(issued), 0
        for attempt in range(3):
            issued.clear()
            issued.update(saved)
            msgs, rep, secret_parts = self.scrub_messages(body.get("messages") or [], data_class, use_ner, issued)
            if personal:
                out = {k: v for k, v in body.items() if k in fields}
                for k in ("tools", "tool_choice", "response_format"):
                    if k in out:
                        out[k] = self.scrub_schema(out[k], issued, use_ner=use_ner, rep=rep)
            else:
                hide = lambda t: SECRET_BLOCK.sub("[redacted]", P.substitute(t, lambda k, v: self._issue(issued, k, v), P.ALWAYS))  # noqa: E731
                out = self.walk({k: v for k, v in body.items() if k not in ("messages", "model")}, hide)
                msgs = self.walk(msgs, hide)
            first_new += rep["ner_new"]
            if not rep["ner_new"] or rep["ner_error"]:
                break
        rep["ner_new"] = first_new
        out["messages"] = msgs
        return out, rep, secret_parts

    def readable(self, body, data_class, use_ner, issued):
        """The last barrier, on exactly what is about to be sent, keys and numbers included -> reason or None."""
        text = self.all_text({k: v for k, v in body.items() if k != "model"}, pictures=data_class != "public")
        if data_class == "public":
            return "an access key or a card is readable" if P.present(text, self.phone_regions, P.ALWAYS) else None
        if BINARY.search(text):
            return "content that cannot be checked"
        if P.present(text, self.phone_regions):
            return "an identifier is readable"
        known = []
        _t, error = self._dictionary(text, lambda kind, value: known.append(kind) or " ")
        if known or error:
            return "a known name is readable" if known else error
        if self.leaks(text, issued):
            return "leak"
        if use_ner:
            left, error = self.second_look(text)
            if error:
                return "detector failed"
            if left or self.ner_backend != "off" and self._lone(text):
                return "a name is readable"
        return None

    @classmethod
    def walk(cls, obj, fn, keys=False):
        """Apply fn to every string value (and to the keys, if asked) of a JSON-like structure."""
        if isinstance(obj, str):
            return obj if obj[:5] == "data:" and ";base64," in obj[:200] else fn(obj)
        if isinstance(obj, list):
            return [cls.walk(x, fn, keys) for x in obj]
        if isinstance(obj, dict):
            return {fn(k) if keys else k: cls.walk(v, fn, keys) for k, v in obj.items()}
        return obj

    @classmethod
    def _in_json(cls, text, fn, keys=False):
        """fn over the strings inside a JSON text, so that quotes and line breaks in values never break the JSON."""
        try:
            obj = json.loads(text)
        except ValueError:
            return fn(text)
        if not isinstance(obj, (dict, list)):
            return fn(text)
        return json.dumps(cls.walk(obj, fn, keys), ensure_ascii=False)

    FREE_TEXT = ("description", "title", "enum", "const", "default", "examples", "example", "pattern", "$comment")

    def scrub_schema(self, obj, issued, free=False, use_ner=False, rep=None):
        """Tool definitions and answer schemas: free-text values are cleaned, structural words are left alone."""
        if isinstance(obj, str):
            if not free:
                return obj
            text, r = self.scrub(obj, "personal", use_ner=use_ner, secret_markers=False, issued=issued, learn=False)    # examples in a tool are not the owner's people
            if rep is not None:
                rep["ner_error"] = rep["ner_error"] or r["ner_error"]
            return text
        if isinstance(obj, list):
            return [self.scrub_schema(x, issued, free, use_ner, rep) for x in obj]
        if isinstance(obj, dict):
            return {k: self.scrub_schema(v, issued, free or k in self.FREE_TEXT, use_ner, rep) for k, v in obj.items()}
        return obj

    @classmethod
    def all_text(cls, obj, pictures=False):
        """Every string of an outgoing request, keys included: what the provider would really see."""
        out = []

        def go(o):
            if isinstance(o, str):
                if not pictures and o[:5] == "data:" and ";base64," in o[:200]:
                    return                                  # the picture itself: only a public request may carry one
                out.append(o)
                if "\\u" in o:
                    out.append(re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)).encode("utf-8", "replace").decode(), o))
                if o[:1] in "{[" and "\\" in o:        # JSON inside a string: also look at it unescaped
                    try:
                        go(json.loads(o))
                    except ValueError:
                        pass
            elif isinstance(o, list):
                for x in o:
                    go(x)
            elif isinstance(o, dict):
                for k, v in o.items():
                    out.append(str(k))
                    if k in SIGNATURES and isinstance(v, str) and re.fullmatch(r"[A-Za-z0-9+/_=-]{40,}", v):
                        continue                            # the provider's own opaque stamp, sent back to it
                    go(v)
            elif isinstance(o, (int, float)) and not isinstance(o, bool) and abs(o) > 10 ** 9:
                out.append("%d" % o)
        go(obj)
        return "\n\0\n".join(out)                          # a separator no pattern can match across

    DASHES = "-\u2010\u2011\u2012\u2013\u2014\u2212"   # cloud models rewrite the hyphen in [person-7] as a non-breaking hyphen or a dash

    @classmethod
    def _label_rx(cls, label):
        """A token label as a model may echo it: exact for Latin; for a Cyrillic label the stem plus up to three letters,
        because models decline it («организации-1072»). The number and the word boundaries keep it specific."""
        if re.search(r"[А-Яа-яЁё]", label) and len(label) > 4:
            return _esc(label[:-1]) + r"[а-яёА-ЯЁ]{0,3}"
        return re.escape(label)

    def _token_rx(self, label, num):
        """Matches [label-N], [ label – N ] in any case, and a bare label-N (brackets dropped by the model). Without
        brackets a dash is required: «key 1» in ordinary prose is not a token."""
        dashes = "".join("\\-" if c == "-" else c for c in self.DASHES)
        lab = self._label_rx(label)
        return re.compile(r"\[\s*" + lab + r"\s*[_\s" + dashes + r"]\s*" + num + r"\s*\]"
                          r"|(?<![\w\[" + dashes + r"])" + lab + "[" + dashes + "]" + num + r"(?![\w])", re.I)

    def unscrub(self, text, issued=None):
        """Put the values back. ``issued``: token -> value of this request; the gateway always passes it, so an answer can
        never pull out what the request did not contain. None = the whole table (library use on one's own files)."""
        items = list(issued.items()) if issued is not None else [(t, r["value"]) for t, r in self._token_items()]
        low = fold(text)
        for tok, value in sorted(items, key=lambda kv: -len(kv[0])):
            label, _, num = tok.strip("[]").rpartition("-")
            if not num or fold(label[:4]) not in low:
                continue
            text, n = self._token_rx(label, num).subn(lambda m, v=value: v, text)
            if n:
                low = fold(text)
        return text

    def unrestored(self, text):
        """Tokens left in an answer after unscrub: shapes the model produced that no token in the table could claim."""
        labels = set(self.labels.values()) | {"person", "org", "term", "email", "phone", "user", "code", "tg", "card", "iban", "crypto", "key", "hex", "seed", "url", "address", "ip", "doc", "vin", "plate"}
        dashes = "".join("\\-" if c == "-" else c for c in self.DASHES)
        rx = r"(?<![\w\[])(?:\[\s*)?(?:%s)\s*[_\s%s]\s*\d+(?!\d)(?:\s*\])?" % ("|".join(self._label_rx(l) for l in labels), dashes)
        return len(re.findall(rx, text, flags=re.I))

    def unscrub_message(self, message, issued=None):
        """Restore values in content (string or parts) and in tool-call arguments."""
        m, fix = dict(message), lambda t: self.unscrub(t, issued)
        c = m.get("content")
        if isinstance(c, str):
            m["content"] = fix(c)
        elif isinstance(c, list):
            m["content"] = [dict(p, text=fix(p["text"])) if isinstance(p, dict) and isinstance(p.get("text"), str) else p for p in c]
        if m.get("tool_calls"):
            tcs = []
            for tc in m["tool_calls"]:
                f = dict(tc.get("function") or {})
                if isinstance(f.get("arguments"), str):
                    f["arguments"] = self._in_json(f["arguments"], fix, keys=True)
                tcs.append(dict(tc, function=f))
            m["tool_calls"] = tcs
        return m

    def _active(self):
        ent, _rows, shared = self._snap
        return {fold(x) for x in ent["persons"] + ent["orgs"] + list(ent["terms"])} | shared

    @staticmethod
    def messages_text(messages):
        """The text a cloud backend would actually see, unescaped: contents, parts, names, tool-call arguments."""
        out = []
        for m in messages:
            c = m.get("content")
            if isinstance(c, str):
                out.append(c)
            elif isinstance(c, list):
                out += [p.get("text", "") for p in c if isinstance(p, dict)]
            if isinstance(m.get("name"), str):
                out.append(m["name"])
            for tc in m.get("tool_calls") or []:
                a = (tc.get("function") or {}).get("arguments")
                if isinstance(a, str):
                    out.append(a)
        return "\n".join(out)

    def leaks(self, cloud_text, issued=None):
        """Kinds of the values that had to be hidden (active entities, identifiers) but are readable in a text for the cloud.
        Kinds only: the values themselves must not travel to logs."""
        active, low, out = self._active(), fold(cloud_text), []
        rows = [(r["kind"], r["canonical"], r["value"]) for _t, r in self._token_items()]
        rows += [("secret", v, v) for t, v in (issued or {}).items() if t.strip("[]").rpartition("-")[0] in {self.labels.get(k, k) for k in P.ALWAYS}]
        for kind, canonical, v in rows:
            if len(v) < 5 or fold(v) not in low:
                continue
            if kind in ("person", "org", "term") and fold(canonical) not in active:
                continue   # a stale token (entity removed by the owner) is not a leak
            if re.search(BOUNDARY_L + re.escape(fold(v)) + BOUNDARY_R, low):
                out.append(kind)
        return out

    def leak_check(self, cloud_text):
        return len(self.leaks(cloud_text))

    def purge_tokens(self):
        """Drop tokens of entities that are no longer active (after a dictionary clean-up)."""
        active = self._active()
        before = len(self.tokens["map"])

        def stale(r):
            if r["kind"] in ("person", "org", "term"):
                return fold(r["canonical"]) not in active
            if r["kind"] == "phone" and P.DATE_PREFIX.match(r["value"].strip()):
                return True
            return False

        with _lock:
            self.tokens["map"] = {t: r for t, r in self.tokens["map"].items() if not stale(r)}
            _save(self.tokens_path, self.tokens)
        return before - len(self.tokens["map"])
