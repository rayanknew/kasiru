"""Automatic tier: size and complexity by cheap rules (well under a millisecond, no model calls).

The reason for the choice goes to the audit line and the answer. A tier named by the caller is never changed.
"""
import re

HARD = re.compile(r"\b(?:проанализируй|проаналізуй|сравни|порівняй|докажи|доведи|обоснуй|обґрунтуй|спроектируй|спроєктуй|стратеги\w*|архитектур\w*|архітектур\w*"
                  r"|рефактор\w*|противоречи\w*|пошагово|покроково|analy[sz]e|compare|prove|design|refactor|architecture|strategy|trade-?offs?|step by step|debug)\b", re.I)
EASY = re.compile(r"\b(?:переведи|переклади|классифицируй|класифікуй|исправь опечатки|выдели|витягни|извлеки|одним словом|кратко|коротко"
                  r"|translate|classify|extract|summari[sz]e|fix typos|one word|yes or no)\b", re.I)
CODE = re.compile(r"```|\b(?:def|class|function|import|SELECT|Traceback)\b")
OPEN, CLOSE = "<system-reminder>", "</system-reminder>"


def _without_noise(text):
    """Linear: a regex with .*? is quadratic when many blocks are opened and never closed."""
    out, i = [], 0
    while True:
        a = text.find(OPEN, i)
        b = text.find(CLOSE, a) if a >= 0 else -1
        if b < 0:
            return "".join(out) + text[i:]
        out.append(text[i:a])
        i = b + len(CLOSE)


def choose(messages, tokens, conf, tiers):
    """-> (tier, reason)."""
    conf = conf or {}
    names = dict({"simple": "cheap", "normal": "good", "hard": "best", "long": "long"}, **(conf.get("map") or {}))
    if tokens > int(conf.get("long_tokens", 24000)):
        kind, why = "long", "long text"
    else:
        user = [m for m in messages if isinstance(m, dict) and m.get("role") == "user"]
        c = user[-1].get("content") if user else ""
        text = c if isinstance(c, str) else " ".join(p.get("text", "") for p in c or [] if isinstance(p, dict) and isinstance(p.get("text"), str))
        text = _without_noise(text)
        ask = text if len(text) < 1600 else text[:800] + " " + text[-800:]       # the instruction is at the start or the end
        hard = len(set(x.lower() for x in HARD.findall(ask))) * 2 + bool(CODE.search(ask)) + (ask.count("?") >= 3)
        if hard >= 2:
            kind, why = "hard", "complex task"
        elif EASY.search(ask) or (len(text) < 160 and not hard):
            kind, why = "simple", "simple task"
        else:
            kind, why = "normal", "ordinary task"
    tier = names[kind]
    if tier not in tiers:
        tier, why = ("good" if "good" in tiers else "local"), why + ", tier %s is not configured" % tier
    return tier, why
