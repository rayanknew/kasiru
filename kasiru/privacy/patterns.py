"""Layer 1: identifiers found by pattern and confirmed by a validator.

Regular expressions only propose; the checksum / library decides: card numbers by Luhn, IBAN by its check digits,
phone numbers by ``phonenumbers`` for the configured regions, Bitcoin addresses by ``python-stdnum``,
BIP39 seed phrases by the wordlist. Everything in this module is stateless.
"""
import re

try:
    import phonenumbers
except Exception:  # noqa: BLE001
    phonenumbers = None
try:
    from stdnum import bitcoin as _bitcoin
except Exception:  # noqa: BLE001
    _bitcoin = None
try:
    from mnemonic import Mnemonic as _Mn
    _BIP39 = set(_Mn("english").wordlist)
except Exception:  # noqa: BLE001
    _BIP39 = None

GAP = r"[ \u00a0\u202f\t-]{0,2}"      # copied from a bank page: no-break and double spaces
PATTERNS = [
    ("email", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}")),
    ("tg", re.compile(r"(?:https?://)?t\.me/[A-Za-z0-9_+/-]+")),
    ("url", re.compile(r"https?://\S{0,1000}?(?:token|key|auth|session|password|pwd|secret)=\S*", re.I)),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}(?:[A-Z0-9]{11,30}|(?:[ \u00a0\u202f][A-Z0-9]{4}){2,7}(?:[ \u00a0\u202f][A-Z0-9]{1,4})?)\b")),
    ("card", re.compile(r"(?<!\d)(?<!\d-)(?<!\d\.)(?:(?:\d{4}" + GAP + r"){3}\d{4}(?:" + GAP + r"\d{1,3})?|3[47]\d{2}" + GAP + r"\d{6}" + GAP + r"\d{5}|[3-6]\d{12,18})(?!\d)")),
    # access tokens of any kind never leave the machine
    ("key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.{0,20000}?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("key", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{20,}|gsk_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,}"
                       r"|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|\d{8,10}:[A-Za-z0-9_-]{35}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})", re.I)),
    # "password: ..." - only the value (group v) is replaced, so JSON around it stays JSON
    ("key", re.compile(r"(?:api[_-]?key|token|secret|password|passwd|pwd|пароль|ключ)[\"']?(?:\s{0,20}[:=]\s{0,20}|\s{1,5}[-\u2013\u2014]\s{1,5})"
                       r"(?:\"(?P<v>[^\"\n]{6,})\"|'(?P<w>[^'\n]{6,})'|(?P<x>(?![\[\"'])[^\s\"',;}\]]{8,}))", re.I)),
    # crypto wallets: EVM, Bitcoin, Tron, TON, Monero, Litecoin, Dogecoin, XRP, Cardano, Cosmos, Solana / Polkadot
    ("crypto", re.compile(r"(?<![A-Za-z0-9/])(?:0x[a-fA-F0-9]{40}|bc1[a-z0-9]{25,62}|ltc1[a-z0-9]{25,62}|addr1[a-z0-9]{50,}|cosmos1[a-z0-9]{38}"
                          r"|(?:EQ|UQ|kQ|0Q)[A-Za-z0-9_-]{46}|-?\d:[a-f0-9]{64}|[48][1-9A-HJ-NP-Za-km-z]{94}"
                          r"|[13][a-km-zA-HJ-NP-Z1-9]{25,34}|[LM][a-km-zA-HJ-NP-Z1-9]{26,33}|D[5-9A-HJ-NP-U][1-9A-HJ-NP-Za-km-z]{32}|r[1-9A-HJ-NP-Za-km-z]{24,34}"
                          r"|T[A-Za-z1-9]{33}|[1-9A-HJ-NP-Za-km-z]{32,48})(?![A-Za-z0-9/])")),
    ("hex", re.compile(r"\b[a-fA-F0-9]{40,128}\b")),   # private keys, transaction hashes, session tokens
    ("code", re.compile(r"(?:ЄДРПОУ|ЕДРПОУ|ЕГРПОУ|ИНН|ІПН|ОГРН|РНОКПП|EDRPOU|VAT|EIN|SSN)\s*:?\s*[\d-]{8,12}", re.I)),
    ("ip", re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.]\d)")),
    ("doc", re.compile(r"(?:паспорт\w*|passport|посвідчення|удостоверение|ID[- ]?card)[^\n\d]{0,20}(?:[A-ZА-ЯІЇЄ]{1,2}\s?)?\d[\d ]{4,10}\d", re.I)),
    ("vin", re.compile(r"\b(?=[A-Z0-9]*\d{4}\b)(?=\d*[A-Z])[A-HJ-NPR-Z0-9]{17}\b")),
    ("plate", re.compile(r"\b[АВЕІКМНОРСТХABEIKMHOPCTX]{2} ?\d{4} ?[АВЕІКМНОРСТХABEIKMHOPCTX]{2}\b")),
    ("user", re.compile(r"(?<![\w/.])@(?!(?:type|context|graph|value|language|container|media|import|param|params|return|returns|override|property|dataclass|staticmethod|classmethod)\b)[A-Za-z][A-Za-z0-9_]{3,}")),
    # postal addresses: street type (ru/uk/en/tr) + name + house number (+ building, flat / office); cities are left alone
    ("address", re.compile(r"(?<!\w)(?:ул\.?|улица|вул\.?|вулиця|просп\.?|проспект|пр-т|пер\.?|переулок|пров\.?|провулок|бул\.?|бульвар|наб\.?|набережная|шоссе|шосе|пл\.|площадь|майдан"
                           r"|street|st\.|avenue|ave\.|road|rd\.|lane|blvd\.?|sokak|sk\.|caddesi|cad\.|mahallesi|mah\.)"
                           r"\s+[^\n,;:]{2,40}?,?\s*(?:д\.|дом|буд\.|будинок|house|no\.?|№)?\s*\d{1,4}[а-яa-z]?(?:\s*(?:/|корп\.?|к\.|стр\.)\s*\d{1,3})?"
                           r"(?:\s*,?\s*(?:кв\.|квартира|офис|оф\.|apt\.?|office|daire|d\.)\s*\d{1,4})?", re.I)),
    ("address", re.compile(r"(?<![\w\d])[A-ZÇĞİÖŞÜ][\w'’.-]{1,30}(?:\s+[A-ZÇĞİÖŞÜ][\w'’.-]{1,30}){0,2}\s+(?:Caddesi|Cad\.|Sokak|Sokağı|Sk\.|Mahallesi|Mah\.|Bulvarı|Street|St\.|Avenue|Ave\.|Road|Rd\.|Lane)"
                           r"\s*,?\s*(?:No\.?:?|№)?\s*\d{1,4}[A-Za-z]?(?:\s*(?:/|Daire|D\.|Kat|Apt\.?|apt\.?|Office)\s*\d{1,3})?")),
]

ALWAYS = ("key", "card", "seed")
"""Secrets hidden in every data class, public included, and never written to the token table."""


def luhn(raw):
    d = [int(c) for c in raw if c.isdigit()][::-1]
    return len(d) >= 13 and (sum(d[::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


def iban_ok(raw):
    """ISO 13616 checksum only: libraries also test national bank codes and turn down accounts that are genuine."""
    s = re.sub(r"\s", "", raw)
    return 15 <= len(s) <= 34 and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


def substitute(text, make, kinds=None):
    """Replace every validated identifier by ``make(kind, value)``."""
    def one(kind):
        def f(m):
            g = next((k for k in ("v", "w", "x") if m.groupdict().get(k)), 0)
            a, b = m.start(g) - m.start(), m.end(g) - m.start()
            if kind in ("iban", "card") and not valid(kind, m.group(0)):      # the last groups may be something else: "... 7034 BIC", "... 1111 12"
                for cut in [c.start() for c in re.finditer(r"[\s-]+", m.group(0))][::-1]:
                    if cut >= 13 and valid(kind, m.group(0)[:cut]):
                        return make(kind, m.group(0)[:cut]) + m.group(0)[cut:]
                return m.group(0)
            if not valid(kind, m.group(g), labelled=m.group(0)[:a] if g else ""):
                return m.group(0)
            return m.group(0)[:a] + make(kind, m.group(g)) + m.group(0)[b:]
        return f
    for a, b in reversed(find_seeds(text)):
        text = text[:a] + make("seed", text[a:b]) + text[b:]
    for kind, rx in PATTERNS:
        if kinds is None or kind in kinds:
            text = rx.sub(one(kind), text)
    return text


def present(text, regions, kinds=None):
    """Kinds of identifiers readable in a text: the check of what is about to be sent."""
    found = []
    substitute(text, lambda kind, value: found.append(kind) or "", kinds)
    if kinds is None:
        phones = find_phones(text, regions)
        found += ["phone"] * (len(phones) if phones is not None else sum(looks_like_phone(m) for m in PHONE.findall(text)))
    return found


MISSING = [n for n, m in (("phonenumbers", phonenumbers), ("python-stdnum", _bitcoin), ("mnemonic", _BIP39)) if not m]
"""Optional validators that are not installed; reported at startup, in ``kasiru check`` and in the audit record."""

SEED_RUN = re.compile(r"\b(?:[a-z]{3,8}[ ,]+){11,23}[a-z]{3,8}\b")
PHONE = re.compile(r"(?<![\d\w])\+?\d[\d\s()-]{8,40}\d(?![\d\w])")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}(?:\s*[-–/]\s*\d{4}-\d{2}-\d{2})?$")
DATE_PREFIX = re.compile(r"\d{4}-\d{2}-\d{2}")


def find_seeds(text):
    """BIP39 seed phrases: 12-24 consecutive wordlist words -> [(start, end)]."""
    if not _BIP39:
        return []
    out = []
    for m in SEED_RUN.finditer(text):
        words = re.findall(r"[a-z]+", m.group(0))
        if len(words) in (12, 15, 18, 21, 24) and all(w in _BIP39 for w in words):
            out.append((m.start(), m.end()))
    return out


def looks_like_phone(s):
    """Fallback when ``phonenumbers`` is missing: ten or more digits, not a date, not a plain digit run."""
    s = s.strip()
    if DATE_PREFIX.match(s):
        return False
    return s.startswith("+") or (not DATE.match(s) and sum(c.isdigit() for c in s) >= 10 and not re.fullmatch(r"[\d\s]+", s))


def find_phones(text, regions):
    """Phone numbers via ``phonenumbers`` (international and local for *regions*) -> [((start, end), raw)]; None if unavailable."""
    if not phonenumbers:
        return None
    found = {}
    for region in regions:
        try:
            for m in phonenumbers.PhoneNumberMatcher(text, region, leniency=phonenumbers.Leniency.VALID):
                raw = m.raw_string.strip()
                if not DATE.match(raw) and not DATE_PREFIX.match(raw):
                    found[(m.start, m.end)] = m.raw_string
        except Exception:  # noqa: BLE001
            continue
    return sorted(found.items())


PASSWORD = re.compile(r"passw|pwd|пароль", re.I)
UI_PHRASE = re.compile(r"введите|введіть|забыли|забули|подтверд|підтверд|неверн|невірн|пароль|минимум|мінімум|enter|your|forgot|must|should|required|invalid|confirm|password|at least", re.I)


def looks_secret(raw, label):
    """The value of "password: ..." or "token = ...": a secret, or a word, a phrase, a piece of program code?"""
    v = raw.strip(".,!?«»()[] ")
    if re.match(r"\[[^\W\d_]+-\d+\]", raw):
        return False                                     # our own token
    if re.fullmatch(r"(?:[^\W\d]\w*\.)+[^\W\d]\w*\(.*|[^\W\d]\w*\(\)?", raw) or re.fullmatch(r"(?:[^\W\d]+\.)+[^\W\d]+", raw):
        return False                                     # a call or an attribute in code
    if re.search(r"[\d!@#$%^&*+=/\\~|<>?()]", raw.rstrip(".,!? ")) or re.fullmatch(r"[A-Za-z]{20,}", v):
        return True
    if not PASSWORD.search(label):
        return False
    if " " in v:
        return not UI_PHRASE.search(v)
    if re.fullmatch(r"[^\W\d_]{8,}", v):
        return not UI_PHRASE.search(v) and v not in ("Optional", "SecretStr", "undefined")
    return "_" in v and not re.fullmatch(r"[a-z]+(?:_[a-z]+)+|[A-Z]+(?:_[A-Z]+)+", v)


def valid(kind, raw, labelled=""):
    """Validators: card by Luhn, IBAN by checksum, crypto by shape / checksum, hex needs both digits and letters,
    'password: ...' only when the value looks like a real secret."""
    try:
        if kind == "card":
            return raw[0] != "0" and luhn(raw)          # no card starts with 0; an all-zero UUID does
        if kind == "iban":
            return iban_ok(raw)
        if kind == "crypto":
            if re.fullmatch(r"[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,62}", raw):
                return _bitcoin.is_valid(raw) if _bitcoin else True
            if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,48}", raw):   # bare base58: require digits and both cases
                return bool(re.search(r"\d", raw) and re.search(r"[a-z]", raw) and re.search(r"[A-Z]", raw))
            return True
        if kind == "hex":
            return bool(re.search(r"\d", raw) and re.search(r"[a-fA-F]", raw))
        if labelled:
            return looks_secret(raw, labelled)
    except Exception:  # noqa: BLE001
        return True   # a validator that crashes must not leave the value in clear text: tokenise on doubt
    return True
