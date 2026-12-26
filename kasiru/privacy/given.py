"""People by their given name: a known first name next to another capitalised word is a person, whatever a statistical
detector thinks of the surname. Russian first names come from the morphology dictionary (every case form), Ukrainian ones
from the list of stems below, because the Ukrainian dictionary has no name tags. Milliseconds, no models."""
import re
from functools import lru_cache

from . import lemma as L

UK_STEMS = """Адам Андрі Анатолі Антон Аркаді Арсен Артем Артур Богдан Борис Вадим Валентин Валері Василь Віктор Віталі Владислав Володимир Всеволод В'ячеслав
Гліб Григорі Данил Денис Дмитр Едуард Євген Захар Зенові Іван Ігор Ілл Йосип Кирил Костянтин Леонід Любомир Лук Макар Максим Марк Мар'ян Матві Микит Микол Мирослав Михайл
Назар Олег Олександр Олексі Олес Омелян Орест Остап Павл Петр Пилип Платон Роман Ростислав Руслан Святослав Семен Сергі Соломі Станіслав Степан Тарас Тимоф Тимур Устим
Федор Федір Юрі Юхим Яків Яков Ярослав Ян Аліс Алл Анастасі Ангелін Анн Ганн Валентин Валері Вір Вікторі Галин Дарин Дар' Діан Євгені Єв Єлизавет Жанн Злат Зо Златослав
Інн Ірин Катерин Кир Ксені Ларис Леся Лес Лесі Лілі Любов Людмил Мар'ян Мар'я Марі Марин Маргарит Мілан Мирослав Надії Надія Наталі Натал Ніна Нін Окса Оксан Олен Олександр Ольг
Іванн Богдан Віталін Василин Мелані Орис Одар Мотр Ніка Ніки Ніку Поліна Полін Раїс Роксолан Світлан Снєжан Софі Стефані Тамар Тетян Уля Уляна Уляни Уляну Уляні Христин Юлі Яна Яни Яну Яні Ярин""".split()
UK_RX = re.compile(r"(?:%s)(?:|а|я|у|ю|і|ї|и|е|є|о|ь|й|ом|ем|єм|ою|ею|єю|ові|еві|єві|ка|ку|кові|ла|лу|лові|лом|лом|ія|ії|ію|ією)" % "|".join(sorted(set(UK_STEMS), key=len, reverse=True)))
WORD = r"[А-ЯЁІЇЄҐ][а-яёіїєґ]+(?:['’][а-яіїєґ]+)?(?:-[А-ЯЁІЇЄҐ][а-яёіїєґ'’]+)?"
RUN = re.compile(r"(?<![\w-])" + WORD + r"(?:[ \u00a0]+" + WORD + r"){1,3}(?![\w-])")


@lru_cache(50000)
def _parses(word, lang="ru"):
    m = L._analyzer(lang)
    try:
        return [p for p in m.parse(word) if p.is_known] if m else []
    except Exception:  # noqa: BLE001 - an odd word is simply unknown
        return []


@lru_cache(50000)
def is_given(word):
    return bool(UK_RX.fullmatch(word.replace("’", "'"))) or any("Name" in str(p.tag) for p in _parses(word))


@lru_cache(50000)
def _ordinary(word):
    """Known, and never as a part of a name: «Передай», «Вчера», «Учора»."""
    ru, uk = _parses(word), _parses(word, "uk")
    if any(t in str(p.tag) for p in ru for t in L.NAME_TAGS):
        return False
    return bool(ru) or any(p.tag.POS in L.BAD_POS for p in uk)


ENDING = re.compile(r"(?:ові|еві|єві|ого|его|ому|ему|ими|ыми|ією|ьою|ою|ею|єю|ой|ей|ій|ая|яя|ую|юю|ый|ий|ия|ии|ию|ія|ії|ію|ым|им|ом|ем|ём|єм|а|я|у|ю|ы|и|і|ї|е|є|о|ь|й)$")
# Ukrainian given names shared by men and women: from these stems alone the gender is not visible
UK_BOTH = re.compile(r"(?:Олександр|Богдан|Валентин|Валері|Євгені?|Віталі|Владислав|Станіслав|Ярослав|Мирослав|Святослав|Ростислав|Роман|Русл?ан|Іван|Василь?|Антон|Мар'ян|Златослав|Юлі|Анатолі|Ян|Адам|Кир|Зенові)")


def bare(word):
    """A word without its case ending: enough to tell one surname from another, never merges Марія and Марина."""
    w = word.lower().replace("ё", "е").replace("’", "'")
    if w.endswith("о") and not re.search(r"(?:[еє]нк|[йч]к)о$|[гм]о$", w):
        return w                                         # Франко is not Франк
    cut = ENDING.sub("", w)
    return cut if len(cut) >= 3 else w


def _readings(word):
    """A given name -> {(lemma, gender)}; one form may belong to two people: «Александру» is he or she."""
    if L.UK.search(word) or not any("Name" in str(p.tag) for p in _parses(word)):
        w = word.replace("’", "'")
        if re.search(r"(?:ові|еві|єві|ом|ем|єм|[бвгґджзклмнпрстфхцчшщйьо])$", w):
            return {(bare(w), "masc")}
        if re.search(r"(?:ою|ею|єю|ій|и)$", w) or not UK_BOTH.match(w):
            return {(bare(w), "")}
        return {(bare(w), "masc"), (bare(w), "femn")}
    ps = [p for p in _parses(word) if "Name" in str(p.tag)]
    common = [p for p in ps if p.normal_form not in RARE] or ps
    return {(p.normal_form.replace("ё", "е"), str(p.tag.gender or "")) for p in common}


RARE = {"марин", "полин", "валентий", "анатолия", "ирин", "карин", "кристин", "светлан", "павла", "глеба", "кирилла", "максима"}      # dictionary names nobody bears: they only make a common one look doubtful


@lru_cache(50000)
def _shared(stem):
    """Do a man's and a woman's name grow from this stem (Александр / Александра)? Only then the gender matters."""
    if UK_BOTH.fullmatch(stem.capitalize()):
        return True
    has = lambda ends, g: any("Name" in str(p.tag) and p.tag.gender == g and p.normal_form == stem + e and p.normal_form not in RARE for e in ends for p in _parses(stem + e))  # noqa: E731
    return has(("", "й", "ий"), "masc") and has(("а", "я", "ия"), "femn")


def _nominative(word):
    """The readings of a dictionary entry, which is a base form by definition."""
    r = {(p.normal_form.replace("ё", "е"), str(p.tag.gender or "")) for p in _parses(word)
         if "Name" in str(p.tag) and p.normal_form.replace("ё", "е") == word.lower().replace("ё", "е")}
    if r:
        return r
    r = _readings(word)
    if len(r) > 1:                                       # Ukrainian: a vowel at the end of a base form is a woman
        r = {x for x in r if x[1] == ("femn" if word[-1] in "ая" else "masc")} or r
    return r


def _given_of(words):
    """The given name among the words. Петров, Иванов, Романов are also plurals of given names: a word that can be a
    surname gives way to one that cannot («Петров Иван»)."""
    names = [w for w in words if is_given(w)]
    return min(names, key=lambda w: any("Surn" in str(p.tag) for p in _parses(w)) or bool(re.search(r"[оеє]в$", w)), default=None)


@lru_cache(50000)
def person_key(name, entry=False):
    """-> (key, certain). Equal keys = the same person up to case endings. Not certain = the words fit two people."""
    words = name.split()
    given = _given_of(words)
    as_is = lambda ws: frozenset(w.lower().replace("ё", "е") for w in ws)  # noqa: E731
    if given is None:
        return (("", as_is(words)), True)
    r = _nominative(given) if entry else _readings(given)
    rest = [w for w in words if w is not given]
    # Саша, Женя, Валя: he or she shows only in the surname, so the surname is compared as written
    either = not L.UK.search(given) and any(g not in ("masc", "femn") for _l, g in r) and bool(_parses(given))
    rest = as_is(rest) if either else frozenset(bare(w) for w in rest)
    # one key for both languages: the stem, and the gender only where the stem does not tell it
    keys = sorted({bare(lemma) + "/" + (gender if _shared(bare(lemma)) else "") for lemma, gender in r})
    return ((keys[0], rest), len(keys) == 1)


@lru_cache(20000)
def _base(words):
    """Base form for the dictionary, by the gender of the given name; words that cannot be judged stay as written."""
    if any(L.UK.search(w) for w in words):
        return " ".join(words)
    m = L._analyzer("ru")
    given = _given_of([w for w in words if any("Name" in str(p.tag) for p in _parses(w))])
    if not m or given is None:
        return " ".join(words)
    ps = [p for p in _parses(given) if "Name" in str(p.tag)]
    first = next((p for p in ps if p.normal_form.replace("ё", "е") == given.lower().replace("ё", "е")), ps[0])
    out = []
    for w in words:
        fit = [p for p in m.parse(w) if any(t in str(p.tag) for t in L.NAME_TAGS) and (p.tag.gender == first.tag.gender or "Fixd" in str(p.tag))]
        fit = [first] if w is given else sorted(fit, key=lambda p: "Name" in str(p.tag))      # a surname first, a given name last
        form = fit[0].inflect({"nomn", "sing"}) if fit else None
        same = not form or "-" in w or form.word.replace("ё", "е") == w.lower().replace("ё", "е")      # Петр stays Петр
        out.append(w if same else form.word.capitalize())
    return " ".join(out)


def find(text):
    """-> [(base form, words as written)]"""
    out = []
    for m in RUN.finditer(text):
        words = m.group(0).split()
        before = text[max(0, m.start() - 20):m.start()].rstrip(" \u00a0«\"'(—-")
        if (not before or before[-1] in ".!?…:;\n") and not is_given(words[0]) and _ordinary(words[0]):
            words = words[1:]
        if len(words) >= 2 and any(is_given(w) for w in words):
            out.append((_base(tuple(words)), " ".join(words)))
    return list(dict.fromkeys(out))


# ---------- a surname alone ----------
_UK_CASE = r"(?:|а|у|ові|ом|і|и|ів|ам|ами)"
SURNAME = re.compile(
    r"(?:\w+(?:ов|ев|ёв|єв|їв|ин|ын|ін|їн)(?:|а|у|ым|им|ой|е|ы|ых|ыми|ою|ій|і|ові|ом)"
    r"|\w+(?:енк|єнк|ейк|ійк)(?:о|а|у|ом|ові|е|ы|и)"
    r"|\w+(?:чук|щук|нюк|тюк|сюк|дюк|люк|рук|вук|ш?ак|няк|ьяк|’як|'як)" + _UK_CASE +
    r"|\w+(?:[сц]ь?к)(?:ий|ій|ая|а|ого|ому|им|ім|ой|ою|ую|у|ие|і|их)"
    r"|\w+(?:дзе|швили|швілі|ян|янц|оглы|огли|заде)(?:|а|у|ом|ові|е)"
    r"|\w+[иі]шин(?:|а|у|ым|им|ой|ою|і))", re.I)
# surnames that are also ordinary words: people only when capitalised in the middle of a sentence
TRADES = re.compile(r"(?:Мельник|Мірошник|Мирошник|Кушнір|Кушнир|Бондар|Гончар|Коваль|Ковал|Козак|Козаченк|Кравц|Кравець|Кравец|Швец|Швець|Шевц|Ткач|Мороз|Ворон|Лебед|Лебідь|Гриц|Сорок|Чорн|Черн|Швидк|Коломієц|Коломиєц"
                    r"|Коломієць|Олійник|Олейник|Рибак|Рыбак|Романюк|Поліщук|Полищук|Гайдук|Гайдамак|Кучер|Кравчук|Мазур|Бойко|Бойк|Лисиц|Литвин|Заєць|Заяц|Зайц|Орлик|Паламар|Пономар|Скляр|Столяр|Шинкар|Дяк|Попович|Стельмах)"
                    r"(?:|а|я|у|ю|ом|ем|ой|ові|еві|єві|і|ь|о|ого|ому)")
ENKO = re.compile(r"\w+[еє]нк(?:о|а|у|ом|ові|ою|и)", re.I)
LONE = re.compile(r"(?<![\w\-/.@#])[А-ЯЁІЇЄҐ][а-яёіїєґ'’]{3,}(?:-[А-ЯЁІЇЄҐ][а-яёіїєґ'’]+)?(?![\w\-])")


@lru_cache(50000)
def _surname(word, first):
    """first: the word opens a sentence, so its capital says nothing."""
    if "-" in word:
        return any(_surname(w, first) for w in word.split("-") if len(w) > 3)
    ru, uk = _parses(word), _parses(word, "uk")
    tags = [str(p.tag) for p in ru]
    place = lambda t: "Geox" in t or "Orgn" in t or "Trad" in t  # noqa: E731
    named = any("Surn" in t for t in tags)
    if any(place(t) for t in tags) and (place(tags[0]) or not named):
        return False                                     # Киев, Львов; but Кольцова is a person first
    plain = any(not place(t) and not any(n in t for n in L.NAME_TAGS) for t in tags) or (bool(uk) and not named and not any("Sgtm" in str(p.tag) for p in uk))
    if named and (not first or not plain):
        return True
    if ENKO.fullmatch(word) and (not tags + uk or any("masc,anim" in t or "anim,masc" in t or "Sgtm" in t for t in tags + [str(p.tag) for p in uk])):
        return True                                      # Ukrainian dictionaries list Шевченко as an ordinary noun
    if not first and TRADES.fullmatch(word):
        return True
    return not plain and not any("Name" in t for t in tags) and bool(SURNAME.fullmatch(word))


def surnames(text):
    """-> [(start, end, word)]: words that can hardly be anything but a surname, though no given name stands near."""
    out = []
    for m in LONE.finditer(text):
        before = text[max(0, m.start() - 20):m.start()].rstrip(" \u00a0«\"'(—–-*•")
        if _surname(m.group(0), not before or before[-1] in ".!?…:;\n\0|>"):
            out.append((m.start(), m.end(), m.group(0)))
    return out
