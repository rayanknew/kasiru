"""Two people must never become one: what comes back has to be the name that was sent. Needs the ``ru`` extra; with ``uk``
it also checks that the Ukrainian detector really loads.
  python3 tests/people_apart.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from kasiru.privacy import Privacy, given, ner_uk  # noqa: E402


def fresh():
    d = tempfile.mkdtemp(prefix="kasiru-people-")
    return Privacy(d, d, {"ner": "auto"}, log=lambda *a: None)


bad = 0


def check(ok, *what):
    global bad
    if not ok:
        bad += 1
        print("FAIL", *what)


if ner_uk.installed():
    p = fresh()
    check(p.ner_uk, "the Ukrainian model is installed but does not load:", p.degraded)
# (people in one request, one request after another) -> each is a different person
for a, b in (("Мария Козлова", "Марина Козлова"), ("Александр Петров", "Александра Петрова"), ("Валерий Мороз", "Валерия Мороз"), ("Олександр Вигадайко", "Олександра Вигадайко"),
             ("Богдан Ковальчук", "Богдана Ковальчук"), ("Марія Бондар", "Марина Бондар"), ("Юлия Орлова", "Юлиана Орлова"),
             ("Саша Лосев", "Саша Лосева"), ("Олег Франк", "Олег Франко"), ("Женя Морозов", "Женя Морозова")):
    p, i = fresh(), {}
    s = "%s просит 100, а %s просит 200." % (a, b)
    out, _ = p.scrub(s, issued=i)
    check(p.unscrub(out, i) == s and len(i) == 2, s, "=>", out, "=>", p.unscrub(out, i))
    p = fresh()
    for name in (a, b, a):
        s, i = "%s прислал счёт." % name, {}
        out, _ = p.scrub(s, issued=i)
        check(name not in out and p.unscrub(out, i) == s, "in turn:", s, "=>", out, "=>", p.unscrub(out, i))
# he or she cannot be told: the words come back exactly as written
p, i, s = fresh(), {}, "Александра Петрова должна Александру Петрову."
out, _ = p.scrub(s, issued=i)
check(p.unscrub(out, i) == s and "Петров" not in out, s, "=>", out, "=>", p.unscrub(out, i))
# surname first, as in contracts: the surname must not turn into a given name
for name in ("Петров Иван", "Петров Иван Сергеевич", "Иванов Петр", "Иванов Иван", "Романов Олег", "Степанов Николай Иванович", "Егоров Павел", "Павлов Егор"):
    for s in ("Договор подписал %s.", "%s не явился.", "Ответственный: %s"):
        p, i, s = fresh(), {}, s % name
        out, _ = p.scrub(s, issued=i)
        check(name.split()[0] not in out and p.unscrub(out, i) == s, s, "=>", out, "=>", p.unscrub(out, i), p.entities["persons"])
# one person in several cases is one token
for forms in (("Марина Кольцова", "Марину Кольцову", "Марине Кольцовой"), ("Сергей Лосев", "Сергея Лосева", "Сергею Лосеву"), ("Оксана Дзюба", "Оксану Дзюбу", "Оксані Дзюбі")):
    p, i = fresh(), {}
    out, _ = p.scrub("Это %s. Видел %s. Передай %s." % forms, issued=i)
    check(len(i) == 1, forms, "=>", out, i)
    check(given.person_key(forms[0], True)[0] == given.person_key(forms[1])[0], "key", forms)
print("people apart: %d failures" % bad)
sys.exit(1 if bad else 0)
