"""Streamed answers: text is passed on as it comes, except a tail that may be an unfinished token or a <think> block."""

HOLD = 48         # no bracketed token is longer than this
DASHES = "-\u2010\u2011\u2012\u2013\u2014\u2212"


def _part(c):
    return c.isalnum() or c == "_" or c in DASHES


class TextRestorer:
    def __init__(self, fix):
        self.fix, self.buf, self.inside = fix, "", False      # inside: in the middle of a long run without spaces

    def _safe(self):
        """Up to where the text cannot be a part of a token: before an open bracket, before the last unfinished word."""
        b, i, low = self.buf, len(self.buf), max(0, len(self.buf) - 2 * HOLD)
        while i > low and _part(b[i - 1]):
            i -= 1
        if i == low and low:                 # longer than any token: base64, minified code
            self.inside = True
            return len(b)
        br = b.rfind("[", max(0, len(b) - HOLD))
        return min(i, br) if br >= 0 and "]" not in b[br:] and "\n" not in b[br:] else i

    def feed(self, text):
        out = ""
        if self.inside:                      # no token starts in the middle of a word: pass on as it is
            n = next((k for k, c in enumerate(text) if not _part(c)), len(text))
            out, text = text[:n], text[n:]
            if not text:
                return out
            self.inside = False
        self.buf += text
        cut = self._safe()
        ready, self.buf = self.buf[:cut], self.buf[cut:]
        return out + (self.fix(ready) if ready else "")

    def flush(self):
        ready, self.buf = self.buf, ""
        return self.fix(ready) if ready else ""


class ThinkFilter:
    """Drops a leading <think>...</think> block, as the plain answer does."""

    def __init__(self):
        self.buf, self.state = "", "start"

    def feed(self, text):
        if self.state == "text":
            return text
        self.buf += text
        if self.state == "start":
            head = self.buf.lstrip()
            if head.startswith("<think>"):
                self.state = "think"
            elif "<think>".startswith(head):
                return ""
            else:
                self.state, out, self.buf = "text", self.buf, ""
                return out
        if "</think>" in self.buf:
            self.state, out, self.buf = "text", self.buf.split("</think>", 1)[1].lstrip(), ""
            return out
        return ""

    def flush(self):
        out, self.buf = (self.buf if self.state == "start" else ""), ""
        return out


class ToolCallJoiner:
    """Tool-call fragments are collected and restored whole: arguments are JSON and can only be repaired as JSON."""

    def __init__(self):
        self.calls, self.last = {}, None

    def feed(self, deltas):
        for d in deltas or []:
            i = d.get("index")
            if i is None:                       # some providers send no index: a new id is a new call
                same = self.last is not None and (not d.get("id") or d["id"] == self.calls[self.last].get("id"))
                i = self.last if same else len(self.calls)
            c = self.calls.setdefault(i, {"id": None, "type": "function", "function": {"name": "", "arguments": ""}})
            self.last = i
            f = d.get("function") or {}
            c["function"]["name"] += f.get("name") or ""
            c["function"]["arguments"] += f.get("arguments") or ""
            c.update({k: v for k, v in d.items() if k not in ("index", "function") and v})

    def done(self):
        return [dict(self.calls[i], index=n) for n, i in enumerate(sorted(self.calls))]
