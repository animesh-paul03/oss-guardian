"""Check: has this already been reported, or already fixed?

Two kinds of earlier items are compared with a new report:
  queue      - reports the project received BEFORE this one (the
               maintainer's own inbox, public or not)
  advisories - CVEs the project had PUBLISHED before this report arrived

Similarity uses two signals, no AI:
  1. text similarity (TF-IDF cosine): rare shared words count more than
     common ones like "buffer" or "curl"
  2. shared project-specific names: the same internal function or file
     named in both, e.g. smb_send_open or lib/hsts.c

Result is only a pointer for the maintainer ("looks like #3591944"),
never a decision.
"""
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from guardian.extract import extract

_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{2,}")
_STOP = set("""the and for that this with from are was were has have had not but can its
into when then than which while where what who will would could should may might
also only very more most such each other some any all one two use used using via
our your their there here been being does did done make made about after before over
under between because like just them they his her she him you yes curl libcurl
vulnerability vulnerable security issue report reported bug attacker attack impact
summary steps reproduce poc code function line file version versions affected https
http com www github org hackerone master commit""".split())

# Thresholds, chosen to be strict: a wrong "duplicate" pointer wastes a
# maintainer's time and could bury a real report.
TEXT_ONLY = 0.45          # cosine needed on text alone, against a published CVE advisory
TEXT_ONLY_REPORTS = 0.70  # ... against another report: two reports about the same
                          # component by the same person can read alike yet be
                          # different bugs (held-out test, 2026-12-12)
WITH_NAMES = 0.25         # cosine needed if they also share >= 2 internal names
MIN_SHARED_NAMES = 2

# Public API names appear in almost every PoC ("curl_easy_setopt"), so
# sharing them says nothing about being the same bug.
_PUBLIC_API = re.compile(r"^(?:curl_(?:easy|multi|global|share|url|mime|slist|ws|version|formadd|free)"
                         r"|CURL[A-Z]*_)")
_NOISE = {"x86_64", "i386", "aarch64", "amd64", "GLIBC", "ASAN", "AddressSanitizer"}


def _tokens(text: str):
    return [w.lower() for w in _WORD.findall(text) if w.lower() not in _STOP]


def _specific_names(text: str):
    """Internal function names only: the strongest sign of 'same bug'.
    File names are left out - two different bugs often live in one file."""
    return {n for n in extract(text).functions
            if not _PUBLIC_API.match(n) and n not in _NOISE}


@dataclass
class Item:
    key: str            # e.g. "#3591944" or "CVE-2024-2004"
    date: str           # YYYY-MM-DD it became known (submitted / published)
    order: int          # tie-breaker for items on the same day (report number)
    text: str
    kind: str           # "queue" or "advisory"
    note: str = ""      # e.g. "fixed in 8.7.0"
    vec: dict = field(default_factory=dict)
    names: set = field(default_factory=set)


@dataclass
class Match:
    key: str
    kind: str
    score: float
    shared: list
    note: str


class Index:
    def __init__(self, items):
        self.items = items
        df = Counter()
        tokenized = []
        for it in items:
            toks = _tokens(it.text)
            tokenized.append(toks)
            df.update(set(toks))
        n = len(items) + 1
        self.idf = {w: math.log(n / (1 + c)) + 1 for w, c in df.items()}
        for it, toks in zip(items, tokenized):
            it.vec = self._vec(toks)
            it.names = _specific_names(it.text)
        # Names that appear in many items say little ("curl_easy_setopt").
        name_df = Counter(nm for it in items for nm in it.names)
        self.common_names = {nm for nm, c in name_df.items() if c > max(3, len(items) * 0.05)}

    def _vec(self, toks):
        tf = Counter(toks)
        v = {w: (1 + math.log(c)) * self.idf.get(w, math.log(len(self.items) + 1) + 1)
             for w, c in tf.items()}
        norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
        return {w: x / norm for w, x in v.items()}

    def find(self, text: str, date: str, order: int, exclude_key: str = None, top: int = 3):
        """Earlier items that look like the same issue, best first."""
        qvec = self._vec(_tokens(text))
        qnames = _specific_names(text) - self.common_names
        out = []
        for it in self.items:
            if it.key == exclude_key:
                continue
            if (it.date, it.order) >= (date, order):      # only things known BEFORE
                continue
            score = sum(qvec[w] * it.vec.get(w, 0.0) for w in qvec)
            shared = sorted(qnames & it.names)
            # Advisories contain no code names, so text is all there is to go on.
            # Between two reports, text alone must be much stronger.
            text_bar = TEXT_ONLY if it.kind == "advisory" else TEXT_ONLY_REPORTS
            if score >= text_bar or (len(shared) >= MIN_SHARED_NAMES and score >= WITH_NAMES):
                out.append(Match(it.key, it.kind, round(score, 2), shared, it.note))
        out.sort(key=lambda m: (-len(m.shared), -m.score))
        return out[:top]
