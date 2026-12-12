"""Combine all checks into one label a maintainer can act on.

Labels, from most to least confident:
  likely invalid        - hard evidence: invented project code, or every
                          blamed file is test/debug-only code
  possible duplicate    - looks like an earlier report or an already
                          published CVE; check that one first
  possibly out of scope - matches a known out-of-scope pattern; please look
  needs more info       - nothing to reproduce from; ask the reporter
  no red flags          - nothing found; a human still reviews it

The tool never closes or deletes anything. It only orders the queue and
explains why.
"""
from dataclasses import dataclass, field

from guardian import claim_check, completeness, scope
from guardian.extract import extract

PROJECT_PATTERN = (r"\bcurl\b|libcurl|curl/curl\.h|curl_easy|curl_multi|curl_url|curl_ws"
                   r"|CURLOPT|CURLU|pycurl|-lcurl|\bcurl_\w+\(")


@dataclass
class Triage:
    label: str
    reasons: list = field(default_factory=list)
    claims: object = None
    completeness: object = None
    scope: object = None
    duplicates: list = field(default_factory=list)


def triage(text: str, tree, index=None, date=None, order=0, key=None) -> Triage:
    """index/date/order/key are needed only for the duplicate check."""
    claims = extract(text)
    cc = claim_check.check(claims, tree)
    comp = completeness.check(text, PROJECT_PATTERN)
    sc = scope.check(text, claims.files)

    dups = index.find(text, date, order, exclude_key=key) if index else []

    reasons = []
    if cc.verdict == "contradicted":
        label = "likely invalid"
        reasons += cc.reasons
    elif dups:
        label = "possible duplicate"
        for m in dups:
            what = "published " + m.key + (f" ({m.note})" if m.note else "") if m.kind == "advisory" \
                else "earlier report " + m.key
            extra = f", shares {', '.join(m.shared[:4])}" if m.shared else ""
            reasons.append(f"similar to {what}: score {m.score}{extra}")
    elif sc.location:
        label = "likely invalid"
        reasons += sc.reasons
    elif sc.hints:
        label = "possibly out of scope"
        reasons += sc.reasons
    elif comp.needs_info:
        label = "needs more info"
        reasons += comp.gaps
    else:
        label = "no red flags"
    # Always show remaining gaps so the maintainer sees the full picture.
    reasons += [g for g in comp.gaps if g not in reasons]
    return Triage(label, reasons, claims, comp, sc, dups)
