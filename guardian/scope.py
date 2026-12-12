"""Check: does the report fall outside the project's security policy?

Rules are written from the project's PUBLISHED policy, so every flag can
quote the policy back to the reporter. They are project-specific; these are
curl's (see https://curl.se/dev/vuln-disclosure.html).

Two strengths:
  location  - every curl file the report blames is test or debug-only code.
              Strong evidence on its own.
  hint      - wording suggests a common out-of-scope pattern. Only a prompt
              for the maintainer to look; never decisive alone.
"""
import re
from dataclasses import dataclass, field

CURL_POLICY = {
    "test_code": "Bugs in curl's test suite (tests/) are not security problems: it is never shipped.",
    "debug_only": "Debug builds (CURLDEBUG / memory debugging) are not for production and are out of scope.",
    "local_file": "file:// reads local files by design; the user already has that access.",
    "trusted_env": "Environment variables and command-line options are set by the user and are trusted.",
    "third_party": "Flaws in third-party libraries (OpenSSL, glibc, ...) must be reported to that project.",
}

_TEST_PATH = re.compile(r"^tests/")
_DEBUG_FILES = {"lib/memdebug.c", "lib/memdebug.h"}
_HINTS = {
    # Only when the report is ABOUT debug-only code. A debug build used to get
    # a crash trace (memdebug.c in a stack frame) says nothing about the bug.
    "debug_only": re.compile(r"\bCURLDEBUG\b|\bCURL_MEMDEBUG\b"),
    "local_file": re.compile(r"file://", re.I),
    # A NAMED variable presented as the attack vector, e.g. "The IPFS_PATH
    # environment variable is not properly sanitized, allowing attackers..."
    "trusted_env": re.compile(r"\b[A-Z][A-Z0-9_]{2,}`?\s+environment variable[^.\n]{0,120}"
                             r"(?:attacker|malicious|manipulat|sanitiz)", re.I),
    "third_party": re.compile(r"\bin\s+(?:the\s+)?(?:OpenSSL|libcrypto|glibc|libc|zlib|nghttp2)\b"
                              r"|\b(?:OpenSSL|glibc)\s+(?:bug|vulnerability|function)", re.I),
}


@dataclass
class Scope:
    location: list = field(default_factory=list)   # strong
    hints: list = field(default_factory=list)      # weak
    reasons: list = field(default_factory=list)


def check(text: str, named_files: list) -> Scope:
    s = Scope()
    project_files = [f for f in named_files if "/" in f]
    if project_files and all(_TEST_PATH.match(f) for f in project_files):
        s.location.append("test_code")
    elif project_files and all(f in _DEBUG_FILES for f in project_files):
        s.location.append("debug_only")
    for rule, rx in _HINTS.items():
        if rule not in s.location and rx.search(text):
            s.hints.append(rule)
    s.reasons = [CURL_POLICY[r] for r in s.location + s.hints]
    return s
