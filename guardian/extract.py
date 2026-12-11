"""Step 1: pull the concrete code claims out of a report's text.

A report is only checkable if it names something concrete: a source file,
a function, a line number. This module finds those names. It does not judge
them; claim_check.py does that.
"""
import re
from dataclasses import dataclass, field

# Standard C / POSIX / common library names. They exist in almost every C
# project, so "the report mentions strcpy" proves nothing about the project.
COMMON_NAMES = {
    "strcpy", "strncpy", "strcat", "strncat", "strlen", "strcmp", "strncmp", "strdup",
    "memcpy", "memmove", "memset", "memcmp", "malloc", "calloc", "realloc", "free",
    "printf", "fprintf", "sprintf", "snprintf", "vsnprintf", "scanf", "sscanf", "gets",
    "fgets", "fopen", "fclose", "fread", "fwrite", "read", "write", "open", "close",
    "exit", "abort", "main", "sizeof", "assert", "getenv", "system", "execve", "fork",
    "socket", "connect", "bind", "listen", "accept", "send", "recv", "select", "poll",
    "inet_ntop", "inet_pton", "atoi", "strtol", "strtoul", "free_ptr", "if", "for",
    "while", "switch", "return", "SSL_free", "SSL_new", "SSL_get_ex_data",
    # Python standard library, common in reporters' PoC servers
    "HTTPServer", "BaseHTTPRequestHandler", "SimpleHTTPRequestHandler", "HTTPRequestHandler",
    "ThreadingHTTPServer", "do_GET", "do_POST", "send_header", "send_response",
    "end_headers", "log_message", "serve_forever", "SSLContext", "create_default_context",
    "load_cert_chain", "wrap_socket", "AddressSanitizer", "memcpy_s", "LD_PRELOAD", "_start",
}

# Prefixes of other libraries and the C runtime: not the project's code.
OTHER_LIB_PREFIXES = ("__", "SSL_", "CRYPTO_", "EVP_", "OSSL_", "BIO_", "X509_", "gsasl_",
                      "GSASL_", "nghttp2_", "nghttp3_", "ngtcp2_", "psl_", "pthread_",
                      "gnutls_", "mbedtls_", "wolfSSL_", "kCC", "PyObject", "CONF_")

# Standard / system headers.
SYSTEM_HEADERS = {
    "stdio.h", "stdlib.h", "string.h", "strings.h", "unistd.h", "errno.h", "stdint.h",
    "stddef.h", "stdarg.h", "stdbool.h", "limits.h", "time.h", "signal.h", "fcntl.h",
    "pthread.h", "assert.h", "ctype.h", "math.h", "netdb.h", "ssl.h", "err.h", "evp.h",
    "socket.h", "types.h", "stat.h", "in.h", "inet.h", "zlib.h", "windows.h", "winsock2.h",
}

# Lines where a reporter names or builds their OWN file ("create test.c", "gcc poc.c").
_OWN_FILE_LINE = re.compile(r"\b(create|save|named|gcc|clang|cc|compile|python3?|-o)\b", re.I)
# Names the report itself defines in its own code.
_OWN_DEFS = [
    re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)", re.M),            # Python function
    re.compile(r"^\s*class\s+([A-Za-z_]\w*)", re.M),                        # Python/C++ class
    re.compile(r"^\s*#\s*define\s+([A-Za-z_]\w*)", re.M),                   # C macro
    re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*=", re.M),                        # CONSTANT = ...
    re.compile(r"^[ \t]*(?:static\s+|inline\s+|const\s+|unsigned\s+|struct\s+\w+\s*)*"
               r"[A-Za-z_]\w*[\s*]+([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{", re.M),  # C function body
]


def _own_names(text: str):
    names = set()
    for rx in _OWN_DEFS:
        names.update(rx.findall(text))
    return names


def _own_files(text: str):
    own = set()
    for line in text.splitlines():
        if _OWN_FILE_LINE.search(line):
            for full, bare in FILE_RE.findall(line):
                own.add(full or bare)
    return own

# Words that look like function calls in prose but are not code ("see (1)").
_NOT_FUNCS = {"e.g", "i.e", "etc", "Step", "Fix", "Note", "Impact", "Summary"}

FILE_RE = re.compile(r"\b((?:lib|src|include|tests|docs|packages)/[\w./-]+\.(?:c|h))\b"
                     r"|\b([\w-]+\.(?:c|h))\b")
LINE_RE = re.compile(r"\b([\w/.-]+\.(?:c|h))[:#L ]+(?:line\s*)?(\d{1,5})\b", re.I)
FUNC_RE = re.compile(r"`?\b([A-Za-z_][A-Za-z0-9_]{2,})\s*\(")
TICK_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_]{3,})`")
VERSION_RE = re.compile(r"\b(?:curl|libcurl|version)\s*v?(\d+\.\d+\.\d+)\b", re.I)


@dataclass
class Claims:
    files: list = field(default_factory=list)      # e.g. ["lib/ws.c"]
    functions: list = field(default_factory=list)  # e.g. ["Curl_inet_ntop"]
    lines: list = field(default_factory=list)      # e.g. [("lib/ws.c", 581)]
    versions: list = field(default_factory=list)   # e.g. ["8.4.0"]

    def is_empty(self):
        return not (self.files or self.functions)


def _looks_project_specific(name: str) -> bool:
    """Keep names that could plausibly be the project's own code."""
    if name in COMMON_NAMES or name in _NOT_FUNCS:
        return False
    if name.startswith(OTHER_LIB_PREFIXES) or name.endswith("_"):
        return False
    if name.isupper():          # MACROS like CURLOPT_URL are checked as text too
        return len(name) > 4
    # snake_case or CamelCase identifiers, or anything with the project prefix
    return "_" in name or any(c.isupper() for c in name[1:])


def extract(text: str) -> Claims:
    c = Claims()
    own_names, own_files = _own_names(text), _own_files(text)
    seen_f, seen_fn = set(), set()
    for full, bare in FILE_RE.findall(text):
        path = full or bare
        base = path.rsplit("/", 1)[-1]
        if base in SYSTEM_HEADERS or path in own_files:
            continue
        if path not in seen_f:
            seen_f.add(path)
            c.files.append(path)
    for path, line in LINE_RE.findall(text):
        c.lines.append((path, int(line)))
    for name in FUNC_RE.findall(text) + TICK_RE.findall(text):
        if name not in seen_fn and name not in own_names and _looks_project_specific(name):
            seen_fn.add(name)
            c.functions.append(name)
    c.versions = sorted(set(VERSION_RE.findall(text)))
    return c


if __name__ == "__main__":
    import sys
    print(extract(sys.stdin.read()))
