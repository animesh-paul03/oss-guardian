"""Step 2: check a report's claims against the project's real source code.

The check is done against the code AS IT WAS when the report was submitted
(the last commit before that date), so renamed or removed code is not
mistaken for invented code.

Verdicts:
  contradicted - the report names project code that did not exist
  supported    - everything it names did exist (this does NOT mean it is real)
  unclear      - it names nothing concrete to check
"""
import re
import subprocess
from dataclasses import dataclass, field

from guardian.extract import Claims


# The project's own naming style. Invented names in this style are a strong
# signal; names in other styles are often other libraries or the reporter's code.
PROJECT_PREFIX = re.compile(r"^(?:curl_|Curl_|CURL)")


def _git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], capture_output=True,
                          text=True, errors="replace").stdout


class SourceTree:
    """Read-only view of one project at one point in time."""

    def __init__(self, repo: str, date: str = None, branch: str = "origin/master"):
        self.repo = repo
        ref = branch
        if date:
            ref = _git(repo, "rev-list", "-1", f"--before={date} 23:59", branch).strip() or branch
        self.commit = ref
        self.paths = _git(repo, "ls-tree", "-r", "--name-only", ref).splitlines()
        self._basenames = {}
        for p in self.paths:
            self._basenames.setdefault(p.rsplit("/", 1)[-1], []).append(p)
        self._cache = {}

    def file_exists(self, path: str) -> bool:
        if path in self.paths:
            return True
        # Reports often give a bare name ("ws.c") or a wrong folder.
        return path.rsplit("/", 1)[-1] in self._basenames

    def symbol_exists(self, name: str) -> bool:
        if name not in self._cache:
            out = _git(self.repo, "grep", "-I", "-l", "-w", "-F", name, self.commit,
                       "--", "lib", "src", "include", "tests")
            self._cache[name] = bool(out.strip())
        return self._cache[name]


@dataclass
class Result:
    verdict: str
    reasons: list = field(default_factory=list)
    missing_files: list = field(default_factory=list)
    missing_symbols: list = field(default_factory=list)
    checked_files: int = 0
    checked_symbols: int = 0
    commit: str = ""


def check(claims: Claims, tree: SourceTree) -> Result:
    r = Result(verdict="unclear", commit=tree.commit[:10])
    if claims.is_empty():
        r.reasons.append("names no project file or function to check")
        return r
    for f in claims.files:
        found = tree.file_exists(f)
        if not found and "/" not in f:
            # A bare name like "pthread_once.c" may belong to another library or
            # to the reporter's own PoC, so it proves nothing either way.
            continue
        r.checked_files += 1
        if not found:
            r.missing_files.append(f)
    for fn in claims.functions:
        r.checked_symbols += 1
        if not tree.symbol_exists(fn):
            r.missing_symbols.append(fn)

    # Be conservative: a single unknown name can be a typo, a renamed helper,
    # or the reporter's own code. Flag only clear contradictions.
    missing = len(r.missing_files) + len(r.missing_symbols)
    total = r.checked_files + r.checked_symbols
    missing_project = [s for s in r.missing_symbols if PROJECT_PREFIX.match(s)]
    if r.missing_files and r.checked_files and len(r.missing_files) == r.checked_files:
        r.verdict = "contradicted"
        r.reasons.append("none of the named files exist: " + ", ".join(r.missing_files))
    elif len(missing_project) >= 2:
        r.verdict = "contradicted"
        r.reasons.append("invented project-style names: " + ", ".join(missing_project))
    elif missing >= 3 and missing / total >= 0.5:
        r.verdict = "contradicted"
        r.reasons.append(f"{missing} of {total} named items do not exist")
    else:
        r.verdict = "supported"
        r.reasons.append(f"{total - missing} of {total} named items exist")
    if r.missing_symbols:
        r.reasons.append("not found: " + ", ".join(r.missing_symbols[:8]))
    return r
