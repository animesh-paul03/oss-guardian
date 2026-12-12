"""Check: does the report contain what a maintainer needs to verify it?

Findings here never mean "fake". Real reports written by experts are often
short and point to a commit instead of a version. The result is only ever
"ask the reporter for more" - never a reason to dismiss a report.
"""
import re
from dataclasses import dataclass, field

_VERSION = re.compile(r"\b\d+\.\d+\.\d+\b|\bcommit\s+[0-9a-f]{7,40}\b|/(?:tree|blob|commit)/[0-9a-f]{7,40}"
                      r"|\b(?:git\s+)?(?:master|main)\s+branch\b", re.I)
_STEPS = re.compile(r"steps?\s+to\s+reproduce|reproduc|^\s*\d+\.\s+\S", re.I | re.M)
_CODE_BLOCK = re.compile(r"```[^\n]*\n(.*?)```", re.S)
# A block is proof-of-concept code (not quoted project source) if it has a
# program entry point, imports, or shell commands.
_POC = re.compile(r"int\s+main\s*\(|^\s*#include|^\s*import |^\s*from \w+ import|^#!|^\s*\$ "
                  r"|^\s*(?:gcc|clang|cc|python3?|bash|sh|nc|openssl|curl)\s", re.M)


@dataclass
class Completeness:
    has_version: bool = False
    has_steps: bool = False
    poc_blocks: int = 0
    poc_uses_project: bool = False
    has_project_command: bool = False
    gaps: list = field(default_factory=list)

    @property
    def needs_info(self):
        """True only when there is nothing at all to reproduce from."""
        return not (self.has_steps or self.poc_blocks or self.has_project_command)


def check(text: str, project_pattern: str) -> Completeness:
    proj = re.compile(project_pattern)
    c = Completeness()
    c.has_version = bool(_VERSION.search(text))
    c.has_steps = bool(_STEPS.search(text))
    blocks = _CODE_BLOCK.findall(text)
    pocs = [b for b in blocks if _POC.search(b)]
    c.poc_blocks = len(pocs)
    c.poc_uses_project = any(proj.search(b) for b in pocs)
    c.has_project_command = bool(re.search(r"`curl\s+-|^\s*\$?\s*curl\s+(-|https?://)", text, re.M))
    if not c.has_version:
        c.gaps.append("no affected version or commit")
    if not c.has_steps:
        c.gaps.append("no reproduction steps")
    if c.poc_blocks and not (c.poc_uses_project or c.has_project_command):
        c.gaps.append("PoC code never calls the project")
    if not (c.poc_blocks or c.has_project_command):
        c.gaps.append("no proof-of-concept")
    return c
