"""Follow user input through simple assignments, one file at a time.

This is a line-based approximation, not real data-flow analysis. It exists so rules such as
"opens a file" only fire when the name plausibly comes from a request.
"""
from __future__ import annotations

import re
from typing import Dict, List

SERVER, BROWSER = "server", "browser"
WINDOW = 40  # lines an assignment stays relevant; roughly one function

SOURCES = {
    "python": {SERVER: re.compile(
        r"\brequest\.(?:args|form|values|cookies|headers|files|json|data|query_params|path_params"
        r"|GET|POST|COOKIES|FILES|META|body|get_json|get_data|query_string|view_args)\b"
        r"|\bself\.get_(?:query_|body_)?argument\(")},
    "javascript": {
        SERVER: re.compile(
            r"\b(?:req|request|ctx|ctx\.request)\.(?:query|params|body|cookies|headers|files?"
            r"|nextUrl|json\(|formData\(|url\b)|\bsearchParams\.get\("),
        BROWSER: re.compile(
            r"\b(?:location\.(?:search|hash|href)|document\.(?:URL|referrer|cookie))\b"
            r"|\bevent\.data\b"),
    },
}
SOURCES["typescript"] = SOURCES["javascript"]

# A value that went through one of these can no longer carry a path, address or markup.
CLEANED = re.compile(
    r"(?<![\w.])(?:int|float|bool|len|UUID|Number|parseInt|parseFloat|Boolean)\("
    r"|\b(?:secure_filename|basename|url_for|encodeURIComponent|url_has_allowed_host_and_scheme"
    r"|sanitize)\(|\buuid\.UUID\("
)
ASSIGN = {
    "python": re.compile(r"^\s*(?P<names>\w+(?:\s*,\s*\w+)*)\s*(?::[^=]+)?\+?=(?!=)\s*(?P<value>.+)$"),
    "javascript": re.compile(
        r"^\s*(?:export\s+)?(?:(?:const|let|var)\s+)?"
        r"(?P<names>\w+|\{[^}=]*\}|\[[^\]=]*\])\s*(?::[^=]+)?\+?=(?![=>])\s*(?P<value>.+)$"),
}
ASSIGN["typescript"] = ASSIGN["javascript"]
ROUTE = re.compile(
    r"^[ \t]*@\w+(?:\.\w+)*\.(?:get|post|put|patch|delete|route)\([^\n]*\n"
    r"(?:[ \t]*@[^\n]*\n){0,5}[ \t]*(?:async[ \t]+)?def[ \t]+\w+\((?P<params>[^)]*)", re.M)
WORD = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
STRING = re.compile(r"""(?<![fF])(?:"[^"\n]*"|'[^'\n]*')""")


class Taint:
    """Answers: does this expression, on this line, contain user input?"""

    def __init__(self, lines: List[str], lang: str) -> None:
        self.sources = SOURCES.get(lang, {})
        self.names: List[Dict[str, "tuple[int, str]"]] = []
        current: Dict[str, "tuple[int, str]"] = {}
        params = self._route_params(lines) if lang == "python" else {}
        assign = ASSIGN.get(lang)
        for number, line in enumerate(lines):
            for name in params.get(number, []):
                current = {**current, name: (number, SERVER)}
            self.names.append(current)  # an assignment affects the lines after it
            match = assign.match(line) if assign else None
            if not match:
                continue
            kind = self.kind(match.group("value"), number)
            targets = WORD.findall(match.group("names"))[:20]
            if kind:
                recent = {k: v for k, v in current.items() if number - v[0] <= WINDOW}
                current = {**recent, **{t: (number, kind) for t in targets}}
            elif any(t in current for t in targets) and not re.search(r"\+=", line):
                current = {k: v for k, v in current.items() if k not in targets}

    @staticmethod
    def _route_params(lines: List[str]) -> Dict[int, List[str]]:
        """Parameters of Flask and FastAPI route functions. Numbers and Depends() are skipped."""
        text = "\n".join(lines)
        found: Dict[int, List[str]] = {}
        for match in ROUTE.finditer(text):
            names = []
            for part in match.group("params").split(","):
                name = re.match(r"\s*(\w+)\s*(?::\s*([\w.]+))?", part)
                if name and "Depends" not in part and name.group(1) not in ("self", "request") \
                        and name.group(2) in (None, "str", "Optional", "Annotated"):
                    names.append(name.group(1))
            found[text.count("\n", 0, match.start("params"))] = names
        return found

    def kind(self, expression: str, number: int) -> str:
        """Return "server", "browser" or "" for an expression on a 0-based line."""
        if CLEANED.search(expression):
            return ""
        for kind, pattern in self.sources.items():
            if pattern.search(expression):
                return kind
        known = self.names[number]
        for word in WORD.findall(STRING.sub("", expression)):
            if word in known and number - known[word][0] <= WINDOW:
                return known[word][1]
        return ""
