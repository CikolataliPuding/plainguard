"""Standard-library-only checks. Rules are data: add a language by adding entries.

Keys: lang, pattern, rule, sev, msg. Optional: unless (skip if the matched line also matches
this), secret (regex group holding a secret to mask), entropy (minimum for that group), taint
(report only if the group "arg" holds user input of this kind: "server", "browser" or "any").
"""
from __future__ import annotations

import math
import re
from bisect import bisect_right
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from detect import language_of
from taint import Taint

Finding = Dict[str, Any]
ANY = ("*",)
PY = ("python",)
JS = ("javascript", "typescript")
MAX_LINE = 2000

LITERAL = r"""(?:"[^"\n{]*"|'[^'\n{]*')"""
PASSWORD = r"(?i:passw|pwd|parola|sifre)"
KEY_WORD = r"(?:secret|token|api_?-?key|access_?-?key|private_?key|passw(?:or)?d)"


def _sql(char: str) -> str:
    """SQL statement start. `char` is the character class allowed inside the string."""
    return (
        rf"(?:SELECT\s{char}{{0,300}}?\sFROM\s|INSERT\s+INTO\s|UPDATE\s+\S+\s+SET\s|DELETE\s+FROM\s"
        rf"|select\s{char}{{0,300}}?\sfrom\s|insert\s+into\s|update\s+\S+\s+set\s|delete\s+from\s"
        # Mixed case could be plain English ("Select one from ..."), so ask for more SQL.
        rf"|(?i:select\s{char}{{0,300}}?\sfrom\s+\S+\s+(?:where|join|inner|left|order|group|limit)\b"
        r"|insert\s+into\s+\S+\s*(?:\(|values\b)|update\s+\S+\s+set\s+\S+\s*="
        r"|delete\s+from\s+\S+\s+where\b))"
    )


# The start of an address argument: a variable, or one glued to "http://". A fixed host is fine.
ADDRESS = (
    r"\s*(?:[fF]?[\"'`](?:https?://)?(?:[\"']\s*\+\s*|\$?\{))?"
    r"(?P<arg>[A-Za-z_][^,\n\"'`}]{0,200})"
)


def _rule(lang: Iterable[str], rule: str, sev: str, msg: str, pattern: str,
          **extra: Any) -> Dict[str, Any]:
    return {"lang": tuple(lang), "rule": rule, "sev": sev, "msg": msg, "pattern": pattern, **extra}


RULES: List[Dict[str, Any]] = [
    # --- secrets, every file type ---
    _rule(ANY, "hardcoded-secret", "C", "Private key in file",
          r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"),
    _rule(ANY, "hardcoded-secret", "C", "Known key format",
          r"(?<![A-Za-z0-9])(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}"
          r"|glpat-[\w-]{20,}|npm_[A-Za-z0-9]{36}|sk_live_[A-Za-z0-9]{16,}|sk-[\w-]{32,}"
          r"|xox[abprs]-[\w-]{20,}|AIza[\w-]{35})", secret=1),
    _rule(ANY, "hardcoded-secret", "H", "Password in connection URL",
          r"\b[a-z][a-z0-9+]{1,15}://[^\s:/@\"']{1,80}:([^\s:/@\"'$<{]{4,100})@", secret=1),
    _rule(ANY, "hardcoded-secret", "H", "Secret-looking value",
          rf"(?i:{KEY_WORD})\w{{0,30}}[\"']?\s*(?::\s*\w+\s*)?[:=]\s*"
          r"[\"'](?=[^\"'\s]*\d)([^\"'\s]{12,200})[\"']",
          secret=1, entropy=3.4),
    _rule(ANY, "hardcoded-secret", "M", "Possible hardcoded password",
          r"(?i:passw(?:or)?d|pwd)[\"']?\s*[:=]\s*[\"'](?=[^\"'\s]*\d)([^\"'\s]{6,200})[\"']",
          secret=1),
    _rule(("env",), "hardcoded-secret", "H", "Secret-looking value",
          r"^[ \t]*(?:export\s+)?\w*(?i:SECRET|TOKEN|PASSWORD|KEY)\w*[ \t]*=[ \t]*"
          r"(?=[^\s\"'#]*\d)([^\s\"'#]{12,200})",
          secret=1, entropy=3.4),

    # --- python ---
    _rule(PY, "code-injection", "H", "eval/exec on a non-constant value",
          rf"(?<![\w.])(?<!def )(?:eval|exec)\(\s*(?!{LITERAL}\s*[,)])[^\s)]"),
    _rule(PY, "shell-injection", "H", "Shell command built from a variable",
          rf"\bos\.(?:system|popen)\(\s*(?!{LITERAL}\s*[,)])[^\s)]"),
    _rule(PY, "shell-injection", "H", "subprocess with shell=True", r"\bshell\s*=\s*True\b",
          unless=rf"\(\s*{LITERAL}\s*,\s*shell\s*=\s*True"),
    _rule(PY, "sql-injection", "H", "f-string used in SQL query",
          r"\b(?:[fF][rR]?|[rR][fF])(?:\"(?!\"\")|')(?=[^\n]{0,500}\{)\s*" + _sql(r"[^\n]")),
    _rule(PY, "sql-injection", "H", "f-string used in SQL query",
          r"\b(?:[fF][rR]?|[rR][fF])\"\"\"(?=[^\"]{0,1500}\{)\s*" + _sql('[^"]')),
    _rule(PY, "sql-injection", "H", "SQL built by joining or formatting strings",
          r"[\"']\s*" + _sql(r"[^\n]")
          + r"[^\n]{0,300}?[\"']\s*(?:\+\s*[A-Za-z_]|%\s+[\w(]|%\(|\.format\()"),
    _rule(PY, "tls-verify-disabled", "H", "TLS certificate check turned off",
          r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bssl\.CERT_NONE\b"),
    _rule(PY, "weak-hash", "H", "Weak hash used for a password",
          rf"hashlib\.(?:(?:md5|sha1)\(|new\(\s*[\"'](?i:md5|sha-?1)[\"'])(?=[^\n]{{0,200}}{PASSWORD})"),
    _rule(PY, "weak-hash", "L", "MD5/SHA-1 is not safe for security use",
          r"hashlib\.(?:(?:md5|sha1)\(|new\(\s*[\"'](?i:md5|sha-?1)[\"'])", unless=r"usedforsecurity\s*=\s*False"),
    _rule(PY, "insecure-deserialization", "H", "Unsafe loading of serialized data",
          r"\b(?:c?[pP]ickle|dill|marshal)\.loads?\(|\bpickle\.Unpickler\("),
    _rule(PY, "insecure-deserialization", "H", "yaml.load without a safe loader",
          r"\byaml\.(?:load|load_all)\((?![^\n]{0,300}SafeLoader)(?![^)]{0,300}SafeLoader)"
          r"|\byaml\.unsafe_load\("),
    _rule(PY, "template-injection", "H", "Template built from a variable",
          rf"\brender_template_string\(\s*(?!{LITERAL}\s*[,)])(?![A-Z_]+\s*[,)])[^\s)]"),
    _rule(PY, "debug-enabled", "M", "Debug mode enabled",
          r"\.run\([^\n]{0,200}\bdebug\s*=\s*True"),

    _rule(PY, "path-traversal", "H", "File path taken from user input",
          r"(?:(?<![\w.])open|\b(?:codecs|io|os)\.open|\bsend_file|\bFileResponse"
          r"|\bos\.(?:remove|unlink)|\bshutil\.rmtree|(?<![\w.])(?:pathlib\.)?Path)"
          r"\((?P<arg>[^\n]{1,300})", taint="server"),
    _rule(PY, "open-redirect", "M", "Redirect address taken from user input",
          rf"\b(?:redirect|HttpResponseRedirect|RedirectResponse)\((?:\s*url\s*=)?{ADDRESS}",
          taint="server"),
    _rule(PY, "ssrf", "H", "Server fetches an address taken from user input",
          r"\b(?:(?:requests|httpx)\.(?:get|post|put|patch|delete|head)|urlopen|urlretrieve)\("
          rf"(?:\s*url\s*=)?{ADDRESS}", taint="server"),
    _rule(PY, "xss", "H", "User input marked as safe HTML",
          r"\b(?:mark_safe|Markup)\((?P<arg>[^\n]{1,300})", taint="server"),
    _rule(PY, "weak-random", "M", "Guessable random value used as a secret",
          r"(?i:token|secret|passw|otp|session_?id|reset_?code)\w*\s*=[^\n]{0,200}?"
          r"(?<![\w.])random\.(?:random|randint|randrange|choices?|sample|getrandbits|uniform)\("),

    # --- javascript / typescript ---
    _rule(JS, "code-injection", "H", "eval/Function on a non-constant value",
          r"(?:(?<![\w.$])(?:window\.|globalThis\.)?eval|\bnew\s+Function)\(\s*"
          rf"(?!{LITERAL}\s*\))[^\s)]"),
    _rule(JS, "shell-injection", "H", "Shell command built from a variable",
          r"(?:(?<![\w.$])|\b(?:child_process|childProcess|cp)\.)exec(?:Sync)?\(\s*"
          rf"(?:`[^`]{{0,500}}\$\{{|{LITERAL}\s*\+|[A-Za-z_$][\w$.\[\]]*\s*[,)+])"),
    _rule(JS, "shell-injection", "M", "Process started through a shell", r"\bshell\s*:\s*true\b"),
    _rule(JS, "sql-injection", "H", "Template string used in SQL query",
          r"(?<![\w$)])`(?=[^`]{0,1500}\$\{)\s*" + _sql("[^`]")),
    _rule(JS, "sql-injection", "H", "SQL built by joining strings",
          r"[\"']\s*" + _sql(r"[^\n]") + r"[^\n]{0,300}?[\"']\s*\+\s*[A-Za-z_$]"),
    _rule(JS, "tls-verify-disabled", "H", "TLS certificate check turned off",
          r"\brejectUnauthorized\s*:\s*false\b"
          r"|NODE_TLS_REJECT_UNAUTHORIZED[\"'\]]*\s*=\s*[\"']?0"),
    _rule(JS, "weak-hash", "H", "Weak hash used for a password",
          rf"createHash\(\s*[\"'](?:md5|sha1)[\"']\s*\)(?=[^\n]{{0,200}}{PASSWORD})"),
    _rule(JS, "weak-hash", "L", "MD5/SHA-1 is not safe for security use",
          r"createHash\(\s*[\"'](?:md5|sha1)[\"']"),
    _rule(JS, "insecure-deserialization", "H", "Unsafe loading of serialized data",
          r"[\"']node-serialize[\"']|\bserialize\.unserialize\("),
    _rule(JS, "xss", "H", "HTML built from a variable",
          rf"\.(?:innerHTML|outerHTML)\s*\+?=(?!=)\s*(?!(?:{LITERAL}|``)\s*(?:;|$))\S"
          rf"|\bdocument\.write(?:ln)?\(\s*(?!{LITERAL}\s*\))[^\s)]"
          rf"|\.insertAdjacentHTML\([^,\n]+,\s*(?!{LITERAL}\s*\))\S"),
    _rule(JS, "path-traversal", "H", "File path taken from user input",
          r"(?:\b(?:res|reply|response)\.(?:sendFile|download)|\b(?:fs|fsp|fsPromises|fs\.promises)"
          r"\.(?:readFile|writeFile|appendFile|unlink|rm|readdir|createReadStream|createWriteStream)"
          r"(?:Sync)?)\((?P<arg>[^\n]{1,300})", unless=r"\broot\s*:", taint="server"),
    _rule(JS, "open-redirect", "M", "Redirect address taken from user input",
          r"(?:\b(?:res|reply|response|ctx|NextResponse)\.redirect\((?:\s*30\d\s*,)?"
          r"|(?<![\w$])(?:window\.)?location(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\()"
          rf"{ADDRESS}", taint="any"),
    _rule(JS, "ssrf", "H", "Server fetches an address taken from user input",
          r"(?:(?<![\w.$])(?:fetch|got|axios)|\b(?:axios|got|needle|https?)"
          rf"\.(?:get|post|put|request))\({ADDRESS}", taint="server"),
    _rule(JS, "nosql-injection", "H", "Database filter built from user input",
          r"\$where[\"']?\s*:\s*(?:`[^`]{0,300}\$\{|[\"'][^\"'\n]*[\"']\s*\+)"),
    _rule(JS, "nosql-injection", "M", "User input used in a filter without converting it to text",
          r"\.(?:find|findOne|findOneAndUpdate|updateOne|deleteOne|deleteMany)\(\s*"
          r"\{[^}\n]{0,200}?:\s*(?P<arg>req\.(?:body|query)(?:\.\w+|\[[^\]\n]+\]))\s*(?=[,}])",
          taint="server"),
    _rule(JS, "weak-random", "M", "Guessable random value used as a secret",
          r"(?i:token|secret|passw|otp|session_?id|reset_?code)\w*\s*[:=][^\n]{0,200}?"
          r"\bMath\.random\("),
    _rule(JS, "xss", "M", "Raw HTML rendering; check where the value comes from",
          r"\bdangerouslySetInnerHTML\b|\sv-html\s*=|\{@html\b"),
]
COMPILED = [
    {**r, "re": re.compile(r["pattern"], re.M),
     "no": re.compile(r["unless"]) if r.get("unless") else None}
    for r in RULES
]

PLACEHOLDER = re.compile(
    r"(?i)example|change_?-?me|placeholder|your[_-]|x{4,}|\*{3,}|\.{3}|<[^>]*>|\$\{|\{\{|^\$2[aby]\$"
)
COMMENT = {"python": "#", "javascript": "//", "typescript": "//"}


def mask(secret: str) -> str:
    return f"({len(secret)} chars)" if len(secret) < 12 else f"{secret[:4]}…({len(secret)})"


def entropy(text: str) -> float:
    shares = [text.count(ch) / len(text) for ch in set(text)]
    return -sum(p * math.log2(p) for p in shares)


def scan_text(text: str, lang: str, file: str) -> List[Finding]:
    # Very long lines are usually generated code and make regexes slow.
    lines = [ln if len(ln) <= MAX_LINE else "" for ln in text.replace("\r\n", "\n").split("\n")]
    text = "\n".join(lines)
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    taint = Taint(lines, lang)
    comment = COMMENT.get(lang)
    out: List[Finding] = []
    for rule in COMPILED:
        if "*" not in rule["lang"] and lang not in rule["lang"]:
            continue
        group = rule.get("secret", 0)
        for m in rule["re"].finditer(text):
            number = bisect_right(starts, m.start(group))
            line, msg = lines[number - 1], rule["msg"]
            is_secret = rule["rule"] == "hardcoded-secret"
            if comment and not is_secret and line.lstrip().startswith(comment):
                continue
            if rule["no"] and rule["no"].search(line):
                continue
            if rule.get("taint"):
                kind = taint.kind(m.group("arg"), number - 1)
                if not kind or rule["taint"] not in (kind, "any"):
                    continue
            if group:
                value = m.group(group)
                if PLACEHOLDER.search(value) or entropy(value) < rule.get("entropy", 0):
                    continue
                msg = f"{msg}: {mask(value)}"
            out.append({"sev": rule["sev"], "cat": "sec", "rule": rule["rule"], "file": file,
                        "line": number, "msg": msg, "src": "builtin"})
    return out


def long_lines(text: str) -> int:
    return sum(len(line) > MAX_LINE for line in text.split("\n"))


def read_source(path: Path) -> Optional[str]:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    return raw.decode("utf-8-sig", "replace")


def scan_file(root: Path, name: str) -> List[Finding]:
    lang, text = language_of(name), read_source(root / name)
    return scan_text(text, lang, name) if lang and text is not None else []
