# PlainGuard

**Security and code-quality checks, explained in plain language.**

PlainGuard is a set of skills for AI coding assistants. A small script finds risky code. The
assistant then checks each finding and explains it in words anyone can follow: what could
happen, and how to fix it.

> **Status: early development.** The first two skills work and can be tried by hand. There is no
> packaged release yet, and detection rates have not been measured on outside code.

## Skills

| Skill | Checks |
|---|---|
| `guard-web` | JavaScript and TypeScript: websites, React, Vue, Svelte, Angular, Node servers |
| `guard-backend` | Python: APIs, Django, Flask, FastAPI, jobs and scripts |

To try one, copy its folder from `skills/` into your assistant's skills folder (for Claude Code:
`.claude/skills/` in your project), then ask *"Is this code safe?"* in any language.

A finding looks like this:

> **1. Anyone can read your whole database (SQL injection)**
> 📍 server.js:15
> **What could happen:** A visitor changes the address of the menu page and gets every customer's
> data back instead of the menu. No login is needed.
> **How to fix:** send the value separately from the query: `db.query("... WHERE category = $1", [category])`

## What works today

- Scans **Python, JavaScript and TypeScript**, plus config files for leaked secrets.
- Then reviews what scripts cannot see, such as reading another user's data by changing an id.
- Looks for: hardcoded secrets, code, shell, SQL and template injection, XSS, disabled TLS
  checks, weak hashes, unsafe deserialization and debug mode left on.
- Checks only what you changed by default, including new files you have not added to git yet.
- Needs only **Python 3.8+**. Nothing else to install.
- Also uses [Semgrep](https://semgrep.dev) and [Gitleaks](https://gitleaks.io) if you have them.

## Run only the scanner

```bash
python shared/scripts/guard.py --path /path/to/project              # your changes
python shared/scripts/guard.py --path /path/to/project --mode full  # everything
```

It prints one line of compact JSON, made for the assistant to read:

```json
{"id": 1, "sev": "H", "cat": "sec", "rule": "sql-injection", "file": "api/users.py", "line": 42, "msg": "f-string used in SQL query", "src": "builtin"}
```

`sev` is `C` critical, `H` high, `M` medium or `L` low. Add `--ci` to exit with code 1 on
critical or high findings.

## Settings (optional)

Put a `.plainguard.json` in your project:

```json
{"exclude": ["legacy/"], "disable": ["weak-hash"], "max": 20}
```

Anything switched off here is listed in the output, so a project cannot hide problems quietly.

## Privacy and safety

- No network calls from PlainGuard's scripts, and no telemetry.
- Your files are never changed, and your project's code is never run.
- Secrets are masked in the output.

## Limits

PlainGuard is not a replacement for a professional security review. The built-in checks match
patterns, so they miss some problems and sometimes flag safe code. Detection rates on an
external benchmark will be published with v0.1.

## Development

```bash
pip install -r requirements-dev.txt
pytest
python tools/sync_shared.py    # after editing shared/: copies it into each skill
python tools/token_report.py   # size of every skill file
```

Edit `shared/`, never `skills/*/scripts/`. Those are copies, so that each skill works on its own.

## Türkçe

PlainGuard, kodunuzdaki güvenlik ve kalite sorunlarını bulup **herkesin anlayacağı bir dille**
açıklamak için geliştirilen açık kaynaklı bir skill setidir. İlk iki skill hazır:
`guard-web` (JavaScript/TypeScript) ve `guard-backend` (Python). Denemek için klasörünü
asistanınızın skill klasörüne kopyalayıp "Bu kod güvenli mi?" diye sorun; rapor sizin dilinizde
gelir. Henüz paketlenmiş bir sürüm yok.

Python 3.8 ve üzeri dışında bir şey kurmanız gerekmez. Tarama sırasında internete bağlanmaz ve
dosyalarınızı değiştirmez.

## License

[MIT](LICENSE)
