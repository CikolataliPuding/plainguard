# PlainGuard

**Security and code-quality checks, explained in plain language.**

PlainGuard is a set of skills for AI coding assistants. A small script finds risky code. The
assistant then checks each finding and explains it in words anyone can follow: what could
happen, and how to fix it.

> **Early version (0.2).** It finds real problems, but it also misses many. See
> [how well it works](#how-well-does-it-work) before you rely on it.

## Skills

| Skill | Checks |
|---|---|
| `guard-web` | JavaScript and TypeScript: websites, React, Vue, Svelte, Angular, Node servers |
| `guard-backend` | Python: APIs, Django, Flask, FastAPI, jobs and scripts |

## Install

**Claude Code**

```bash
claude plugin marketplace add CikolataliPuding/plainguard
claude plugin install plainguard@plainguard
```

**claude.ai:** download the `.skill` files from the
[latest release](https://github.com/CikolataliPuding/plainguard/releases/latest) and upload them
where you manage skills in the settings.

**By hand:** copy a folder from `skills/` into your assistant's skills folder.

Then ask *"Is this code safe?"* in any language.

## What you get

> **1. Anyone can read your whole database (SQL injection)**
> 📍 server.js:15
> **What could happen:** A visitor changes the address of the menu page and gets every customer's
> data back instead of the menu. No login is needed.
> **How to fix:** send the value separately from the query: `db.query("... WHERE category = $1", [category])`

## What works today

- Scans **Python, JavaScript and TypeScript**, plus config files for leaked secrets.
- Then reviews what scripts cannot see, such as reading another user's data by changing an id.
- Looks for: hardcoded secrets, code, shell, SQL, NoSQL and template injection, XSS, user input in
  file paths, redirects and server requests, disabled TLS checks, weak hashes and random values,
  unsafe deserialization and debug mode left on.
- Follows user input through simple assignments, so `open(path)` is only reported when `path` can
  come from a request.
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
patterns, so they miss some problems and sometimes flag safe code. "No significant issues found"
never means "secure".

## How well does it work?

We ran the scanner alone on code written by others:

| | 0.1 | 0.2 |
|---|---|---|
| [SecurityEval](https://github.com/s2e-lab/SecurityEval), not seen before: problems found, of the kinds it has rules for | 35% | **51%** |
| [OWASP Benchmark](https://github.com/OWASP-Benchmark/BenchmarkPython): all problems found | 18% | 30% (not neutral) |
| OWASP Benchmark: safe cases flagged | 7% | 8% |

In five mature projects (about 198,000 lines, including Django) it reports 47 findings.

These are modest numbers. The scanner is only the first step: the assistant then removes false
alarms and looks for what rules cannot see. That second step worked in two small trials but **has
not been measured yet**. Details and weak spots: [benchmark.md](tests/evals/benchmark.md).

## Development

```bash
pip install -r requirements-dev.txt
pytest
python tools/sync_shared.py    # after editing shared/: copies it into each skill
python tools/token_report.py   # size of every skill file
```

See [CONTRIBUTING.md](CONTRIBUTING.md) to add a rule or a language, and [SECURITY.md](SECURITY.md)
to report a problem in PlainGuard itself. Edit `shared/`, never `skills/*/scripts/`. Those are copies, so that each skill works on its own.

## Türkçe

PlainGuard, kodunuzdaki güvenlik ve kalite sorunlarını bulup **herkesin anlayacağı bir dille**
açıklamak için geliştirilen açık kaynaklı bir skill setidir. İlk iki skill hazır:
`guard-web` (JavaScript/TypeScript) ve `guard-backend` (Python). Yukarıdaki iki komutla
kurup "Bu kod güvenli mi?" diye sorun; rapor sizin dilinizde gelir.

Bu erken bir sürüm: gerçek sorunları bulur ama birçoğunu da kaçırır. Daha önce
görmediği bir Python setinde tarayıcı tek başına, kuralı olan türlerdeki sorunların %51'ini buldu.
Profesyonel bir güvenlik denetiminin yerini tutmaz.

Python 3.8 ve üzeri dışında bir şey kurmanız gerekmez. Tarama sırasında internete bağlanmaz ve
dosyalarınızı değiştirmez.

## License

[MIT](LICENSE)
