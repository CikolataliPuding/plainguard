# PlainGuard

**Security and code-quality checks, explained in plain language.**

PlainGuard is a set of skills for AI coding assistants. A small script finds risky code. The
assistant then checks each finding and explains it in words anyone can follow: what could
happen, and how to fix it.

> **Status: early development.** The scanning core works. The skills and the plain-language
> reports are not released yet, so there is nothing to install for now.

## What works today

- Scans **Python, JavaScript and TypeScript**, plus config files for leaked secrets.
- Looks for: hardcoded secrets, code, shell, SQL and template injection, XSS, disabled TLS
  checks, weak hashes, unsafe deserialization and debug mode left on.
- Checks only what you changed by default, including new files you have not added to git yet.
- Needs only **Python 3.8+**. Nothing else to install.
- Also uses [Semgrep](https://semgrep.dev) and [Gitleaks](https://gitleaks.io) if you have them.

## Try the scanner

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
```

## Türkçe

PlainGuard, kodunuzdaki güvenlik ve kalite sorunlarını bulup **herkesin anlayacağı bir dille**
açıklamak için geliştirilen açık kaynaklı bir skill setidir. Şu anda tarama çekirdeği çalışıyor;
skill'ler ve sade dilli raporlar henüz yayımlanmadı. Python 3.8 ve üzeri dışında bir şey kurmanız
gerekmez. Tarama sırasında internete bağlanmaz ve dosyalarınızı değiştirmez.

## License

[MIT](LICENSE)
