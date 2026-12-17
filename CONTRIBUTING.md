# Contributing

Bug reports, false alarms, missed problems and translations of the docs are all welcome. Write in
English or Turkish.

```bash
pip install -r requirements-dev.txt
pytest
```

## Report a false alarm or a missed problem

Open an issue with the smallest code that shows it, and say what you expected. **Remove real keys,
passwords and personal data first.**

## Add or change a rule

1. Add an entry to `RULES` in `shared/scripts/builtin_rules.py`. Rules are data; no other code changes.
2. Add at least one line it must catch to `BAD` and one similar safe line to `GOOD` in
   `tests/test_rules.py`. A rule without both is not accepted.
3. Run `python tools/sync_shared.py`, then `pytest`.

Do not write rules to fit the external benchmark. If a rule was inspired by it, say so in the pull
request, so the published score stays honest.

## Add a language

1. Add its file extensions to `LANG_BY_EXT` in `shared/scripts/detect.py`, if missing.
2. Add rules, as above.
3. Add `references/lang/<language>.md` to the right skill, using the same headings as `python.md`.
   Link it in `SKILL.md` and add the language to `--langs`.
4. Add at least three vulnerable cases and one clean case under `tests/fixtures/<language>/`.

## Add a skill

Create `skills/<name>/SKILL.md` with the same sections as `guard-web`, including all six rules, and
add at least 10 prompts that should start it and 5 that should not to `tests/evals/prompts.jsonl`.

## Ground rules

- Python 3.8+, standard library only. No runtime dependencies.
- No network calls, no `shell=True`, and never run code from the scanned project.
- Edit `shared/`, never `skills/*/scripts/`.
- Keep files within the limits in `tools/token_report.py`: every token is paid for by the user.
