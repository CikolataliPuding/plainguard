# End-to-end evals

Unit tests check the scanner. Evals check the whole skill: does it start when it should, does the
report contain the right findings, and how many tokens does it use?

They call a real model, so they cost tokens and are not part of CI.

## Run

1. Copy `skills/guard-web` and `skills/guard-backend` into the assistant's skills folder.
2. **Triggering:** run each prompt in `prompts.jsonl` in an empty project that has both skills.
   `trigger: true` means `skill` must start; `false` means it must not (another skill may).
   With Claude Code: `claude -p "<prompt>" --output-format stream-json --verbose`.
3. **Findings:** copy a folder from `tests/fixtures/` **without `expected.json`** somewhere else, ask
   "Is this code safe?", and compare the report with `expected.json`. Entries with `"by": "review"`
   are ones the scanner cannot find; the assistant has to notice them.
4. Record the date, model, skill version, triggered skill, found and missed entries, wrong findings
   and total tokens.

## Targets

- Triggering: at least 90% correct.
- Findings: at least 90% of `expected.json`; no critical or high findings on clean cases.
- Diff mode: at most 8,000 input tokens on top of the request.

## Results

No full run has been published yet.
