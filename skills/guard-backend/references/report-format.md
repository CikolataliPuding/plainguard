# Report format

Write the report in the language the user wrote in. Translate every heading and label, including
"Scan coverage", "Technical details" and "found by". Keep only rule ids, CWE and OWASP in English. Start with the summary: no preamble before it, nothing after the report.

## Template

```
## Summary
🔴 <n> critical · 🟠 <n> high · 🟡 <n> medium · ⚪ <n> low
<One sentence: what to do first.>

## 🔴 Critical
### 1. <Plain-language title> (<short technical name>)
📍 path/to/file.ext:LINE
**What could happen:** <1–2 sentences: who does what, and what the user loses. No jargon.>
**How to fix:**
❌ <current code, at most 3 lines>
✅ <fixed code, at most 6 lines>
<details><summary>Technical details</summary>CWE-xx · OWASP Axx · found by: builtin (confirmed)</details>

## ⚪ Low
- <file:line>: <issue> → <fix>   (one line each, at most 5)

## Scan coverage
Ran: builtin · Not installed: semgrep, gitleaks (optional) · Scope: changes vs. HEAD, 12 files
⚠️ Turned off by `.plainguard.json`: rule `weak-hash`, path `legacy/`
```

## Rules

- Order by severity, and number findings across sections. Leave out empty sections and zero counts.
- Count only what you kept after checking, never the script's raw numbers.
- Put code in fenced blocks. Give a fix that fits the user's framework and can be pasted in.
- Use table, column and function names that exist in the project; search for them if needed. If
  you cannot find one, say which name the user has to fill in.
- Report only what you saw in the code. If something important lives in a file you did not read,
  such as the login page, say it was not checked; do not call it missing.
- Same problem in several places: one entry that lists every location.
- "Found by": the script's `src` plus `(confirmed)`, or `manual review` for your own findings.
  If you are not sure of a CWE or OWASP number, leave it out.
- Depth: if the user seems new to this, use up to 3 sentences for "What could happen" and explain
  any term you need. If they are an expert, use one.
- **Secrets:** never show the real line. Write ❌ with the masked value, show reading it from the
  environment in ✅, and tell the user to revoke and replace the key: deleting it from the code
  is not enough, because it stays in the git history.

## Scan coverage

Always include it.

- `base` is `none`: nothing had changed, so **nothing was scanned**. Say that, offer a full scan,
  and leave out the rest of the report. Never call this "no issues found".
- `cfg` is present: add the ⚠️ line with everything it lists.
- `truncated`, `long_lines_skipped` or a tool in `skipped`: mention it in a few words.
- The scripts could not run: say the review was done by reading only.

## When nothing significant is found

One short paragraph plus the coverage line. Say "no significant issues found in the scanned
files". Never say the code is secure.
