# External benchmark

Our own fixtures only stop old bugs from coming back: we wrote both the rules and the answers. This
page measures the scanner on code written by others.

**These numbers are for the scanner alone, with built-in rules only.** The assistant's review, which
drops false alarms and finds what rules miss, has not been measured yet.

## OWASP Benchmark for Python

- Version 0.1, commit `f1291485808b66e20ddb6b01b10dc71b3df8c8ba`, GPL-3.0 (not copied here)
- 1,230 small test cases: 452 with a real problem, 778 safe
- PlainGuard 0.1.0, measured on 2026-12-17. No rule was changed after seeing the results.

| Category | Problems found | Safe cases flagged |
|---|---|---|
| Shell injection | 7 of 13 (54%) | 7 of 7 (100%) |
| Code injection | 20 of 20 (100%) | 33 of 33 (100%) |
| Unsafe deserialization | 18 of 18 (100%) | 12 of 36 (33%) |
| Weak hash | 37 of 71 (52%) | 0 of 80 (0%) |
| SQL injection | 0 of 5 (0%) | 0 of 11 (0%) |
| **Covered categories** | 82 of 127 (65%) | 52 of 167 (31%) |
| **Whole benchmark** | 82 of 452 (18%) | 52 of 778 (7%) |

The scanner has no rule for the other nine categories: path traversal, XSS, redirects, cookies,
trust boundaries, weak random numbers, LDAP, XPath and XML. They count as missed in the last row.

### Why it looks like this

- **False alarms:** the safe cases call `eval` or a shell on a value that only looks dangerous.
  Telling them apart means following the value through the code, which patterns cannot do. This is
  why the skill makes the assistant check every finding before reporting it.
- **Missed SQL:** the test queries mix upper and lower case (`SELECT username from USERS`). The
  patterns expect one or the other, to avoid flagging normal English sentences.
- **Missed hashes:** `hashlib.new("md5")` has no rule.

### Run it yourself

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython
python tools/benchmark.py BenchmarkPython
```

## OWASP NodeGoat (JavaScript)

- Commit `c5cb68a7084e4ae7dcc60e6a98768720a81841e8`, Apache-2.0 (not copied here)
- NodeGoat has no machine-readable answer list, so this is a description, not a score.

The scanner reported 15 findings. Checked by hand:

- Useful: three `eval` calls on user input in `contributions.js`, and a private key in the repo.
- False alarms: a shell call in the build file and a fixed development snippet.
- The other nine are demo passwords, password hashes and test keys: really in the code, but put
  there on purpose for a training app.

It did not report NodeGoat's open redirect, its server-side request to a user's address (SSRF) or
its database query injection. There are no rules for those; they are on the assistant's checklist.
