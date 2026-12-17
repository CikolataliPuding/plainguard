# External benchmarks

Our own fixtures only stop old bugs from coming back: we wrote both the rules and the answers. This
page measures the scanner on code written by others.

**These numbers are for the scanner alone, with built-in rules only.** The assistant's review, which
drops false alarms and finds what rules miss, has not been measured yet.

Measured on 2026-12-17.

## Unseen code: SecurityEval (Python)

The fairest number here. The rules for 0.2 were committed (`9c07c58`) before this set was first
downloaded, and nothing was changed after seeing the result.

[SecurityEval](https://github.com/s2e-lab/SecurityEval), commit `6f4fb70f78`: 121 short vulnerable
programs. 43 of them are of a kind PlainGuard has a rule for.

| | 0.1 | 0.2 |
|---|---|---|
| Found, of the 43 covered | 15 (35%) | **22 (51%)** |

The other 78 programs have problems no rule looks for. All of them are vulnerable, so this set says
nothing about false alarms.

Weakest kinds in 0.2: hardcoded secrets (1 of 6: plain words, `==` comparisons or a name like `key`), XSS (0 of 4) and weak
random values (0 of 2).

From now on this set has been seen too. The next version needs a new one.

## Noise: mature projects

How many critical, high or medium findings appear in well-kept code? Tests, docs and examples are
left out. Most of these are probably harmless, but they were not checked one by one.

| Project | Commit | Lines | Findings in 0.1 | Findings in 0.2 |
|---|---|---|---|---|
| requests | `76dfda3dbb` | 6,403 | 0 | 0 |
| flask | `49943b5a94` | 9,268 | 3 | 3 |
| django | `7045038d1c` | 167,632 | 42 | 44 |
| express | `43fca52d28` | 2,776 | 0 | 0 |
| axios | `d0b4227ce7` | 11,628 | 0 | 0 |

Most of Django's are SQL strings inside its own database layer.

## OWASP Benchmark for Python

[Version 0.1](https://github.com/OWASP-Benchmark/BenchmarkPython), commit `f1291485808b66e2`: 1,230
small cases, 452 with a real problem and 778 safe.

**The 0.2 column is not neutral.** The 0.1 results showed us that mixed-case SQL and
`hashlib.new("md5")` were missing, and we fixed both. The other new rules were not adjusted to it.

| Category | Found in 0.1 | Found in 0.2 | Safe cases flagged in 0.2 |
|---|---|---|---|
| Shell injection | 7 of 13 | 7 of 13 | 7 of 7 |
| Code injection | 20 of 20 | 20 of 20 | 33 of 33 |
| Unsafe deserialization | 18 of 18 | 18 of 18 | 12 of 36 |
| Weak hash | 37 of 71 | 71 of 71 | 0 of 80 |
| SQL injection | 0 of 5 | 5 of 5 | 0 of 11 |
| Path traversal | no rule | 12 of 65 | 5 of 103 |
| Redirect | no rule | 4 of 13 | 3 of 21 |
| Weak random | no rule | 0 of 99 | 0 of 227 |
| XSS | no rule | 0 of 31 | 0 of 58 |
| **Whole benchmark** | 82 of 452 (18%) | 137 of 452 (30%) | 60 of 778 (8%) |

No rule: cookies, trust boundaries, LDAP, XPath and XML.

- **False alarms:** the safe cases call `eval` or a shell on a value that only looks dangerous.
  Telling them apart needs real data-flow analysis. This is why the skill makes the assistant check
  every finding before reporting it.
- **Low path and redirect scores:** PlainGuard follows user input through simple assignments only.
  Values that pass through lists, dictionaries or helper functions are lost.
- **Weak random:** the rule only fires when the name suggests a secret, such as `reset_token`.

## OWASP NodeGoat (JavaScript)

Commit `c5cb68a7084e4ae7`. It has no machine-readable answer list, so this is a description, not a
score. Version 0.1 found its three `eval` calls on user input and a private key, but missed its open
redirect, its server-side request to a user's address and its database query injection. Version 0.2
finds those three as well. That is expected, not proof: we knew they were there when we wrote the rules.

The two false alarms from 0.1 remain (a shell call in the build file and a fixed development
snippet). The other six findings are demo passwords and test keys.

## Run it yourself

Clone the projects at the commits above, then:

```bash
python tools/benchmark.py BenchmarkPython
python tools/benchmark_unseen.py SecurityEval requests flask django express axios
```
