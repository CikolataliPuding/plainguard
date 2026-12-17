# Severity

The script's level is a starting point. Change it when the code around the finding says otherwise.

| Level | Meaning | Examples |
|---|---|---|
| 🔴 Critical | Anyone on the internet can take over the system or read everyone's data, with no login | live key in the repo, SQL injection on a public page, remote code execution |
| 🟠 High | Serious harm, but it needs a login, a click or some luck | stored XSS, reading another user's records by changing an id, shell command from an admin form |
| 🟡 Medium | Limited harm, or only together with another weakness | debug mode in production, missing rate limit on login |
| ⚪ Low | Good practice; no realistic attack today | MD5 for a cache key |

## Move it up
- The value comes straight from a request and no login is needed.
- It touches passwords, payments, health data or admin rights.

## Move it down
- Only developers can reach it: a local script, a build step, a test.
- The value is checked against a fixed list first.

## Drop it
- The value is a constant, or an attacker can never control it.
- It is a placeholder or a fake key in a test.
- You cannot describe who would do what, and what would go wrong.
