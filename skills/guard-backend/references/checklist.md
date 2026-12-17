# Backend checklist: what scripts miss

Check only what is in scope. Skip the parts that do not apply.

## Who is allowed to do this?
- Does every endpoint check the login? Look for new routes without the decorator or dependency
  their neighbours have.
- Does it check that the record belongs to this user? Try it in your head: what if I change the
  `id` to someone else's?
- Are admin actions checked on the server for every request, not only in the menu?
- Is the role, price or user id taken from the request? It must come from the session or database.
- Can a request set fields it should not, such as `is_admin` or `balance`?

## Where does outside data end up?
- In a file path: `../` or an absolute path can leave the folder. Check uploads and archives too.
- In a URL the server fetches: it could reach internal services or cloud metadata (SSRF).
- In a redirect, an email header or a log line.
- In a query's column or sort order: placeholders do not work there, so it needs a fixed list.

## Login and secrets
- Are passwords stored with argon2, bcrypt or scrypt?
- Are reset tokens random (`secrets`, not `random`), short-lived and usable once?
- Is a JWT verified with a fixed algorithm, and does it expire?
- Is there a limit on login and reset attempts?
- Does the answer reveal whether an email is registered?
- Are passwords, tokens or personal data written to logs?

## Two requests at once
- "Check, then change" without a lock or transaction: balance, stock, coupon, seat.
- Does a retried job or webhook charge or send twice?
- Is a webhook's signature checked before its content is used?

## Failure
- Does an error path let the request through? `except: pass` around a permission check does.
- Do users see stack traces or database messages?
- Do outgoing calls have a timeout? Is there a limit on upload size and page size?

## Business rules
- Are negative, zero or huge amounts refused?
- Can a step be skipped or done in the wrong order?
