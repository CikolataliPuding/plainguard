# Web checklist: what scripts miss

Check only what is in scope. Skip the parts that do not apply.

## Who is allowed to do this?
- Does every API route, server action and socket handler check the login **on the server**?
  Hiding a button is not protection.
- Does it check that the record belongs to this user? Try it in your head: what if I change the
  `id` in the address to someone else's?
- Is the role, price, discount or user id taken from the browser? It must come from the session
  or the database.
- Does an update copy the whole request body into the database (`update(req.body)`)? A user could
  set `isAdmin` themselves.

## Where does outside data end up?
- In HTML: a raw HTML API, or a link whose address could start with `javascript:`.
- In a file path: `../` can leave the folder.
- In a URL the server fetches: it could reach internal services (SSRF).
- In a redirect: `?next=` could send people to a fake login page.
- In a database query object: `{ name: req.body.name }` with MongoDB accepts `{ "$ne": null }`.

## Login and sessions
- Are cookies `httpOnly`, `secure` and `sameSite`? Is the session renewed after login?
- Are tokens kept in `localStorage`? One XSS bug then steals the account.
- Is a JWT verified with a fixed algorithm, and does it expire? `decode` does not verify.
- Is there a limit on login, reset and sign-up attempts?
- Can another site trigger a state change (CSRF) where cookies log the user in?

## What reaches the browser?
- Secrets in frontend code or in public variables: `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`.
- API answers with more fields than the page shows, such as password hashes or emails.
- Error pages that show stack traces.

## Server settings
- CORS that repeats any origin while allowing credentials.
- Uploads with no limit on size or type, or served from the same domain as the app.
- `postMessage` listeners that do not check `event.origin`.

## Business rules
- Can a step be skipped, repeated or sent twice at once: coupon, payment, vote?
- Are negative or huge amounts refused?
