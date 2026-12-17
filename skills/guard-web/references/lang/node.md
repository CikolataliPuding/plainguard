# Node: server checks

## High-risk APIs
- `exec`, `execSync`, `shell: true` → runs extra commands → `execFile("cmd", [args])`
- SQL with `${}` or `+` → reads or deletes data → `$1` or `?` placeholders
- `path.join(dir, name)` with a user's name → `../` leaves the folder → resolve, then compare
- `fetch(userUrl)` → reaches internal services → fixed list of hosts; refuse private addresses
- `res.redirect(req.query.next)` → leads to fake pages → only paths inside the site
- `jwt.decode` → does not check the signature → `jwt.verify(token, key, { algorithms: ["HS256"] })`
- `createHash("md5")` for passwords → cracked quickly → `argon2`, `bcrypt` or `crypto.scrypt`
- `Math.random()` for tokens → can be guessed → `crypto.randomUUID()`, `crypto.randomBytes`
- Deep merge of user JSON → prototype pollution → check the fields with a schema first

## Framework notes
- **Express:** nothing is protected by default. The order of `app.use` matters: routes defined
  before the login middleware are public. Check `cors({ origin: true, credentials: true })`.
- **Next.js:** every API route and every `"use server"` function is a public endpoint and must check
  the login itself; do not rely on middleware alone. Values passed to client components reach
  the browser.
- **Prisma, Drizzle, Knex:** safe by default. Check `$queryRawUnsafe`, `sql.raw`, `knex.raw(text + x)`.
- **Mongoose:** turn values into strings before using them in a filter.

## Common false positives
- `` sql`...${x}` `` and `` Prisma.sql`...` ``: tagged templates use placeholders.
- `regex.exec(text)` is not a shell call.
- Shell commands in build scripts with fixed text.

## Fix snippets
```js
execFile("convert", [inputPath, outputPath], done);
```
```js
const full = path.resolve(dir, name);
if (!full.startsWith(path.resolve(dir) + path.sep)) return res.sendStatus(404);
```
```js
const order = await db.order.findFirst({ where: { id, userId: session.user.id } });
```
