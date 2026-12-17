# TypeScript: extra checks

Read together with `javascript.md` or `node.md`. Types disappear when the code runs, so they
protect nothing at the edges of the app.

## High-risk patterns
- `req.body as User`, `await res.json() as T` → nothing is checked → parse with a schema (zod, valibot)
- `any`, `as unknown as T`, `@ts-ignore` next to login or query code → hides mistakes → narrow the type
- `value!` on a session or user → crashes or lets the request through → check it and return 401
- Schema that keeps unknown fields, then `update(data)` → a user can set `role` → `.strict()` or
  pick the allowed fields
- `if (role !== "admin")` with a misspelled role typed as `string` → use a union type

## Framework notes
- **NestJS:** use `ValidationPipe({ whitelist: true })`, or extra fields pass through. Check that new
  controllers have a guard.
- **tRPC:** `publicProcedure` needs no login. Check that changes use a protected one.
- **Next.js server actions:** arguments come from the browser even when they are typed.
- **Angular:** see `javascript.md`.

## Common false positives
- `any` or `as` in tests, build files and type-only code.
- `as const`, and casts on values the app created itself.

## Fix snippets
```ts
const Body = z.object({ name: z.string().max(100) }).strict();
const data = Body.parse(await req.json());
```
```ts
const session = await auth();
if (!session?.user) return new Response("Unauthorized", { status: 401 });
```
