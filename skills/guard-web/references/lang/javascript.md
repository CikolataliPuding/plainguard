# JavaScript: browser checks

## High-risk APIs
- `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` → runs an attacker's script →
  `textContent`, or DOMPurify when HTML is really needed
- `eval`, `new Function`, `setTimeout("text")` → runs any code → `JSON.parse`, a lookup table
- `location = value`, `<a href={value}>` → `javascript:` addresses run code → allow only
  `http:` and `https:`
- `postMessage(data, "*")` → any site can read it → name the target origin
- `addEventListener("message", ...)` without an `event.origin` check → any site can send commands
- `localStorage` for login tokens → stolen by any XSS → `httpOnly` cookie
- `<script src>` from another site without `integrity` → that site controls your page

## Framework notes
- **React:** `{value}` is safe. Check `dangerouslySetInnerHTML`, `href`/`src` from users, and
  refs that set `innerHTML`.
- **Vue:** `{{ value }}` is safe. Check `v-html` and templates built from user text.
- **Svelte:** `{value}` is safe. Check `{@html value}`.
- **Angular:** safe by default. Check every `bypassSecurityTrust...` call.

## Common false positives
- `innerHTML` set to a constant, an empty string, or the output of DOMPurify.
- `dangerouslySetInnerHTML` with content built by the project itself, such as its own Markdown files.
- Public keys meant for the browser: Firebase web config, Stripe `pk_` keys, map keys. Suggest
  limiting them to the site's domain instead.

## Fix snippets
```js
el.textContent = comment;
```
```js
el.innerHTML = DOMPurify.sanitize(html);
```
```js
const url = new URL(value, location.origin);
if (!["http:", "https:"].includes(url.protocol)) throw new Error("Invalid link");
```
