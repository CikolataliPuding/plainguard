# Security policy

## Report a problem in PlainGuard

Please do not open a public issue. Use **Security → Report a vulnerability** on the repository page.
Only the maintainer can see it. The latest release is the only supported version.

Especially interesting:

- A scanned project that makes PlainGuard run code, read files outside the project or use the network.
- A secret that shows up unmasked in the output.
- A project that hides findings without this being shown in the report.

A missed problem or a false alarm is not a vulnerability; open a normal issue for those.

## Known limits

- PlainGuard calls `git` inside the scanned project. Git can run programs named in a project's own
  `.git/config`. `git clone` never copies that file, but an archive can contain one. Do not scan a
  `.git` folder you received from someone you do not trust.
- Only known kinds of secrets are masked. Quoted code can contain others.
- The assistant reads parts of your code, so your AI provider's privacy terms apply to them.
