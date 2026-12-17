# Python: backend checks

## High-risk APIs
- `eval`, `exec` → runs any code → `ast.literal_eval`, or a dict of allowed actions
- `os.system`, `shell=True` → runs extra commands → `subprocess.run([...])` with a list
- SQL built with f-string, `%`, `+` → reads or deletes data → placeholders
- `pickle`, `marshal`, `yaml.load` → runs code while loading → `json`, `yaml.safe_load`
- `render_template_string(user_text)` → runs code → a fixed template plus variables
- `verify=False` → traffic can be read or changed → remove it; pass `verify="ca.pem"` for a private CA
- `random` for tokens → can be guessed → `secrets.token_urlsafe()`
- `open(base / name)` with a user's name → reads other files → resolve, then check the parent
- `tarfile.extractall` → writes outside the folder → `filter="data"`
- `assert user.is_admin` → removed under `python -O` → `if ...: raise`

## Framework notes
- **Django:** the ORM is safe; check `raw()`, `extra()`, `RawSQL`, `mark_safe`, `|safe`,
  `@csrf_exempt`, `DEBUG = True`, `ModelForm` with `fields = "__all__"`.
- **Flask:** no login or CSRF protection by default. Check `debug=True`, a hardcoded
  `SECRET_KEY`, and `send_file` with a user's path (`send_from_directory` is safe).
- **FastAPI:** each route needs its own `Depends(...)` or a protected router. Without
  `response_model`, internal fields can leak. `allow_origins=["*"]` is unsafe with credentials.

## Common false positives
- An f-string in SQL where the inserted part is a constant, a fixed list, or only `?` marks.
- MD5 or SHA-1 for cache keys or file checksums.
- `pickle` on files only the app itself writes, in a place nobody else can write to.
- `shell=True` with a fixed command. Test files and local scripts.

## Fix snippets
```python
cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))  # sqlite3 uses ? instead of %s
```
```python
path = (BASE / name).resolve()
if BASE.resolve() not in path.parents:
    abort(404)
```
```python
invoice = Invoice.query.filter_by(id=invoice_id, owner_id=current_user.id).first_or_404()
```
