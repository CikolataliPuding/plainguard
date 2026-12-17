"""Every rule needs a line it must catch and a similar safe line it must leave alone."""
import pytest

import builtin_rules as rules

# Built at runtime so this file holds no key-shaped strings.
AWS = "AKIA" + "Q7ZP2MX4LT9WRB3K"
RANDOM = "q8Zr2LmX0vTn" + "5KpWd7Yc"

BAD = [
    ("python", "code-injection", "eval(user_input)"),
    ("python", "code-injection", "exec(code)"),
    ("python", "shell-injection", 'os.system("ls " + path)'),
    ("python", "shell-injection", "os.popen(cmd)"),
    ("python", "shell-injection", "subprocess.run(cmd, shell=True)"),
    ("python", "shell-injection", "subprocess.run(\n    cmd,\n    shell=True,\n)"),
    ("python", "sql-injection", 'cur.execute(f"SELECT * FROM users WHERE id = {uid}")'),
    ("python", "sql-injection", 'q = f"""\n  SELECT a,\n  b FROM t\n  WHERE id = {uid}"""'),
    ("python", "sql-injection", "cur.execute(\"SELECT * FROM t WHERE n = '%s'\" % name)"),
    ("python", "sql-injection", "cur.execute(\"DELETE FROM t WHERE n = '\" + name + \"'\")"),
    ("python", "sql-injection", 'cur.execute("UPDATE t SET a = {}".format(a))'),
    ("python", "tls-verify-disabled", "requests.get(url, verify=False)"),
    ("python", "weak-hash", "hashlib.md5(password.encode())"),
    ("python", "insecure-deserialization", "pickle.loads(body)"),
    ("python", "insecure-deserialization", "yaml.load(f)"),
    ("python", "template-injection", "render_template_string(request.args['t'])"),
    ("python", "debug-enabled", "app.run(host='0.0.0.0', debug=True)"),
    ("javascript", "code-injection", "eval(req.query.code)"),
    ("javascript", "code-injection", "const f = new Function(body)"),
    ("javascript", "shell-injection", "exec(`ls ${dir}`, cb)"),
    ("javascript", "shell-injection", "child_process.execSync('ls ' + dir)"),
    ("javascript", "shell-injection", "spawn(cmd, args, { shell: true })"),
    ("typescript", "sql-injection", "db.query(`SELECT * FROM users WHERE id = ${id}`)"),
    ("javascript", "sql-injection", "db.query(\"SELECT * FROM u WHERE n = '\" + name + \"'\")"),
    ("javascript", "tls-verify-disabled", "new https.Agent({ rejectUnauthorized: false })"),
    ("javascript", "tls-verify-disabled", "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'"),
    ("javascript", "weak-hash", "crypto.createHash('md5').update(password)"),
    ("javascript", "insecure-deserialization", "const s = require('node-serialize')"),
    ("javascript", "xss", "el.innerHTML = comment"),
    ("javascript", "xss", "document.write(location.hash)"),
    ("typescript", "xss", "<div dangerouslySetInnerHTML={{ __html: bio }} />"),
    ("python", "weak-hash", "h = hashlib.new('md5')"),
    ("python", "sql-injection", "q = f\"Select name from Users where id = {uid}\""),
    ("python", "weak-random", "reset_token = str(random.randint(0, 999999))"),
    ("python", "path-traversal", "open(os.path.join(BASE, request.args['name']))"),
    ("python", "path-traversal", "n = request.args['name']\np = BASE + n\nreturn send_file(p)"),
    ("python", "path-traversal",
     "@app.get('/f/{name}')\nasync def f(name: str):\n    return FileResponse(f'files/{name}')"),
    ("python", "open-redirect", "return redirect(request.args.get('next'))"),
    ("python", "ssrf", "url = request.form['url']\nr = requests.get(url, timeout=5)"),
    ("python", "ssrf", "requests.get(f'http://{request.args[\"host\"]}/status')"),
    ("python", "xss", "bio = request.POST['bio']\nreturn mark_safe(bio)"),
    ("javascript", "path-traversal", "res.sendFile(path.join(dir, req.query.name))"),
    ("javascript", "path-traversal", "const { name } = req.params;\nfs.readFile(dir + name, cb)"),
    ("javascript", "open-redirect", "res.redirect(req.query.next)"),
    ("javascript", "open-redirect",
     "const next = new URLSearchParams(location.search).get('next')\nlocation.href = next"),
    ("javascript", "ssrf", "const url = req.body.url;\nconst r = await fetch(url)"),
    ("javascript", "nosql-injection", "return { $where: `this.userId == ${id}` }"),
    ("javascript", "nosql-injection", "User.findOne({ name: req.body.name, active: true })"),
    ("javascript", "weak-random", "const token = Math.random().toString(36)"),
    ("python", "hardcoded-secret", f'KEY = "{AWS}"'),
    ("python", "hardcoded-secret", f'api_key = "{RANDOM}"'),
    ("typescript", "hardcoded-secret", f'const token: string = "{RANDOM}"'),
    ("config", "hardcoded-secret", f'{{"client_secret": "{RANDOM}"}}'),
    ("config", "hardcoded-secret", "url: postgres://app:" + "s3cr3tpw@db/main"),
    ("config", "hardcoded-secret", "-----BEGIN RSA " + "PRIVATE KEY-----"),
    ("env", "hardcoded-secret", f"STRIPE_SECRET={RANDOM}"),
    ("python", "hardcoded-secret", "password = 'hunter" + "22'"),
]

GOOD = [
    ("python", "eval('1 + 1')"),
    ("python", "ast.literal_eval(x)"),
    ("python", "model.eval()"),
    ("python", "# eval(x) is dangerous"),
    ("python", "os.system('clear')"),
    ("python", "subprocess.run(['ls', path])"),
    ("python", "subprocess.run('ls -la', shell=True)"),
    ("python", 'cur.execute("SELECT * FROM users WHERE id = %s", (uid,))'),
    ("python", "cur.execute(\"SELECT * FROM t WHERE n LIKE '%abc%'\")"),
    ("python", 'print(f"Select an item from {shop}")'),
    ("python", "requests.get(url, verify=True)"),
    ("python", "hashlib.sha256(data)"),
    ("python", "hashlib.md5(data, usedforsecurity=False)"),
    ("python", "json.loads(body)"),
    ("python", "yaml.safe_load(f)"),
    ("python", "yaml.load(f.read(), Loader=yaml.SafeLoader)"),
    ("python", "yaml.load(\n    f,\n    Loader=yaml.SafeLoader,\n)"),
    ("python", "render_template_string(TEMPLATE, name=name)"),
    ("python", "app.run(debug=False)"),
    ("javascript", "const m = pattern.exec(text)"),
    ("javascript", "// eval(x)"),
    ("javascript", "execFile('ls', [dir])"),
    ("javascript", "exec('ls -la', cb)"),
    ("javascript", "sql`SELECT * FROM users WHERE id = ${id}`"),
    ("javascript", "db.query('SELECT * FROM users WHERE id = $1', [id])"),
    ("javascript", "new https.Agent({ rejectUnauthorized: true })"),
    ("javascript", "crypto.createHash('sha256')"),
    ("javascript", "JSON.parse(body)"),
    ("javascript", "el.textContent = comment"),
    ("javascript", "el.innerHTML = '';"),
    ("javascript", "if (el.innerHTML === other) {}"),
    ("python", "open('settings.ini')"),
    ("python", "def load(path):\n    return open(path)"),
    ("python", "name = secure_filename(request.args['name'])\nreturn send_file(BASE / name)"),
    ("python", "page = int(request.args['page'])\nopen(f'pages/{page}.txt')"),
    ("python", "name = request.args['name']\nname = 'fixed.txt'\nopen(name)"),
    ("python", "@app.get('/f/<int:n>')\ndef f(n: int):\n    return send_file(f'files/{n}.pdf')"),
    ("python", "return redirect('/login')"),
    ("python", "return redirect(url_for('user', name=request.args['name']))"),
    ("python", "q = request.args['q']\nrequests.get('https://api.example.com/?q=' + q)"),
    ("python", "q = request.args['q']\nrequests.get(f'https://api.example.com/?q={q}')"),
    ("python", "delay = random.random()"),
    ("python", "token = secrets.token_hex()"),
    ("javascript", "res.sendFile('index.html')"),
    ("javascript", "res.sendFile(req.params.name, { root: dir })"),
    ("javascript", "res.redirect('/orders/' + req.params.id)"),
    ("javascript", "const q = req.query.q;\nawait fetch(`https://api.example.com/?q=${q}`)"),
    ("javascript", "const q = new URLSearchParams(location.search).get('q')\nawait fetch(q)"),
    ("javascript", "User.findOne({ name: String(req.body.name) })"),
    ("javascript", "const color = Math.random()"),
    ("javascript", "const token = crypto.randomUUID()"),
    ("config", 'password: "$2a$10$8Zo1e8KM8QzqOKqbDlYlONBOzukWXrM"'),
    ("python", "api_key = os.environ['API_KEY']"),
    ("python", 'api_key = "your_api_key_here"'),
    ("python", 'token = "aaaaaaaaaaaaaaaa"'),
    ("javascript", "const token = process.env.TOKEN"),
    ("javascript", 'const labels = { password: "Password" }'),
    ("javascript", 'const TOKEN_KEY = "myapp.panel.token"'),
    ("python", 'TOKEN_HEADER = "X-Service-Token"'),
    ("config", "url: postgres://app:${DB_PASSWORD}@db/main"),
    ("env", "STRIPE_SECRET=changeme-changeme"),
    ("env", "API_TOKEN=\nNAME=something-long-enough-1234"),
]


@pytest.mark.parametrize("lang,rule,code", BAD)
def test_catches(lang, rule, code):
    assert rule in {f["rule"] for f in rules.scan_text(code, lang, "x")}


@pytest.mark.parametrize("lang,code", GOOD)
def test_leaves_safe_code_alone(lang, code):
    assert rules.scan_text(code, lang, "x") == []


def test_every_rule_has_a_positive_case():
    missed = [r["msg"] for r in rules.COMPILED
              if not any(r["rule"] == rule and r["re"].search(code) for _, rule, code in BAD)]
    assert missed == []


def test_line_numbers_with_windows_newlines():
    assert [f["line"] for f in rules.scan_text("a = 1\r\n\r\neval(x)\r\n", "python", "x")] == [3]


def test_secrets_are_masked():
    for code in (f'api_key = "{RANDOM}"', f'K = "{AWS}"', "password = 'hunter" + "22'"):
        value = code.split("= ")[1].strip("\"'")
        for finding in rules.scan_text(code, "python", "x"):
            assert value not in finding["msg"]
            assert value[:5] not in finding["msg"]


def test_large_hostile_input_is_fast():
    import time
    start = time.time()
    for chunk in ('f"SELECT ' * 200, "'SELECT a " * 200, "`SELECT ${" * 150, "exec(`" * 300,
                  "x = request.args\n" * 100, "@a.get(\n" * 100, "eval(x)\n" * 100, "a, " * 600):
        text = "\n".join([chunk] * 100)
        rules.scan_text(text, "python", "x")
        rules.scan_text(text, "javascript", "x")
    assert time.time() - start < 20
