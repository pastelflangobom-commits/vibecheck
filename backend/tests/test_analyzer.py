"""Testes do motor de análise.  Rode com:  python -m unittest discover -s tests -v

Cada caso é um par: o que DEVE ser achado e o que NÃO pode virar falso positivo.
"""
import json
import os
import sys
import tempfile
import textwrap
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from analyzer import analisar_diretorio  # noqa: E402

# Segredos de teste montados por concatenação para não disparar scanners sobre este próprio arquivo.
GH_TOKEN = "gh" + "p_" + "aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"
AWS_KEY = "AK" + "IA" + "Z3MQ7XPLR5TVN2KB"


def montar_repo(arquivos: dict) -> str:
    raiz = tempfile.mkdtemp(prefix="vc_test_")
    for rel, conteudo in arquivos.items():
        caminho = os.path.join(raiz, rel)
        os.makedirs(os.path.dirname(caminho), exist_ok=True)
        with open(caminho, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(conteudo))
    return raiz


def rodar(arquivos: dict, http=None) -> dict:
    raiz = montar_repo(arquivos)
    return analisar_diretorio(raiz, rede=http is not None, semgrep=False, trufflehog=False, http=http)


def regras(res: dict) -> set:
    return {a["regra"] for a in res["achados"]}


class Seguranca(unittest.TestCase):
    def test_symlink_nao_e_seguido(self):
        raiz = montar_repo({"ok.py": "x = 1\n"})
        segredo = tempfile.NamedTemporaryFile("w", delete=False, suffix=".py")
        segredo.write(f'K = "{AWS_KEY}"\n'); segredo.close()
        os.symlink(segredo.name, os.path.join(raiz, "link.py"))
        res = analisar_diretorio(raiz, rede=False, semgrep=False, trufflehog=False)
        self.assertEqual(res["achados"], [], "um symlink para arquivo do servidor não pode ser lido")

    def test_evidencia_nunca_contem_segredo_completo(self):
        res = rodar({"a.py": f'KEY = "{AWS_KEY}"\n'})
        blob = json.dumps(res)
        self.assertNotIn(AWS_KEY, blob)


class Segredos(unittest.TestCase):
    def test_verdadeiros_positivos(self):
        res = rodar({
            "a.py": f'K = "{AWS_KEY}"\n',
            "b.js": f'const t = "{GH_TOKEN}";\n',
            "cfg.py": 'DB_PASSWORD = "Xk9#mP2vL8qZ"\n',
            "chave.pem": "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA3Tz2mr7SZiAMfQyuvBjrW4Ebl8mC3WdW5kzcxwx9\n",
            ".env": "STRIPE_SECRET_KEY=Zq81mXk3Lp9TvR7sW2aB\nPORT=8000\n",
        })
        r = regras(res)
        for esperado in ("SEC-AWS-ACCESS-KEY", "SEC-GITHUB-TOKEN", "SEC-HARDCODED", "SEC-PRIVATE-KEY"):
            self.assertIn(esperado, r)
        self.assertGreaterEqual(res["metricas"]["segredos_expostos"], 5)

    def test_falsos_positivos(self):
        res = rodar({
            "a.py": '''
                token = secrets.token_urlsafe(32)
                password_hash = hash_password(dados.senha)
                SESSION_COOKIE = "vibecheck_session"
                API_KEY = "your-api-key-here"
                API_TOKEN = os.getenv("API_TOKEN", "abcdef123456789012345")
                max_tokens = "1200000000000"
                K = "AKIAIOSFODNN7EXAMPLE"
                senha: str = Field(min_length=8, max_length=128)
            ''',
            "i18n.js": 'const t = { senha: "Digite sua senha", password: "passwordLabel" };\n',
            "tests/test_x.py": 'PASSWORD = "Xk9#mP2vL8qZ"\n',
            ".env.example": "API_KEY=Zq81mXk3Lp9TvR7sW2aB\n",
            "README.md": 'export API_KEY="Zq81mXk3Lp9TvR7sW2aB"\n',
            "c.py": 'U = "postgresql://postgres:postgres@localhost:5432/db"\n',
        })
        self.assertEqual(res["achados"], [], [a["regra"] + ":" + a["arquivo"] for a in res["achados"]])


class SastPython(unittest.TestCase):
    def test_verdadeiros_positivos(self):
        res = rodar({"app.py": '''
            import subprocess, pickle, yaml, requests, hashlib, random
            from fastapi import FastAPI
            from fastapi.responses import HTMLResponse
            app = FastAPI()

            @app.get("/u")
            def u(name: str):
                cur.execute("SELECT * FROM u WHERE n='%s'" % name)
                subprocess.run("ping " + name, shell=True)
                return HTMLResponse(content=f"<p>{name}</p>")

            def f(expr, b, s, password):
                eval(expr)
                pickle.loads(b)
                yaml.load(s, Loader=yaml.Loader)
                requests.get("https://x", verify=False)
                token = random.randint(1, 999999)
                return hashlib.md5(password.encode()).hexdigest()
        '''})
        for esperado in ("PY-SQLI", "PY-CMD-INJECTION", "PY-XSS", "PY-EVAL", "PY-DESERIAL", "PY-YAML-LOAD", "PY-TLS", "PY-WEAK-RANDOM", "PY-WEAK-HASH"):
            self.assertIn(esperado, regras(res), esperado)

    def test_falsos_positivos(self):
        res = rodar({"app.py": '''
            import ast, html, subprocess, pickle, yaml, requests, hashlib, secrets
            from fastapi.responses import HTMLResponse
            model.eval()
            x = ast.literal_eval(s)
            y = eval("1+1")
            subprocess.run("ls -la", shell=True)
            subprocess.run(["ls", arg])
            T = "users"

            def f(c, uid, ids):
                c.execute("SELECT * FROM users WHERE id = ?", (uid,))
                ph = ",".join("?" * len(ids))
                c.execute(f"SELECT * FROM t WHERE id IN ({ph})", ids)
                c.execute(f"SELECT * FROM {T}")
                return conn.execute(_sql(sql), params)

            yaml.safe_load(s)
            m = pickle.load(open("model.pkl", "rb"))
            requests.get("https://x", verify=True)
            token = secrets.token_urlsafe(32)
            checksum = hashlib.md5(data).hexdigest()

            @app.post("/r")
            def r(dados: dict):
                return HTMLResponse(content=f"<p>{html.escape(str(dados.get('x')))}</p>")

            @app.post("/s")
            def s(dados):
                url = validar_repo_url(dados.repo_url)
                Repo.clone_from(url, "/tmp/x")
        '''})
        self.assertEqual(res["achados"], [], [(a["regra"], a["linha"]) for a in res["achados"]])

    def test_testes_nao_sao_analisados_como_producao(self):
        res = rodar({"tests/test_a.py": "def test():\n    eval(user)\n"})
        self.assertEqual(res["achados"], [])


class SastJS(unittest.TestCase):
    def test_verdadeiros_positivos(self):
        res = rodar({"server.js": '''
            const cp = require("child_process");
            app.get("/p", (req, res) => { cp.exec("ping " + req.query.h); });
            app.get("/u", (req, res) => { db.query(`SELECT * FROM u WHERE id = ${req.params.id}`); });
            app.use(session({ secret: "keyboard cat" }));
            app.use(cors({ origin: "*", credentials: true }));
            const t = jwt.sign({ id: 1 }, "mysecret");
            const q = new URLSearchParams(location.search).get("q");
            el.innerHTML = `<h1>${q}</h1>`;
        '''})
        for esperado in ("JS-CMD-INJECTION", "JS-SQLI", "JS-SESSION-SECRET", "JS-CORS", "JS-JWT-HARDCODED", "JS-DOM-XSS"):
            self.assertIn(esperado, regras(res), esperado)

    def test_falsos_positivos(self):
        res = rodar({"app.js": '''
            function escapeHtml(s) { return s; }
            // eval(x); el.innerHTML = a + b;
            el.innerHTML = `<p>${escapeHtml(u.name)}</p><span>${list.length}</span>`;
            el.innerHTML = `${items.map(i => `<li>${escapeHtml(i.n)}</li>`).join("")}${ok ? `<b>${escapeHtml(x)}</b>` : ""}`;
            el.innerHTML = `<div>${avatarHtml}</div>`;
            db.query("SELECT * FROM u WHERE id = $1", [req.params.id]);
            eval("1+1");
            model.eval(x);
            app.use(cors({ origin: "https://app.com", credentials: true }));
            const t = jwt.sign({ id: 1 }, process.env.JWT_SECRET);
            res.sendFile(path.join(__dirname, path.basename(req.params.name)));
            const r = await prisma.$queryRaw`SELECT * FROM u WHERE id = ${id}`;
            el.textContent = "a" + b;
        '''})
        self.assertEqual(res["achados"], [], [(a["regra"], a["linha"]) for a in res["achados"]])


class Config(unittest.TestCase):
    def test_verdadeiros_positivos(self):
        res = rodar({
            "Dockerfile": "FROM python:3.11\nRUN curl https://x.sh | sh\nCMD [\"python\"]\n",
            "docker-compose.yml": "services:\n  db:\n    privileged: true\n    environment:\n      POSTGRES_PASSWORD: postgres\n    volumes:\n      - /var/run/docker.sock:/var/run/docker.sock\n",
            ".github/workflows/ci.yml": ("on: pull_request_target\njobs:\n  b:\n    steps:\n"
                                         "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
                                         "      - run: echo \"${{ github.event.issue.title }}\"\n"),
            "infra/main.tf": 'resource "aws_security_group" "s" {\n  ingress {\n    from_port = 22\n    to_port = 22\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n',
        })
        for esperado in ("DOCKER-CURL-SH", "DOCKER-ROOT", "COMPOSE-PRIVILEGED", "COMPOSE-DOCKER-SOCK", "COMPOSE-DEFAULT-CRED",
                         "GHA-PWN-REQUEST", "GHA-SCRIPT-INJECTION", "TF-OPEN-INGRESS"):
            self.assertIn(esperado, regras(res), esperado)

    def test_falsos_positivos(self):
        res = rodar({
            "Dockerfile": "FROM python:3.11-slim AS base\nFROM base\nRUN useradd -m app\nUSER app\nCMD [\"python\"]\n",
            "docker-compose.yml": "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: ${DB_PASSWORD}\n",
            ".github/workflows/ci.yml": "on: pull_request\njobs:\n  b:\n    steps:\n      - run: echo \"${{ github.sha }}\"\n",
        })
        self.assertEqual(res["achados"], [], [(a["regra"], a["arquivo"]) for a in res["achados"]])


class Dependencias(unittest.TestCase):
    def setUp(self):
        from analyzer import dependencias
        dependencias._CACHE.clear()

    @staticmethod
    def http_falso(inexistentes=(), cves=None, offline=False):
        cves = cves or {}

        def http(url, dados=None, headers=None, timeout=6):
            if offline:
                return None, None
            if "pypi.org/pypi/" in url or "registry.npmjs.org/" in url:
                nome = url.rstrip("/").split("/")[-1] if "pypi.org" not in url else url.split("/pypi/")[1].split("/")[0]
                return (404, None) if nome in inexistentes else (200, b"{}")
            if url.endswith("/v1/querybatch"):
                qs = json.loads(dados)["queries"]
                return 200, json.dumps({"results": [{"vulns": [{"id": cves[q["package"]["name"]]}]} if q["package"]["name"] in cves else {} for q in qs]}).encode()
            if "/v1/vulns/" in url:
                vid = url.rsplit("/", 1)[1]
                return 200, json.dumps({"id": vid, "aliases": ["CVE-2024-0001"], "summary": "Falha grave de teste",
                                        "database_specific": {"severity": "HIGH"},
                                        "affected": [{"package": {"name": next(n for n, i in cves.items() if i == vid), "ecosystem": "PyPI"}, "ranges": [{"events": [{"fixed": "9.9.9"}]}]}]}).encode()
            return None, None
        return http

    def test_pacote_alucinado_e_cve(self):
        res = rodar({"requirements.txt": "requests==2.0.0\nflask-super-magico==1.0\n"},
                    http=self.http_falso(inexistentes={"flask-super-magico"}, cves={"requests": "GHSA-test-0001"}))
        r = regras(res)
        self.assertIn("DEP-INEXISTENTE", r)
        self.assertIn("DEP-CVE", r)
        self.assertEqual(res["metricas"]["pacotes_alucinados"], 1)
        cve = next(a for a in res["achados"] if a["regra"] == "DEP-CVE")
        self.assertEqual(cve["gravidade"], "ALTA")
        self.assertIn("9.9.9", cve["mensagem"])

    def test_rede_fora_nunca_vira_pacote_inexistente(self):
        res = rodar({"requirements.txt": "flask-super-magico==1.0\n"}, http=self.http_falso(offline=True))
        self.assertNotIn("DEP-INEXISTENTE", regras(res))
        self.assertEqual(res["metricas"]["scanners"]["registros_pacotes"], "indisponivel")

    def test_indice_privado_e_pacote_local_nao_sao_alucinados(self):
        res = rodar({
            "requirements.txt": "--extra-index-url https://pypi.interna.corp/simple\nlib-interna==1.0\n",
            "svc/requirements.txt": "meu_pacote_local\n",
            "meu_pacote_local/__init__.py": "",
            "web/package.json": json.dumps({"name": "web", "dependencies": {"@corp/ui": "1.2.3", "webapp-core": "file:../core"}}),
        }, http=self.http_falso(inexistentes={"lib-interna", "meu-pacote-local", "@corp/ui", "ui"}))
        self.assertNotIn("DEP-INEXISTENTE", regras(res), res["achados"])

    def test_lockfile_npm_transitiva(self):
        lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.0", "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.0.tgz"}}}
        res = rodar({"package-lock.json": json.dumps(lock)}, http=self.http_falso(cves={"lodash": "GHSA-lodash"}))
        self.assertIn("DEP-CVE", regras(res))


class Pontuacao(unittest.TestCase):
    def test_repo_limpo_tem_100(self):
        res = rodar({"app.py": "def soma(a, b):\n    return a + b\n"})
        self.assertEqual(res["metricas"]["pontuacao_seguranca"], 100)

    def test_retornos_decrescentes(self):
        arquivos = {f"m{i}.py": "def f(x):\n    eval(x)\n" for i in range(30)}
        res = rodar(arquivos)
        self.assertGreater(res["metricas"]["pontuacao_seguranca"], 0)


if __name__ == "__main__":
    unittest.main()
