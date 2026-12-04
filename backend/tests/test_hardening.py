"""Testes de hardening: URL/SSRF, clone isolado, limitador, relatório e banco SQLite.
Rode com:  python -m unittest discover -s tests -v"""
import os, socket, subprocess, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import repo_utils
from repo_utils import validar_repo_url, RepoInvalido, LimitadorScans, LimiteExcedido, clonar_repositorio, RepoErro
from relatorio import montar_relatorio_html


def dns(ip):
    return lambda host, port, type=None: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


class ValidacaoUrl(unittest.TestCase):
    def test_aceita_urls_legitimas(self):
        self.assertEqual(validar_repo_url("https://github.com/acme/app.git", dns("140.82.112.3")), "https://github.com/acme/app.git")
        self.assertEqual(validar_repo_url("https://github.com/acme/app/", dns("140.82.112.3")), "https://github.com/acme/app")
        validar_repo_url("https://gitlab.com/grupo/sub/projeto", dns("172.65.251.78"))

    def test_bloqueia_ataques(self):
        ruins = [
            "file:///etc/passwd", "http://github.com/a/b", "ext::sh -c touch% /tmp/pwn", "git@github.com:a/b.git",
            "https://user:pass@github.com/a/b", "https://github.com:8443/a/b", "https://github.com/a/b?x=1",
            "https://github.com/../etc", "https://github.com/a", "https://evil.com/a/b", "https://github.com.evil.com/a/b",
            "https://github.com/-upload-pack=x/b", "https://github.com/a/b c", "", "https://github.com/a/b\nfoo",
            "https://127.0.0.1/a/b", "https://169.254.169.254/a/b",
        ]
        for u in ruins:
            with self.assertRaises(RepoInvalido, msg=u):
                validar_repo_url(u, dns("140.82.112.3"))

    def test_dns_apontando_para_rede_interna(self):
        for ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "192.168.1.10", "::1"):
            with self.assertRaises(RepoInvalido, msg=ip):
                validar_repo_url("https://github.com/a/b", dns(ip))

    def test_allowlist_configuravel(self):
        os.environ["VIBECHECK_ALLOWED_GIT_HOSTS"] = "*"
        try:
            validar_repo_url("https://git.empresa.com/a/b", dns("8.8.8.8"))
            with self.assertRaises(RepoInvalido):
                validar_repo_url("https://git.empresa.com/a/b", dns("10.1.1.1"))
        finally:
            del os.environ["VIBECHECK_ALLOWED_GIT_HOSTS"]


class Clone(unittest.TestCase):
    def test_clone_local_so_funciona_se_protocolo_for_liberado_e_hooks_nao_rodam(self):
        origem = tempfile.mkdtemp()
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
        run = lambda *a: subprocess.run(a, cwd=origem, env=env, check=True, capture_output=True)
        run("git", "init", "-q"); open(os.path.join(origem, "a.py"), "w").write("x=1\n")
        os.symlink("/etc/passwd", os.path.join(origem, "link"))
        run("git", "add", "."); run("git", "commit", "-qm", "i")
        # padrão (https): file:// é recusado
        destino = os.path.join(tempfile.mkdtemp(), "r")
        with self.assertRaises(RepoErro):
            clonar_repositorio("file://" + origem, destino)
        # liberando "file" só neste teste: clona, e o symlink vira arquivo de texto comum
        destino2 = os.path.join(tempfile.mkdtemp(), "r")
        clonar_repositorio("file://" + origem, destino2, protocolos="file")
        self.assertTrue(os.path.exists(os.path.join(destino2, "a.py")))
        self.assertFalse(os.path.islink(os.path.join(destino2, "link")))

    def test_repo_inexistente_da_erro_generico(self):
        with self.assertRaises(RepoErro) as c:
            clonar_repositorio("https://127.0.0.1:1/a/b", os.path.join(tempfile.mkdtemp(), "r"), timeout=20)
        self.assertNotIn("127.0.0.1", str(c.exception))


class Limitador(unittest.TestCase):
    def test_limites(self):
        l = LimitadorScans(max_simultaneos=1, max_por_janela=2, janela_s=60, intervalo_min_s=0)
        l.entrar(1)
        with self.assertRaises(LimiteExcedido):
            l.entrar(2)            # só 1 simultâneo
        l.sair(); l.entrar(1); l.sair()
        with self.assertRaises(LimiteExcedido):
            l.entrar(1)            # 3ª na janela
        l.entrar(2); l.sair()      # outro usuário não é afetado


class Relatorio(unittest.TestCase):
    def test_xss_no_relatorio(self):
        payload = '<img src=x onerror=alert(1)>'
        html = montar_relatorio_html({
            "repositorio": payload, "metricas": {"pontuacao_seguranca": "<script>"},
            "achados_seguranca": [{"gravidade": "ALTA", "tipo": payload, "arquivo": payload + ".py", "linha": "1<b>", "mensagem": '"><script>alert(1)</script>', "evidencia": payload, "correcao": payload}]})
        self.assertNotIn("<img", html)
        self.assertNotIn("<script>alert", html)
        self.assertNotIn("onerror=alert(1)>", html)
        self.assertIn("&lt;img", html)

    def test_entrada_malformada(self):
        montar_relatorio_html({"metricas": "x", "achados_seguranca": [1, None, "a", {"linha": None}]})


class BancoSqlite(unittest.TestCase):
    def test_init_db_cria_todas_as_tabelas(self):
        os.environ["VIBECHECK_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "t.db")
        os.environ.pop("DATABASE_URL", None)
        import importlib, db
        importlib.reload(db)
        db.init_db()
        with db.get_db() as conn:
            tabelas = {r["name"] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            uid = db.create_user(conn, "A", "a@a.com", "h", "s", "Gestor", "Ativo")
            db.create_session(conn, "tok", uid, "2999-01-01T00:00:00+00:00")
            db.delete_user_sessions(conn, uid)
            self.assertIsNone(db.get_session(conn, "tok"))
        self.assertTrue({"users", "sessions", "password_tokens", "scans"} <= tabelas)


if __name__ == "__main__":
    unittest.main()
