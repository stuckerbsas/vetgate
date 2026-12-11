"""Config pack (CONFIG_HARDCODED_SECRET, Docker rules) and env / secret file checks (vetgate/envfiles.py)."""
import argparse
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vetgate import envfiles, languages  # noqa: E402
from vetgate.gitignore import is_ignored_by_files, parse_gitignore  # noqa: E402
from vetgate.languages import config  # noqa: E402

HAS_GIT = shutil.which("git") is not None
# Provider formats are assembled at runtime so no real-looking token is ever committed (push protection).
AWS = "AKIA" + "Q" * 4 + "7" * 12
SLACK = "xox" + "b-" + "1234567890-abcdefghij"
STRIPE = "sk_" + "live_" + "0" * 8 + "abcdefghijkl"
JWT_SERVICE = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJyb2xlIjoic2VydmljZV9yb2xlIn0" + "." + "c2lnbmF0dXJlLW5vdC1yZWFs"
GOOGLE = "AIza" + "B" * 35


def sev(path: str, text: str) -> list[tuple[int, str]]:
    return [(line, s) for line, _, _, s in config.scan_text(Path(path), text)]


class RoutingTests(unittest.TestCase):
    def test_for_path(self):
        cases = {
            ".env": "config", ".env.local": "config", ".env.production": "config", "prod.env": "config",
            "docker-compose.yml": "config", "compose.override.yaml": "config", "Dockerfile": "config",
            "api.Dockerfile": "config", "Dockerfile.dev": "config", "application-prod.yml": "config",
            "application.properties": "config", "local.settings.json": "config", "secrets.json": "config",
            "nuget.config": "config", "appsettings.json": "config", "appsettings.Development.json": "config",
            "web.config": "config", "config/default.json": "config",
        }
        for name, pack in cases.items():
            with self.subTest(name=name):
                lang = languages.for_path(Path("repo") / name)
                self.assertIsNotNone(lang)
                self.assertEqual(lang.NAME, pack)
        for name in ("package.json", "tsconfig.json", "random.yml", "config/package.json", "id_rsa", "README"):
            with self.subTest(name=name):
                self.assertIsNone(languages.for_path(Path("repo") / name))
        self.assertIs(languages.get("dotnetconfig"), config)  # old --lang name still works

    def test_one_pack_per_appsettings(self):
        packs = [lang.NAME for lang in languages.all_languages() if languages.for_path(Path("appsettings.json"), [lang])]
        self.assertEqual(packs, ["config"])


class SecretSeverityTests(unittest.TestCase):
    def test_known_formats_high(self):
        text = f"A={AWS}\nB={SLACK}\nC={STRIPE}\nSUPABASE_SERVICE_KEY={JWT_SERVICE}\n"
        self.assertEqual(sev(".env", text), [(1, "high"), (2, "high"), (3, "high"), (4, "high")])

    def test_publishable_low(self):
        self.assertEqual(sev(".env", f"VITE_GOOGLE_MAPS_KEY={GOOGLE}\n"), [(1, "low")])
        self.assertEqual(sev(".env", f"GOOGLE_KEY={GOOGLE}\n"), [(1, "high")])

    def test_literal_medium_and_dev_low(self):
        self.assertEqual(sev(".env", "DB_PASSWORD=Pr0d-9f3kQz!x2\n"), [(1, "medium")])
        self.assertEqual(sev("appsettings.Development.json", '"Jwt": { "Key": "x" }, "Secret": "a8f5f167f44f4964"\n'),
                         [(1, "medium")])
        self.assertEqual(sev("appsettings.Development.json",
                             '"Db": "Server=localhost;Database=app;User Id=sa;Password=Dev!2345pass;"\n'), [(1, "low")])
        self.assertEqual(sev("local.settings.json", '"SqlConnectionString": "Server=tcp:x.database.windows.net;'
                             'Database=app;Authentication=Active Directory Default;"\n'), [])
        self.assertEqual(sev("appsettings.Development.json", f'"Aws": "{AWS}"\n'), [(1, "high")])

    def test_example_files_only_known_formats(self):
        self.assertEqual(sev(".env.example", "DB_PASSWORD=Pr0d-9f3kQz!x2\n"), [])
        self.assertEqual(sev(".env.example", f"AWS_KEY={AWS}\n"), [(1, "high")])

    def test_placeholders(self):
        text = "\n".join(["A_PASSWORD=", "B_SECRET=changeme", "C_TOKEN=${C_TOKEN}", "D_PASSWORD=%D%",
                          "E_SECRET=<secret>", "F_API_KEY=your-api-key", "G_SECRET=xxxxxxxxxx",
                          "H_SECRET=@Microsoft.KeyVault(SecretUri=https://kv/secrets/h)",
                          "STORAGE=UseDevelopmentStorage=true", "I_SECRET=dummy-value-123"])
        self.assertEqual(sev(".env", text), [])

    def test_old_dotnetconfig_keys_still_covered(self):
        text = '"JwtKey": "a8f5f167f44f4964e6c9",\n"DbPwd": "Vb4kQ9zTm2xR",\n"SasToken": "sv2024sig9f3kQz",\n'
        self.assertEqual(sev("appsettings.json", text), [(1, "medium"), (2, "medium"), (3, "medium")])

    def test_node_config_default_is_not_an_example(self):
        self.assertEqual(sev("config/default.json", '"password": "Pr0d-9f3kQz!x2"\n'), [(1, "medium")])
        self.assertEqual(sev(".env", "DATABASE_URL=postgres://app:Qz8vN3mW7pL2@prod-db:5432/app\n"), [(1, "medium")])

    def test_azurite_dev_key_ignored(self):
        key = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="
        line = f'"Dev": "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={key};"\n'
        self.assertEqual(sev("local.settings.json", line), [])

    def test_no_snippet_for_config_files(self):
        from vetgate.feedback import _window
        tmp = Path(tempfile.mkdtemp())
        try:
            for name in ("api.Dockerfile", "Dockerfile.dev", "docker-compose.yml", ".env.local", "appsettings.json"):
                f = tmp / name
                f.write_text("FROM x:1\nENV DB_PASSWORD=Pr0d-9f3kQz!x2\nRUN true\n", encoding="utf-8")
                self.assertEqual(_window(f, 3, "DOCKER_CURL_PIPE_SH"), "", name)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_add_url_source_strips_credentials(self):
        from vetgate.languages.config.docker import analyze_dockerfile
        fds = analyze_dockerfile("FROM a:1\nUSER app\nADD https://user:pw@host.example/f.tgz?sig=abc /opt/\n")
        src = [f["source"] for f in fds if f["rule"] == "DOCKER_ADD_REMOTE_URL"][0]
        self.assertNotIn("pw@", src)
        self.assertNotIn("sig=", src)

    def test_findings_never_carry_values(self):
        lang = languages.for_path(Path("x/.env"))
        findings, _ = lang.analyze(Path("x_fixture.env"), b"DB_PASSWORD=Pr0d-9f3kQz!x2\n", ["security"], {})
        self.assertTrue(findings)
        self.assertNotIn("Pr0d", repr(findings))


class GitignoreParserTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_nested_negation_dirs(self):
        (self.tmp / ".gitignore").write_text(".env*\n!.env.example\nsecrets/\n/build\n", encoding="utf-8")
        sub = self.tmp / "app"
        sub.mkdir()
        (sub / ".gitignore").write_text("!.env.local\n", encoding="utf-8")
        (self.tmp / "secrets").mkdir()
        self.assertTrue(is_ignored_by_files(self.tmp / ".env", self.tmp))
        self.assertTrue(is_ignored_by_files(self.tmp / ".env.local", self.tmp))
        self.assertFalse(is_ignored_by_files(self.tmp / ".env.example", self.tmp))
        self.assertFalse(is_ignored_by_files(sub / ".env.local", self.tmp))  # re-included by the nested file
        self.assertTrue(is_ignored_by_files(sub / ".env", self.tmp))
        self.assertTrue(is_ignored_by_files(self.tmp / "secrets" / "x.json", self.tmp))
        self.assertTrue(is_ignored_by_files(self.tmp / "build" / ".env.local", self.tmp))
        self.assertFalse(is_ignored_by_files(sub / "build" / "x", self.tmp))  # /build is anchored to the root

    def test_patterns(self):
        rules = parse_gitignore("# c\n\n*.pfx\n**/keys/*.pem\n")
        self.assertEqual([r.line for r in rules], [3, 4])
        self.assertTrue(rules[1].matches("a/b/keys/x.pem", False))


def _run_cli(target: Path, *extra: str) -> dict:
    from vetgate.cli import build_parser, run
    args = build_parser().parse_args([str(target), "--min-severity", "low", "--no-config", "--no-baseline", *extra])
    report, _ = run(args)
    return report


def _rules(report: dict) -> set[tuple[str, str, str]]:
    return {(Path(f["file"]).name, f["rule"], f["severity"]) for r in report["results"] for f in r["findings"]}


class EnvFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _write(self, rel: str, text: str) -> Path:
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        return p

    def test_not_a_git_repo(self):
        if HAS_GIT and subprocess.run(["git", "-C", str(self.tmp), "rev-parse"], capture_output=True).returncode == 0:
            self.skipTest("temp dir is inside a git repository")
        self._write(".gitignore", ".env\n")
        self._write(".env", "DB_PASSWORD=Pr0d-9f3kQz!x2\n")
        self._write(".env.local", "DB_PASSWORD=Pr0d-9f3kQz!x2\n")
        self._write("web/.env.development", "PORT=3000\n")
        self._write("certs/site.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
        self._write("node_modules/pkg/.env", "DB_PASSWORD=Pr0d-9f3kQz!x2\n")
        got = _rules(_run_cli(self.tmp))
        self.assertIn((".env.local", "ENV_FILE_NOT_GITIGNORED", "high"), got)
        self.assertIn((".env.development", "ENV_FILE_NOT_GITIGNORED", "low"), got)  # no secret: report only
        self.assertIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), got)
        self.assertNotIn((".env", "ENV_FILE_NOT_GITIGNORED", "high"), got)
        self.assertFalse(any(name == "site.pem" for name, _, _ in got))
        # r3: a git-ignored local file never reaches the repository: its values are not reported
        self.assertFalse(any(name == ".env" and rule == "CONFIG_HARDCODED_SECRET" for name, rule, _ in got))
        self.assertEqual(sum(1 for r in _run_cli(self.tmp)["results"] if "node_modules" in r["file"]), 0)

    def test_suppression(self):
        self._write(".env.local", "# vetgate-ignore: ENV_FILE_NOT_GITIGNORED\nPORT=3000\n")
        self.assertNotIn((".env.local", "ENV_FILE_NOT_GITIGNORED", "medium"), _rules(_run_cli(self.tmp)))

    def test_gitignore_gap_with_relative_scan_path(self):
        import os
        self._write(".gitignore", ".env\n")
        self._write(".env", "PORT=3000\n")
        cwd = os.getcwd()
        try:
            os.chdir(self.tmp.parent)
            got = _rules(_run_cli(Path(self.tmp.name)))
        finally:
            os.chdir(cwd)
        self.assertIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), got)

    def test_gitignore_gap_only_where_env_local_is_read(self):
        # Laravel / plain PHP and .NET never read .env.local: ignoring .env is the whole family there
        self._write(".gitignore", ".env\n.env.backup\n")
        self._write("composer.json", '{"require": {"laravel/framework": "^11.0"}}')
        self.assertNotIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), _rules(_run_cli(self.tmp)))
        self._write("composer.json", '{"require": {"symfony/dotenv": "^7.0"}}')  # Symfony reads .env.local
        self.assertIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), _rules(_run_cli(self.tmp)))
        self._write("composer.json", '{"require": {"laravel/framework": "^11.0"}}')
        self._write("package.json", '{"devDependencies": {"vite": "^5.0.0"}}')  # Node tooling beside it does
        self.assertIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), _rules(_run_cli(self.tmp)))
        self._write("package.json", '{"dependencies": {"express": "^4", "dotenv": "^16"}}')  # dotenv reads .env only
        self.assertNotIn((".gitignore", "ENV_GITIGNORE_GAP", "low"), _rules(_run_cli(self.tmp)))

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_git_repo_tracked_and_ignored(self):
        def git(*a):
            subprocess.run(["git", "-C", str(self.tmp), "-c", "user.email=t@t", "-c", "user.name=t",
                            "-c", "commit.gpgsign=false", *a], capture_output=True, check=True)
        git("init", "-q")
        self._write(".gitignore", ".env\n*.pfx\n")
        self._write(".env", "DB_PASSWORD=Pr0d-9f3kQz!x2\n")
        self._write(".env.production", "API_URL=https://api.example.org\n")
        self._write("id_rsa", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n")
        self._write("cert.pfx", "binary")
        git("add", ".gitignore", ".env.production")
        git("add", "-f", ".env")
        git("commit", "-q", "-m", "init")
        fds = {(Path(f["file"]).name, f["rule"]): f for r in _run_cli(self.tmp)["results"] for f in r["findings"]}
        self.assertEqual(fds[(".env", "ENV_FILE_NOT_GITIGNORED")]["severity"], "high")
        self.assertIn("committed to git", fds[(".env", "ENV_FILE_NOT_GITIGNORED")]["guard"])
        self.assertEqual(fds[(".env.production", "ENV_FILE_NOT_GITIGNORED")]["severity"], "low")  # committed, no secret
        self.assertEqual(fds[("id_rsa", "ENV_FILE_NOT_GITIGNORED")]["severity"], "high")
        self.assertNotIn(("cert.pfx", "ENV_FILE_NOT_GITIGNORED"), fds)
        # the committed .env keeps its full severity: ignore rules do not protect tracked files
        self.assertEqual(fds[(".env", "CONFIG_HARDCODED_SECRET")]["severity"], "medium")

        # --files-from (pre-commit): only the listed files are checked
        lst = self.tmp / "list.txt"
        lst.write_text("id_rsa\n", encoding="utf-8")
        from vetgate.cli import build_parser, run
        args = build_parser().parse_args([str(self.tmp), "--files-from", str(lst), "--min-severity", "low",
                                          "--no-config", "--no-baseline"])
        report, _ = run(args)
        self.assertEqual({(Path(f["file"]).name, f["rule"]) for r in report["results"] for f in r["findings"]},
                         {("id_rsa", "ENV_FILE_NOT_GITIGNORED")})

    def test_binary_key_file_baseline_and_sarif(self):
        from vetgate.cli import build_parser, run
        from vetgate.core import render_sarif
        (self.tmp / "cert.pfx").write_bytes(b"\x30\x82\xff\xfe\x00\x01binary\xc3\x28")
        base = self.tmp / "bl.json"
        args = build_parser().parse_args([str(self.tmp), "--min-severity", "low", "--no-config",
                                          "--write-baseline", str(base)])
        run(args)
        self.assertTrue(base.is_file())
        args = build_parser().parse_args([str(self.tmp), "--min-severity", "low", "--no-config", "--baseline", str(base)])
        report, code = run(args)
        self.assertEqual((report["total_findings"], report.get("baseline_hidden")), (0, 1))
        report = _run_cli(self.tmp)
        sarif = render_sarif(report["results"])
        self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "ENV_FILE_NOT_GITIGNORED")
        self.assertEqual(sarif["runs"][0]["results"][0]["level"], "error")

    def test_candidate_kinds(self):
        self.assertEqual(envfiles.candidate_kind(Path(".env.staging.local")), "env")
        self.assertIsNone(envfiles.candidate_kind(Path(".env.example")))
        self.assertEqual(envfiles.candidate_kind(Path("appsettings.Development.json")), "dotnet-dev")
        self.assertIsNone(envfiles.candidate_kind(Path("appsettings.json")))
        self.assertIsNone(envfiles.candidate_kind(Path("id_rsa.pub")))


if __name__ == "__main__":
    unittest.main()
