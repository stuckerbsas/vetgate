"""r3 SEO: render model (layouts + views + partials), Blade / EJS reach, SPA entry, code-built canonicals and headers,
clean-case traps. The mini-projects live in fixtures/seo_projects/<case>/ (EXPECT = 'clean' or 'relpath:line')."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vetgate import seo
from vetgate.seo_site import Site, conditions, h1s, Tpl

ROOT = Path(__file__).resolve().parent.parent
CASES = ROOT / "fixtures" / "seo_projects"


def scan_inproc(target: Path, focus: str = "seo") -> list[tuple[str, int, str]]:
    from vetgate.cli import main
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main([str(target), "--focus", focus, "--min-severity", "low", "--no-config", "--no-baseline", "--format",
              "json", "--no-fail"])
    data = json.loads(buf.getvalue())
    out = []
    for r in data["results"]:
        for f in r["findings"]:
            if f["rule"].startswith("SEO_"):
                p = Path(r["file"]).resolve()
                rel = p.relative_to(target.resolve()).as_posix() if target.is_dir() else p.name
                out.append((rel, f["line"], f["rule"]))
    return out


def judge(case: Path, found) -> bool:
    expect = (case / "EXPECT").read_text(encoding="utf-8").split()
    if expect == ["clean"]:
        return not found
    return any(fr == rel and abs(fl - int(ln)) <= 3 for rel, ln in (e.rsplit(":", 1) for e in expect)
               for fr, fl, _ in found)


class MiniProjects(unittest.TestCase):
    """Every own fixture: bad cases detected within +-3 lines, clean traps silent (any SEO_* finding fails)."""

    def test_all_cases(self):
        cases = sorted(p for p in CASES.iterdir() if p.is_dir())
        self.assertGreater(len(cases), 100)
        failed = []
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as d:
            try:
                os.chdir(d)  # fixtures/ is an ignored folder name: scan a copy outside the repo
                for case in cases:
                    dst = Path(d) / case.name
                    shutil.copytree(case, dst, ignore=shutil.ignore_patterns("EXPECT"))
                    shutil.copy(case / "EXPECT", Path(d) / f"{case.name}.EXPECT")
                    found = scan_inproc(dst)
                    (dst / "EXPECT").write_text((Path(d) / f"{case.name}.EXPECT").read_text(), encoding="utf-8")
                    if not judge(dst, found):
                        failed.append(f"{case.name}: {found}")
            finally:
                os.chdir(cwd)
        self.assertEqual(failed, [])

    def test_all_seo_focus_gives_the_same_seo_findings(self):
        """The benchmark scans with --focus all,seo: spot-check that it matches --focus seo."""
        for name in ("k5_express_header_noindex", "k1_blade_child_without_title_section", "c5_razor_admin_layout_noindex"):
            with tempfile.TemporaryDirectory() as d:
                dst = Path(d) / name
                shutil.copytree(CASES / name, dst, ignore=shutil.ignore_patterns("EXPECT"))
                r = subprocess.run([sys.executable, "-m", "vetgate", str(dst), "--focus", "all,seo", "--min-severity",
                                    "low", "--no-config", "--no-baseline", "--format", "json", "--no-fail"],
                                   cwd=d, capture_output=True, text=True, encoding="utf-8",
                                   env={**os.environ, "PYTHONPATH": str(ROOT)})
                data = json.loads(r.stdout)
                got = sorted((Path(x["file"]).resolve().relative_to(dst.resolve()).as_posix(), f["line"], f["rule"])
                             for x in data["results"] for f in x["findings"] if f["rule"].startswith("SEO_"))
                cwd = os.getcwd()
                try:
                    os.chdir(d)
                    self.assertEqual(got, sorted(scan_inproc(dst)), name)
                finally:
                    os.chdir(cwd)


def site(files: dict[str, str], lone=False, **kw) -> list[tuple[str, int, str]]:
    s = Site([(Path(rel), rel, text) for rel, text in files.items()], lone=lone, **kw)
    return sorted((t.rel, line, rule) for t, line, rule, _ in s.findings())


LAYOUT = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>@yield('title')</title>
    @stack('head')
</head>
<body>@yield('content')</body>
</html>
"""


class RenderModel(unittest.TestCase):
    def test_blade_section_fills_the_layout_title(self):
        out = site({"resources/views/layouts/app.blade.php": LAYOUT,
                    "resources/views/home.blade.php": "@extends('layouts.app')\n@section('title', 'Barro')\n"
                                                      "@push('head')\n<meta name=\"description\" content=\"Clay.\">\n"
                                                      "<meta property=\"og:image\" content=\"/og.jpg\">\n@endpush\n"})
        self.assertEqual(out, [])

    def test_child_without_the_section_gets_an_empty_title_on_its_own_line(self):
        ok = "@extends('layouts.app')\n@section('title', 'Barro')\n@push('head')\n<meta name=\"description\" " \
             "content=\"Clay.\">\n<meta property=\"og:image\" content=\"/og.jpg\">\n@endpush\n"
        out = site({"resources/views/layouts/app.blade.php": LAYOUT, "resources/views/home.blade.php": ok,
                    "resources/views/shop.blade.php": ok.replace("@section('title', 'Barro')\n", "")})
        self.assertEqual(out, [("resources/views/shop.blade.php", 1, "SEO_NO_TITLE")])

    def test_layout_slot_with_no_child_in_sight_is_not_judged(self):
        self.assertEqual(site({"resources/views/layouts/app.blade.php": LAYOUT}), [])

    def test_razor_viewstart_layout_and_section(self):
        layout = ('<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta name="viewport" content="width=device-width">\n'
                  '<title>@ViewData["Title"] - Shop</title>\n@RenderSection("Meta", required: false)\n</head>\n'
                  '<body>@RenderBody()</body>\n</html>\n')
        view = '@{ ViewData["Title"] = "Home"; }\n@section Meta {\n<meta name="description" content="Shop.">\n' \
               '<meta property="og:image" content="/og.png">\n}\n<h1>Home</h1>\n'
        files = {"Views/Shared/_Layout.cshtml": layout, "Views/_ViewStart.cshtml": '@{ Layout = "_Layout"; }\n',
                 "Views/Home/Index.cshtml": view}
        self.assertEqual(site(files), [])
        files["Views/Home/Index.cshtml"] = view.replace('<meta name="description" content="Shop.">\n', "")
        self.assertEqual(site(files), [("Views/Shared/_Layout.cshtml", 3, "SEO_NO_META_DESCRIPTION")])

    def test_head_helper_makes_absence_unknowable(self):
        layout = LAYOUT.replace("    @stack('head')\n", "    {!! SEO::generate() !!}\n")
        out = site({"resources/views/layouts/app.blade.php": layout,
                    "resources/views/home.blade.php": "@extends('layouts.app')\n@section('title', 'Barro')\n"})
        self.assertEqual(out, [])

    def test_noindex_in_shared_layout_vs_admin_only_layout(self):
        layout = LAYOUT.replace("<title>", '<meta name="robots" content="noindex">\n    <title>')
        child = "@extends('layouts.{}')\n@section('title', 'X')\n"
        public = site({"resources/views/layouts/app.blade.php": layout,
                       "resources/views/home.blade.php": child.format("app")})
        self.assertIn(("resources/views/layouts/app.blade.php", 5, "SEO_NOINDEX"), public)
        admin = site({"resources/views/layouts/admin.blade.php": layout,
                      "resources/views/admin/users.blade.php": child.format("admin")})
        self.assertNotIn("SEO_NOINDEX", [r for _, _, r in admin])

    def test_viewport_on_public_pages_only_lang_everywhere(self):
        bare = LAYOUT.replace('    <meta name="viewport" content="width=device-width, initial-scale=1">\n', "")
        child = "@extends('layouts.{}')\n@section('title', 'Barro')\n"
        public = site({"resources/views/layouts/app.blade.php": bare,
                       "resources/views/home.blade.php": child.format("app")})
        self.assertIn(("resources/views/layouts/app.blade.php", 3, "SEO_NO_VIEWPORT"), public)
        no_lang = bare.replace('<html lang="en">', "<html>")
        admin = site({"resources/views/layouts/admin.blade.php": no_lang,
                      "resources/views/admin/users.blade.php": child.format("admin")})
        self.assertEqual([r for _, _, r in admin], ["SEO_NO_LANG"])

    def test_noindex_inside_an_env_conditional_is_fine(self):
        layout = LAYOUT.replace("<title>", "@env('staging')\n<meta name=\"robots\" content=\"noindex\">\n@endenv\n"
                                           "    <title>")
        out = site({"resources/views/layouts/app.blade.php": layout,
                    "resources/views/home.blade.php": "@extends('layouts.app')\n@section('title', 'X')\n"})
        self.assertNotIn("SEO_NOINDEX", [r for _, _, r in out])

    def test_ejs_head_partial_resolved_from_the_page(self):
        head = ('<!DOCTYPE html>\n<html>\n<head>\n<meta name="viewport" content="width=device-width">\n'
                '<title><%= title %></title>\n</head>\n<body>\n')
        out = site({"views/partials/head.ejs": head,
                    "views/index.ejs": "<%- include('partials/head') %>\n<h1>Hi</h1>\n"})
        self.assertIn(("views/partials/head.ejs", 2, "SEO_NO_LANG"), out)
        self.assertNotIn("SEO_NO_OPENGRAPH", [r for _, _, r in out])  # a plain page, no OG anywhere: not judged
        out = site({"views/partials/head.ejs": head,
                    "views/blog/post.ejs": "<%- include('../partials/head') %>\n<h1>Hi</h1>\n"})
        self.assertIn(("views/partials/head.ejs", 3, "SEO_NO_OPENGRAPH"), out)  # an article: meant to be shared

    def test_spa_entry_library_demo_and_head_manager(self):
        page = ('<!doctype html>\n<html lang="en">\n<head>\n<meta name="viewport" content="width=device-width">\n'
                '<title>Vite + React</title>\n</head>\n<body><div id="root"></div>'
                '<script type="module" src="/src/main.tsx"></script></body>\n</html>\n')
        app = site({"index.html": page}, packages=[("package.json", '{"private": true, "dependencies": {"react": "1"}}')])
        self.assertIn(("index.html", 5, "SEO_NO_TITLE"), app)
        lib = site({"index.html": page}, packages=[("package.json", '{"name": "x", "main": "dist/x.js"}')])
        self.assertEqual(lib, [])
        helmet = site({"index.html": page},
                      packages=[("package.json", '{"private": true, "dependencies": {"react-helmet-async": "2"}}')])
        self.assertEqual(helmet, [])

    def test_lone_partial_and_docs_are_not_documents(self):
        self.assertEqual(site({"views/partials/footer.ejs": "<footer>x</footer>\n"}, lone=True), [])
        self.assertEqual(site({"docs/notes.html": "<html><head></head><body><h1>a</h1><h1>b</h1></body></html>"}), [])


class Tags(unittest.TestCase):
    def test_local_hosts(self):
        bad = ["http://localhost:3000/", "https://127.0.0.1/x", "http://192.168.1.20/a", "//10.0.0.5/",
               "https://staging.shop.com/p", "https://shop-staging.example.com/", "http://barro.test/blog",
               "https://dev.acme.io/", "http://app.local/"]
        good = ["https://www.shop.com/", "https://example.com/", "https://devices.example.com/", "http://shop.com/",
                "https://www.contoso-coffee.com/stage-lights"]
        for u in bad:
            self.assertTrue(seo.LOCAL_URL_RE.search(u), u)
        for u in good:
            self.assertFalse(seo.LOCAL_URL_RE.search(u), u)

    def test_canonical_in_dev_branch(self):
        text = ('<environment include="Development">\n<link rel="canonical" href="http://localhost:5000/">\n'
                '</environment>\n<link rel="canonical" href="http://localhost:5000/x">\n')
        self.assertEqual([ln for ln, _, _ in seo.canonical_issues(text)], [4])

    def test_images_decorative_css_sized_and_justified(self):
        text = ('<style>.avatar{width:40px;height:40px}</style>\n<img src="/a.jpg" alt="">\n'
                '<img src="/b.webp" alt="b" class="avatar">\n<img src="/c.webp" alt="c" class="h-10 w-10">\n'
                '<!-- png kept: required by the print stylesheet -->\n<img src="/d.png" alt="d" width="1" height="1">\n'
                '<img src="/e.jpg" alt="e">\n')
        self.assertEqual([(ln, r) for ln, r, _ in seo.img_issues(text)],
                         [(7, "SEO_IMG_LEGACY_FORMAT"), (7, "SEO_IMG_NO_SIZE")])

    def test_h1_alternatives_and_repeated_articles(self):
        t = Tpl(Path("a.blade.php"), "a.blade.php", "@if($x)\n<h1>a</h1>\n@else\n<h1>b</h1>\n@endif\n")
        self.assertEqual(len(h1s(t)), 1)
        t = Tpl(Path("b.html"), "b.html", "<h1>x</h1><article><h1>a</h1></article><article><h1>b</h1></article>")
        self.assertEqual(sorted(s for _, s in h1s(t)), ["", "article", "article"])

    def test_conditions(self):
        js = "if (process.env.APP_ENV !== 'production') {\n  app.use((req, res, next) => {\n    res.set('X', 'y');\n"
        self.assertTrue(conditions(js, len(js) - 5))
        self.assertFalse(conditions("app.use((req, res) => {\n  res.set('X', 'y');\n", 30))


class CodeChecks(unittest.TestCase):
    def test_header_canonical_and_robots_route(self):
        code = ("const BASE_URL = 'http://localhost:3000';\n"
                "app.use((req, res, next) => { res.setHeader('X-Robots-Tag', 'noindex'); next(); });\n"
                "app.get('/p', (req, res) => res.render('p', { canonical: BASE_URL + req.path }));\n"
                "app.get('/robots.txt', (req, res) => res.send('User-agent: *\\nDisallow: /'));\n")
        self.assertEqual(sorted((ln, r) for ln, r, _ in seo.code_issues("app.js", code)),
                         [(1, "SEO_CANONICAL_LOCAL"), (2, "SEO_NOINDEX"), (4, "SEO_ROBOTS_BLOCKS_ALL")])

    def test_ternary_and_admin_route_are_fine(self):
        code = ("const canonicalBase = isProd ? 'https://shop.com' : 'http://localhost:3000';\n"
                "app.get('/admin/x', (req, res) => {\n  res.set('X-Robots-Tag', 'noindex');\n});\n")
        self.assertEqual(seo.code_issues("app.js", code), [])


class Reach(unittest.TestCase):
    def test_ejs_gets_seo_only(self):
        from vetgate.languages import html
        src = b'<html><head><title>x</title></head><body><img src="/a.png"><a onclick="go()">x</a></body></html>'
        found, _ = html.analyze(Path("views/page.ejs"), src, ["practices", "security"], {})
        self.assertEqual(found, [])  # markup rules stay off for .ejs (non-SEO output unchanged)
        found, _ = html.analyze(Path("views/page.ejs"), src, ["seo"], {})
        self.assertIn("SEO_IMG_NO_SIZE", [f["rule"] for f in found])

    def test_blade_gets_seo(self):
        from vetgate.languages import php
        src = b"<!DOCTYPE html>\n<html>\n<head><title>x</title></head>\n<body></body>\n</html>\n"
        found, _ = php.analyze(Path("resources/views/welcome.blade.php"), src, ["seo"], {})
        self.assertIn("SEO_NO_LANG", [f["rule"] for f in found])
        found, _ = php.analyze(Path("resources/views/welcome.blade.php"), src, ["security"], {})
        self.assertNotIn("SEO_NO_LANG", [f["rule"] for f in found])

    def test_llms_txt_is_opt_in(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "public").mkdir()
            page = root / "public" / "index.html"
            page.write_text('<html lang="en"><head><link rel="icon" href="/i.svg"></head></html>', encoding="utf-8")
            (root / "public" / "sitemap.xml").write_text("<urlset/>", encoding="utf-8")
            (root / "public" / "robots.txt").write_text("User-agent: *\nSitemap: https://x/sitemap.xml\n",
                                                        encoding="utf-8")
            pages = [(page, page.read_text(encoding="utf-8"))]
            self.assertEqual(seo.project_checks([root], pages), [])
            os.environ["VETGATE_SEO_LLMS"] = "1"
            try:
                self.assertEqual([fd["rule"] for _, fd in seo.project_checks([root], pages)], ["SEO_NO_LLMS_TXT"])
            finally:
                del os.environ["VETGATE_SEO_LLMS"]


if __name__ == "__main__":
    unittest.main()
