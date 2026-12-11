"""6.23 SEO focus: project-level checks (robots.txt, sitemap, llms.txt, favicon) and the opt-in wiring."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from vetgate import seo

ROOT = Path(__file__).resolve().parent.parent
PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Shop</title>
  <meta name="description" content="A shop.">
  <meta property="og:image" content="https://shop.example/og.png">
</head>
<body><h1>Shop</h1></body>
</html>
"""


def write(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    return p


def rules(out):
    return sorted(fd["rule"] for _, fd in out)


def scan(root: Path, focus: str) -> dict:
    r = subprocess.run([sys.executable, "-m", "vetgate", str(root), "--focus", focus, "--min-severity", "low",
                        "--no-config", "--no-baseline", "--format", "json", "--no-fail"],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    return json.loads(r.stdout)


class ProjectChecks(unittest.TestCase):
    def test_bare_site_is_not_judged_on_missing_files(self):
        # r3: no robots.txt and no sitemap at all -> the host / CDN may serve them; nothing to point at
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "public/index.html", PAGE)
            self.assertEqual(seo.project_checks([root], [(page, PAGE)]), [])

    def test_curated_site_reports_the_missing_pieces(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "public/index.html", PAGE)
            write(root, "public/sitemap.xml", "<urlset></urlset>")
            out = seo.project_checks([root], [(page, PAGE)])
            self.assertEqual(rules(out), ["SEO_NO_FAVICON", "SEO_NO_ROBOTS_TXT"])
            self.assertTrue(all(p == str(page) and fd["line"] == 3 for p, fd in out))

    def test_complete_site_is_quiet(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "public/index.html", PAGE)
            write(root, "public/robots.txt", "User-agent: *\nDisallow: /admin\nSitemap: https://shop.example/sitemap.xml\n")
            write(root, "public/sitemap.xml", "<urlset></urlset>")
            write(root, "public/llms.txt", "# Shop\n")
            write(root, "public/favicon.ico", "")
            self.assertEqual(seo.project_checks([root], [(page, PAGE)]), [])

    def test_robots_blocking_everything(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "wwwroot/index.html", PAGE)
            robots = write(root, "wwwroot/robots.txt", "# crawl rules\nUser-agent: *\nDisallow: /\n")
            out = seo.project_checks([root], [(page, PAGE)])
            hit = [(p, fd) for p, fd in out if fd["rule"] == "SEO_ROBOTS_BLOCKS_ALL"]
            self.assertEqual([(p, fd["line"]) for p, fd in hit], [(str(robots), 3)])
            self.assertIn("SEO_NO_SITEMAP", rules(out))  # r3: SITEMAP_NOT_IN_ROBOTS only when a sitemap exists

    def test_robots_blocking_one_bot_only_is_fine(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "index.html", PAGE)
            write(root, "robots.txt", "User-agent: BadBot\nDisallow: /\n\nUser-agent: *\nAllow: /\n")
            self.assertNotIn("SEO_ROBOTS_BLOCKS_ALL", rules(seo.project_checks([root], [(page, PAGE)])))

    def test_generated_routes_count_as_present(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            page = write(root, "views/layout.html", PAGE.replace("</head>", '<link rel="icon" href="/i.svg"></head>'))
            write(root, "src/routes.js", "app.get('/robots.txt', robots);\napp.get('/sitemap.xml', sitemap);\n")
            out = rules(seo.project_checks([root], [(page, page.read_text(encoding="utf-8"))]))
            self.assertEqual(out, [])  # SEO_NO_LLMS_TXT is opt-in since r3 (VETGATE_SEO_LLMS=1)

    def test_no_html_document_no_project_findings(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(seo.project_checks([Path(d)], []), [])


class OptIn(unittest.TestCase):
    def test_seo_runs_only_when_named(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            write(root, "public/index.html", PAGE.replace(' lang="en"', ""))
            seo_rules = lambda rep: {f["rule"] for r in rep["results"] for f in r["findings"] if f["rule"].startswith("SEO_")}
            self.assertEqual(seo_rules(scan(root, "all")), set())
            got = seo_rules(scan(root, "seo"))
            self.assertIn("SEO_NO_LANG", got)
            self.assertNotIn("SEO_NO_ROBOTS_TXT", got)  # r3: absence rules only on a curated site

    def test_site_folder_gate(self):
        bare = PAGE.replace('  <meta name="description" content="A shop.">\n', "")
        desc = lambda rep: [r["file"] for r in rep["results"] for f in r["findings"] if f["rule"] == "SEO_NO_META_DESCRIPTION"]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d) / "staging" / "www-checkout"  # folder words above the scan root must not count
            write(root, "public/index.html", bare)
            write(root, "notes.html", bare)  # standalone HTML at the root: not a site page
            got = desc(scan(root, "seo"))
            self.assertEqual([Path(p).name for p in got], ["index.html"])

    def test_hook_default_focus_skips_seo(self):
        from vetgate import hook
        with tempfile.TemporaryDirectory() as d:
            p = write(Path(d), "index.html", "<html><head></head><body></body></html>")
            self.assertFalse([f for f in hook.scan(p, {}) if f["rule"].startswith("SEO_")])
            self.assertTrue([f for f in hook.scan(p, {"focus": ["seo"]}) if f["rule"].startswith("SEO_")])


if __name__ == "__main__":
    unittest.main()
