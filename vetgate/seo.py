"""SEO / web-basics checks (focus `seo`, opt-in: `--focus seo`; `all` does not include it). Every finding is low.

Per tag (any HTML / Vue / Svelte / Razor file):
- SEO_NOINDEX              <meta name="robots" content="noindex"> (fine on private pages, fatal on public ones)
- SEO_CANONICAL_LOCAL      canonical / og:url pointing at localhost, a staging / dev host, or plain http://
- SEO_IMG_LEGACY_FORMAT    <img src="*.jpg|jpeg|png"> outside a <picture> that offers webp / avif
- SEO_IMG_NO_SIZE          <img> without width and height (the layout jumps when it loads: CLS)
- SEO_MULTIPLE_H1          more than one <h1> in the same file

Per document (only files with a literal <head>; e-mail templates skipped; a head that pulls in sections / partials
is treated as possibly complete, so only the <html lang> check runs there):
- SEO_NO_TITLE, SEO_NO_META_DESCRIPTION, SEO_NO_VIEWPORT, SEO_NO_LANG, SEO_NO_OPENGRAPH (no og:image)
- SEO_TITLE_LENGTH (> 60 chars) and SEO_DESCRIPTION_LENGTH (> 160 chars), literal text only

Per project (full scan only, never --diff / --files-from / hooks; only when the project has a full HTML document):
- SEO_NO_ROBOTS_TXT, SEO_ROBOTS_BLOCKS_ALL, SEO_NO_SITEMAP, SEO_SITEMAP_NOT_IN_ROBOTS, SEO_NO_LLMS_TXT, SEO_NO_FAVICON
"""
import os
import re
from pathlib import Path

from .core import IGNORED_DIRS, make_finding

TAG_RE = re.compile(r"<(/?)([A-Za-z][\w:.-]*)(?=[\s/>])")
HEAD_RE = re.compile(r"(?i)<head(?=[\s>])")
DYN_HEAD_RE = re.compile(r"(?i)RenderSection|Html\.Partial|<partial\b|\{\{\s*>|\{%-?\s*(?:include|block)|@yield|@stack|"
                         r"<slot\b|<!--#include|<%|\{\{\{?\s*(?:ghost_head|head|meta)|<\?php|@await\s+Html|"
                         r"<component\b|<svelte:head|\binject\b")
NEXT_HEAD_RE = re.compile(r"<Head\b|<Helmet\b")  # React / Next head components (case-sensitive: not <head>)
DYN_TEXT_RE = re.compile(r"@|\{\{|\{%|<\?|\$\{|<%")
EMAIL_RE = re.compile(r"(?i)<!--\[if mso|mso-|\bemail\b.*<table|bgcolor=")
EMAIL_PATH_RE = re.compile(r"(?i)(?:^|[\\/._-])(?:e?mails?|newsletters?|notifications?)(?:[\\/._-]|$)")
# Pages not meant to be found by search engines: description / OpenGraph / title checks and the project-level files
# only matter for public pages. Path words, or a page that says noindex itself.
NONPUBLIC_PATH_RE = re.compile(r"(?i)(?:^|[\\/._-])(?:internal|previews?|maintenance|auth|login|signin|sso|redirect|"
                               r"\.github|private[\w-]*|staging)(?:[\\/._-]|$)|"
                               r"[\\/][^\\/]*(?:admin|dashboard|portal|backoffice|mockup|storybook|embed)[^\\/]*(?:[\\/]|$)")
NOINDEX_RE = re.compile(r"""(?is)<meta\b[^>]*\b(?:name|property)\s*=\s*["']?(?:robots|googlebot)[^>]*noindex""")
LOCAL_URL_RE = re.compile(r"(?i)^\s*(?:https?:)?//(?:localhost|127\.0\.0\.1|0\.0\.0\.0|[\w.-]*\b(?:staging|stage|dev|test)"
                          r"\b[\w.-]*|[\w.-]+\.local)(?:[:/]|$)|^\s*http://")
LEGACY_IMG_RE = re.compile(r"(?i)\.(?:jpe?g|png)(?:[?#].*)?$")
WEBP_RE = re.compile(r"(?i)image/(?:webp|avif)|\.(?:webp|avif)\b")
COND_RE = re.compile(r"(?i)\b(?:v-if|v-else(?:-if)?|v-show|\*ngIf|x-if|x-show)\b")
COND_BEFORE_RE = re.compile(r"(?i)(?:@if\b|@else\b|\{#if\b|\{:else\b|\?\s*\(?\s*$|&&\s*\(?\s*$|\{\{#if\b)")


def _attr(attrs: str, name: str) -> str | None:
    m = re.search(rf"""(?i)(?:^|\s)[:@]?{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|\{{([^}}]*)\}}|([^\s>]+))""", attrs)
    if not m:
        return "" if re.search(rf"(?i)(?:^|\s){name}(?=[\s/>]|$)", attrs) else None
    return next(g for g in m.groups() if g is not None)


def _tag_end(text: str, i: int) -> int:
    depth, quote, n = 0, "", len(text)
    while i < n:
        c = text[i]
        if quote:
            if c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth = max(0, depth - 1)
        elif c == ">" and depth == 0:
            return i + 1
        i += 1
    return n


# one-line fix shown by the hook (hookfmt: <= 130 chars, no "...")
FIX = {
    "SEO_NOINDEX": "remove noindex from public pages (keep it only on admin / private / staging pages)",
    "SEO_CANONICAL_LOCAL": "point canonical / og:url at the public https address of the page",
    "SEO_IMG_LEGACY_FORMAT": "convert the image to webp / avif, or wrap it in <picture> with a webp <source>",
    "SEO_IMG_NO_SIZE": "add width and height (real pixel size) or a CSS aspect-ratio to the <img>",
    "SEO_MULTIPLE_H1": "keep one <h1> per page and use <h2>-<h6> for the other headings",
    "SEO_NO_TITLE": "add a <title> with the page topic (up to ~60 characters)",
    "SEO_TITLE_LENGTH": "shorten the <title> to ~60 characters, main words first",
    "SEO_NO_META_DESCRIPTION": 'add <meta name="description" content="page summary"> (up to ~160 characters)',
    "SEO_DESCRIPTION_LENGTH": "shorten the meta description to ~160 characters",
    "SEO_NO_VIEWPORT": 'add <meta name="viewport" content="width=device-width, initial-scale=1">',
    "SEO_NO_LANG": 'add lang to <html>, e.g. <html lang="es">',
    "SEO_NO_OPENGRAPH": "add og:title, og:description and og:image (1200x630) meta tags",
    "SEO_NO_ROBOTS_TXT": "add robots.txt at the site root with your rules and a Sitemap: line",
    "SEO_ROBOTS_BLOCKS_ALL": "remove `Disallow: /` for User-agent * in production (serve a robots.txt per environment)",
    "SEO_SITEMAP_NOT_IN_ROBOTS": "add `Sitemap: https://your-site/sitemap.xml` to robots.txt",
    "SEO_NO_SITEMAP": "add a sitemap.xml (static or generated) listing the public pages",
    "SEO_NO_LLMS_TXT": "add /llms.txt with a short site summary and links to the key pages (optional)",
    "SEO_NO_FAVICON": 'add favicon.ico (or icon.svg) at the site root and <link rel="icon"> in the layout',
}


def _f(rule: str, line: int, module: str, source: str, guard: str, sink: str, reason: str, confidence: float = 0.8):
    f = make_finding(rule, line, severity="low", confidence=confidence, source=source, guard=guard, sink=sink,
                     reason=reason)
    f["module"] = module
    f["fix"] = FIX[rule]
    return f


def _bound(attrs: str, name: str) -> bool:
    """The attribute is set from code (:src, v-bind:src, [src], src={x}, src="@x" / "{{x}}")."""
    if re.search(rf"(?i)(?:^|\s)(?::|v-bind:|\[){name}\b", attrs):
        return True
    v = _attr(attrs, name)
    return v is not None and bool(DYN_TEXT_RE.search(v)) or bool(re.search(rf"(?i)(?:^|\s){name}\s*=\s*\{{", attrs))


def is_email_template(path: Path | str, text: str) -> bool:
    return bool(EMAIL_PATH_RE.search(str(path))) or bool(EMAIL_RE.search(text[:20000]))


def is_document(text: str) -> bool:
    return bool(HEAD_RE.search(text))


# Description / OpenGraph / title length and the project-level files are judged only on pages served by a site: under a
# web folder. Standalone HTML (internal docs, mockups, a library's dev harness index.html) is not a site page.
SITE_DIR_RE = re.compile(r"(?i)[\\/](?:public|wwwroot|static|www|htdocs|public_html|views|templates|pages|layouts|"
                         r"_layouts|_includes|site|web)[\\/]")


def rel_path(path: Path | str, roots=None) -> str:
    """Path below the scan root, so the folder a checkout lives in (/var/www, C:\\staging\\...) never counts."""
    p = Path(path)
    for r in roots or []:
        try:
            return "/" + p.resolve().relative_to(Path(r).resolve()).as_posix()
        except (ValueError, OSError):
            continue
    return "/" + p.name if p.is_absolute() else "/" + p.as_posix()


def is_public_page(path: Path | str, text: str) -> bool:
    p = str(path)
    return (bool(SITE_DIR_RE.search(p)) or "_fixture" in Path(p).name) and not NONPUBLIC_PATH_RE.search(p) \
        and not NOINDEX_RE.search(text)


def analyze(text: str, lang: str, path: Path | str = "", roots=None) -> list[dict]:
    module = f"{lang}-seo"
    path = rel_path(path, roots) if path else ""
    out: list[dict] = []
    if is_email_template(path, text):
        return out  # e-mail HTML: no search engine, and mail clients need png / jpg
    starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]

    def line_of(pos: int) -> int:
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    picture_depth, picture_modern = 0, []
    h1s: list[int] = []
    for m in TAG_RE.finditer(text):
        closing, tag = m.group(1) == "/", m.group(2).lower()
        if closing:
            if tag == "picture" and picture_depth:
                picture_depth -= 1
                picture_modern.pop()
            continue
        end = _tag_end(text, m.end())
        attrs = text[m.end():end - 1]
        line = line_of(m.start())
        if tag == "picture":
            close = text.lower().find("</picture", end)
            body = text[end:close if close != -1 else len(text)]
            picture_depth += 1
            picture_modern.append(bool(WEBP_RE.search(body)))
        elif tag == "meta":
            name = (_attr(attrs, "name") or _attr(attrs, "property") or "").lower()
            content = _attr(attrs, "content") or ""
            if name in {"robots", "googlebot"} and "noindex" in content.lower() and \
                    not NONPUBLIC_PATH_RE.search(str(path)):  # admin / embed / staging pages: noindex on purpose
                out.append(_f("SEO_NOINDEX", line, module, f'<meta name="{name}" content="{content.strip()[:60]}">',
                              "search engines are told not to index this page", "search results",
                              "Fine on purpose for admin / private / staging pages. On a public page it removes the "
                              "page from Google: make sure it is not left over from staging."))
            if name == "og:url" and content and not DYN_TEXT_RE.search(content) and LOCAL_URL_RE.search(content):
                out.append(_f("SEO_CANONICAL_LOCAL", line, module, f"og:url = {content.strip()[:80]}",
                              "the shared URL is local, staging or plain http", "social previews / search results",
                              "Point og:url at the public https address of the page."))
        elif tag == "link":
            rel = (_attr(attrs, "rel") or "").lower()
            href = _attr(attrs, "href") or ""
            if "canonical" in rel.split() and href and not DYN_TEXT_RE.search(href) and LOCAL_URL_RE.search(href):
                out.append(_f("SEO_CANONICAL_LOCAL", line, module, f"canonical = {href.strip()[:80]}",
                              "the canonical URL is local, staging or plain http", "search results",
                              "Search engines index the canonical URL instead of this page: use the public https "
                              "address."))
        elif tag == "img":
            src = _attr(attrs, "src")
            if src is not None and not _bound(attrs, "src") and LEGACY_IMG_RE.search(src.strip()) and \
                    not (picture_depth and picture_modern[-1]) and not src.strip().lower().startswith("data:") and \
                    not re.search(r"(?i)srcset\s*=.*\.(?:webp|avif)", attrs):
                out.append(_f("SEO_IMG_LEGACY_FORMAT", line, module, f"<img src=\"{src.strip()[:80]}\">",
                              "jpg / png with no webp or avif alternative", "page weight / LCP",
                              "webp / avif are usually 25-50% smaller: convert the file, or wrap it in <picture> "
                              "with a <source type=\"image/webp\">."))
            has_w = _attr(attrs, "width") is not None or re.search(r"(?i)(?:^|\s)(?::|\[)width\b", attrs)
            has_h = _attr(attrs, "height") is not None or re.search(r"(?i)(?:^|\s)(?::|\[)height\b", attrs)
            styled = re.search(r"(?i)aspect-ratio|(?:^|[\s;\"'])height\s*:", _attr(attrs, "style") or "")
            spread = re.search(r"\{\s*\.\.\.|v-bind\s*=", attrs)
            if not (has_w and has_h) and not styled and not spread and src is not None:
                out.append(_f("SEO_IMG_NO_SIZE", line, module, "<img> without width and height",
                              "the browser cannot reserve its space before it loads", "layout shift (CLS)",
                              "Add width and height (the real pixel size; CSS can still scale it) or a CSS "
                              "aspect-ratio.", confidence=0.6))
        elif tag == "h1":
            before = text[starts[line - 1]:m.start()]
            if not COND_RE.search(attrs) and not COND_BEFORE_RE.search(before) and \
                    not COND_BEFORE_RE.search(text[max(0, m.start() - 200):m.start()].rsplit("\n", 2)[0][-80:]):
                h1s.append(line)
    if len(h1s) > 1:
        out.append(_f("SEO_MULTIPLE_H1", h1s[1], module, f"{len(h1s)} <h1> in this file (first at line {h1s[0]})",
                      "more than one main heading", "search engines / screen readers",
                      "Keep one <h1> per page (its main topic) and use <h2>-<h6> for the rest.", confidence=0.6))

    head = HEAD_RE.search(text)
    if head:
        out += _document(text, head.start(), line_of(head.start()), module, is_public_page(path, text))
    return out


def _document(text: str, head_pos: int, head_line: int, module: str, public: bool = True) -> list[dict]:
    out: list[dict] = []
    low = text.lower()
    close = low.find("</head", head_pos)
    head = text[head_pos:close if close != -1 else min(len(text), head_pos + 20000)]
    html = re.search(r"(?i)<html(?=[\s>])([^>]*)>", text)
    if html and _attr(html.group(1), "lang") is None and not re.search(r"(?i)[:\[]lang\b|xml:lang", html.group(1)):
        out.append(_f("SEO_NO_LANG", head_line, module, "<html> without lang", "the page language is not declared",
                      "search engines / screen readers / translation",
                      'Add <html lang="es"> (or the page language).'))
    if DYN_HEAD_RE.search(head) or NEXT_HEAD_RE.search(head):
        return out  # sections / partials / helpers may add the rest: absence cannot be judged from this file

    def meta(name: str) -> str | None:
        for mm in re.finditer(r"(?i)<meta\b([^>]*)>", head):
            a = mm.group(1)
            if (_attr(a, "name") or _attr(a, "property") or "").lower() == name:
                return _attr(a, "content") or ""
        return None

    if not public:  # admin / app shell / noindex page: only what matters for any page
        if meta("viewport") is None:
            out.append(_f("SEO_NO_VIEWPORT", head_line, module, "<head> without meta viewport",
                          "the page is not marked as responsive", "mobile layout",
                          'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'))
        return out

    title = re.search(r"(?is)<title[^>]*>(.*?)</title", head)
    if not re.search(r"(?i)<title\b", head):
        out.append(_f("SEO_NO_TITLE", head_line, module, "<head> without <title>", "no page title",
                      "search results / browser tab", "Add a <title> with the page topic (up to ~60 characters)."))
    elif title and not DYN_TEXT_RE.search(title.group(1)) and len(title.group(1).strip()) > 60:
        out.append(_f("SEO_TITLE_LENGTH", head_line, module, f"title is {len(title.group(1).strip())} characters",
                      "longer than ~60 characters", "search results (cut short)",
                      "Keep the title under ~60 characters, main words first."))
    desc = meta("description")
    if desc is None:
        out.append(_f("SEO_NO_META_DESCRIPTION", head_line, module, "<head> without meta description",
                      "no description", "search result snippet",
                      'Add <meta name="description" content="page summary"> (up to ~160 characters).'))
    elif not DYN_TEXT_RE.search(desc) and len(desc.strip()) > 160:
        out.append(_f("SEO_DESCRIPTION_LENGTH", head_line, module, f"description is {len(desc.strip())} characters",
                      "longer than ~160 characters", "search result snippet (cut short)",
                      "Keep the description under ~160 characters."))
    if meta("viewport") is None:
        out.append(_f("SEO_NO_VIEWPORT", head_line, module, "<head> without meta viewport",
                      "the page is not marked as responsive", "mobile layout / mobile ranking",
                      'Add <meta name="viewport" content="width=device-width, initial-scale=1">.'))
    if meta("og:image") is None:
        out.append(_f("SEO_NO_OPENGRAPH", head_line, module, "<head> without og:image",
                      "no OpenGraph image", "link previews (WhatsApp, Slack, LinkedIn)",
                      'Add <meta property="og:title">, og:description and og:image (1200x630 png/jpg).',
                      confidence=0.6))
    return out


# ------------------------------------------------------------------ project level

WEB_DIRS = {"public", "static", "wwwroot", "www", "web", "htdocs", "public_html", "assets", "app", "src", "pages"}
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cs", ".php", ".py", ".rb", ".go", ".conf", ".config",
            ".json", ".yml", ".yaml", ".toml", ".cshtml", ".html", ".vue", ".svelte", ".htaccess"}
MAX_READ = 400_000


def _walk(roots: list[Path]):
    for root in roots:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in IGNORED_DIRS and (not x.startswith(".") or x == ".well-known")]
            for name in files:
                yield Path(d) / name


def project_checks(roots: list[Path], pages: list[tuple[Path, str]]) -> list[tuple[str, dict]]:
    """pages = (path, text) of scanned files that are full HTML documents (not e-mail templates)."""
    if not pages:
        return []
    anchor_path, anchor_text = sorted(pages, key=lambda p: (not re.search(
        r"(?i)(?:_layout|layout|index|app|base|master|default)\.", p[0].name), len(p[0].parts), str(p[0])))[0]
    anchor_line = anchor_text[:HEAD_RE.search(anchor_text).start()].count("\n") + 1
    module = "html-seo" if anchor_path.suffix.lower() != ".cshtml" else "razor-seo"
    robots, has = [], {"sitemap": False, "llms": False, "favicon": False, "robots_route": False}
    code_files = []
    for f in _walk(roots):
        n = f.name.lower()
        if n == "robots.txt":
            robots.append(f)
        elif re.match(r"sitemap[\w.-]*\.xml(?:\.gz)?$|sitemap\.(?:ts|js|mjs|tsx)$", n):
            has["sitemap"] = True
        elif n in {"llms.txt", "llms-full.txt"}:
            has["llms"] = True
        elif re.match(r"(?:favicon|apple-touch-icon)[\w.-]*\.(?:ico|png|svg)$|icon\.(?:ico|png|svg|tsx|ts|js)$", n):
            has["favicon"] = True
        elif re.match(r"robots\.(?:ts|js|mjs|tsx)$", n):
            has["robots_route"] = True
        elif f.suffix.lower() in CODE_EXT:
            code_files.append(f)
    need = {k for k in ("sitemap", "llms", "favicon", "robots_route") if not has[k]}
    pats = {"sitemap": re.compile(rb"(?i)sitemap[\w.-]*\.xml|\bsitemap\b\s*[:=(]|SitemapController|generate-?sitemap"),
            "llms": re.compile(rb"(?i)llms\.txt"),
            "favicon": re.compile(rb"(?i)rel\s*=\s*[\"']?(?:shortcut\s+)?icon|favicon"),
            "robots_route": re.compile(rb"(?i)[\"'`]/robots\.txt|robots\.txt[\"'`]\s*[,)]|MapGet\([^)]*robots")}
    for f in code_files:
        if not need:
            break
        try:
            if f.stat().st_size > MAX_READ:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        for k in list(need):
            if pats[k].search(data):
                has[k] = True
                need.discard(k)
    out: list[tuple[str, dict]] = []

    def add(rule, source, guard, sink, reason, conf=0.7, path=anchor_path, line=anchor_line):
        out.append((str(path), _f(rule, line, module, source, guard, sink, reason, conf)))

    if not robots and not has["robots_route"]:
        add("SEO_NO_ROBOTS_TXT", "no robots.txt in the project", "no robots.txt file or /robots.txt route",
            "search engine crawlers",
            "Add a robots.txt at the site root (public/ or wwwroot/) with the rules and a `Sitemap:` line.")
    for r in robots:
        if NONPUBLIC_PATH_RE.search(str(r.relative_to(next((x for x in roots if r.is_relative_to(x)), r.parent)))):
            continue  # robots.txt of a private / staging mode: blocking everything is its purpose
        try:
            lines = r.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        agents, in_rules, sitemap_line = set(), False, False
        for i, raw in enumerate(lines, start=1):
            ln = raw.split("#", 1)[0].strip()
            k, _, v = ln.partition(":")
            k, v = k.strip().lower(), v.strip()
            if k == "user-agent":
                if in_rules:
                    agents, in_rules = set(), False
                agents.add(v)
            elif k in {"disallow", "allow"}:
                in_rules = True
                if k == "disallow" and v == "/" and "*" in agents:
                    add("SEO_ROBOTS_BLOCKS_ALL", "User-agent: * / Disallow: /", "every crawler is blocked from the "
                        "whole site", "search results",
                        "This hides the whole site from Google. Normal on staging; on production remove it (or "
                        "serve a different robots.txt per environment).", 0.9, r, i)
            elif k == "sitemap":
                sitemap_line = True
        if not sitemap_line:
            add("SEO_SITEMAP_NOT_IN_ROBOTS", "robots.txt without a Sitemap: line", "crawlers are not told where "
                "the sitemap is", "search engine discovery",
                "Add `Sitemap: https://your-site/sitemap.xml` to robots.txt.", 0.6, r, 1)
    if not has["sitemap"]:
        add("SEO_NO_SITEMAP", "no sitemap.xml in the project", "no sitemap file or generator found",
            "search engine discovery", "Add a sitemap.xml (static or generated) listing the public pages.", 0.6)
    if not has["llms"]:
        add("SEO_NO_LLMS_TXT", "no llms.txt in the project", "no llms.txt", "AI assistants / answer engines",
            "Optional: an /llms.txt with a short summary of the site and links to its key pages helps AI tools.",
            0.5)
    if not has["favicon"]:
        add("SEO_NO_FAVICON", "no favicon in the project", "no favicon file and no <link rel=\"icon\">",
            "browser tab / bookmarks / search results",
            "Add favicon.ico (or icon.svg / png) at the site root and a <link rel=\"icon\"> in the layout.")
    return out
