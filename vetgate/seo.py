"""SEO / web-basics checks (focus `seo`, opt-in: `--focus seo` or `--focus all,seo`; `all` alone does not include it).
Every finding is low.

Templates (HTML, Razor .cshtml, Blade .blade.php, EJS, Vue / Svelte) are judged on the page they RENDER: layouts,
_ViewStart, @extends, head partials and the sections / stacks / pushes a view fills are put together first
(vetgate/seo_site.py). A tag that comes from a shared layout or a child section is not missing.
- SEO_NO_TITLE (missing, empty or placeholder), SEO_TITLE_LENGTH (> 70 chars), SEO_NO_META_DESCRIPTION (missing or
  empty), SEO_DESCRIPTION_LENGTH (> 200 chars), SEO_NO_OPENGRAPH (no og:* / twitter:* at all): public pages only
- SEO_NO_VIEWPORT: public pages only; SEO_NO_LANG (on the <html> line): every site page, private ones too
- SEO_NOINDEX: an unconditional noindex meta that reaches a public page (admin / login / thank-you / search / error /
  staging pages and env conditionals are fine), or an X-Robots-Tag noindex header set in code outside a conditional
- SEO_CANONICAL_LOCAL: canonical / og:url on localhost, a private IP, *.local / *.test, a dev / staging host; also a
  canonical value built in code (controller, route); dev-only branches are fine
- SEO_IMG_LEGACY_FORMAT / SEO_IMG_NO_SIZE (decorative, icon, CSS-sized and e-mail images are fine)
- SEO_MULTIPLE_H1 across layout + view + partials (if / else branches and repeated <article>/<section> are fine)
Project level (full directory scan only): SEO_ROBOTS_BLOCKS_ALL (robots.txt or a /robots.txt route in code),
SEO_SITEMAP_NOT_IN_ROBOTS; SEO_NO_ROBOTS_TXT / SEO_NO_SITEMAP / SEO_NO_FAVICON only when the project already has
robots.txt or a sitemap (a curated public site missing one piece); SEO_NO_LLMS_TXT only with VETGATE_SEO_LLMS=1.
Single-page-app entry documents (index.html + mount node + module script) count as public pages unless the package is a
library or a head manager / prerenderer is installed.
"""
import bisect
import os
import re
from pathlib import Path

from .core import IGNORED_DIRS, make_finding
from .seo_site import DEV_COND_RE, EMAIL_PATH_RE, EMAIL_RE, NONSITE_RE, PRIVATE_RE, Site, Tpl, attr, conditions

HEAD_RE = re.compile(r"(?i)<head(?=[\s>])")
DYN_TEXT_RE = re.compile(r"@|\{\{|\{%|<\?|\$\{|<%")
LOCAL_URL_RE = re.compile(
    r"(?i)^\s*(?:https?:)?//(?:localhost|127\.\d+\.\d+\.\d+|0\.0\.0\.0|\[::1\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|[\w.-]+\.(?:local|localhost|test|internal|lan|invalid)|"
    r"(?:[\w-]+\.)*(?:[\w-]*[.-])?(?:staging|stage|stg|dev|develop|development|preview|qa|uat|sandbox)"
    r"(?:[.-][\w-]+)*\.[a-z]{2,})(?=[:/?#\"'`\s]|$)")
URL_IN_TEXT_RE = re.compile(r"""(?i)(?:https?:)?//[^\s"'`<>)]+""")
LEGACY_IMG_RE = re.compile(r"(?i)\.(?:jpe?g|png|bmp|gif)(?:[?#].*)?$")
WEBP_RE = re.compile(r"(?i)image/(?:webp|avif)|\.(?:webp|avif)\b")
TAG_RE = re.compile(r"<(/?)([A-Za-z][\w:.-]*)(?=[\s/>])")
NOINDEX_RE = re.compile(r"""(?is)<meta\b[^>]*\b(?:name|property)\s*=\s*["']?(?:robots|googlebot)[^>]*noindex""")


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

# rule -> (source, guard, sink, reason, confidence); {d} = detail
MSG = {
    "SEO_NOINDEX": ("robots noindex ({d})", "search engines are told not to index this public page", "search results",
                    "Fine on purpose for admin / private / staging / thank-you pages. On a public page (or a layout "
                    "shared with public pages) it removes the page from Google.", 0.8),
    "SEO_CANONICAL_LOCAL": ("{d}", "the canonical / shared URL is local, private or a dev / staging host",
                            "search results / social previews",
                            "Search engines index the canonical URL instead of this page: use the public https "
                            "address (or build it from configuration).", 0.8),
    "SEO_IMG_LEGACY_FORMAT": ("{d}", "jpg / png with no webp or avif alternative", "page weight / LCP",
                              "webp / avif are usually 25-50% smaller: convert the file, or wrap it in <picture> "
                              "with a <source type=\"image/webp\">.", 0.6),
    "SEO_IMG_NO_SIZE": ("<img> without width and height", "the browser cannot reserve its space before it loads",
                        "layout shift (CLS)", "Add width and height (the real pixel size; CSS can still scale it) or "
                                              "a CSS aspect-ratio.", 0.6),
    "SEO_MULTIPLE_H1": ("{d}", "more than one main heading on the page", "search engines / screen readers",
                        "Keep one <h1> per page (its main topic) and use <h2>-<h6> for the rest.", 0.6),
    "SEO_NO_TITLE": ("title {d}", "no usable page title", "search results / browser tab",
                     "Add a <title> that names the page (up to ~60 characters); a layout slot filled by every view "
                     "also works.", 0.8),
    "SEO_TITLE_LENGTH": ("title is {d} characters", "far longer than ~60 characters", "search results (cut short)",
                         "Keep the title under ~60 characters, main words first.", 0.7),
    "SEO_NO_META_DESCRIPTION": ("meta description {d}", "no description", "search result snippet",
                                'Add <meta name="description" content="page summary"> (up to ~160 characters), in '
                                "the page or through the layout.", 0.7),
    "SEO_DESCRIPTION_LENGTH": ("description is {d} characters", "far longer than ~160 characters",
                               "search result snippet (cut short)", "Keep the description under ~160 characters.",
                               0.7),
    "SEO_NO_VIEWPORT": ("<head> without meta viewport", "the page is not marked as responsive",
                        "mobile layout / mobile ranking",
                        'Add <meta name="viewport" content="width=device-width, initial-scale=1">.', 0.8),
    "SEO_NO_LANG": ("<html> without lang", "the page language is not declared",
                    "search engines / screen readers / translation", 'Add <html lang="es"> (or the page language).',
                    0.8),
    "SEO_NO_OPENGRAPH": ("<head> without OpenGraph tags", "no og:title / og:description / og:image",
                         "link previews (WhatsApp, Slack, LinkedIn)",
                         'Add <meta property="og:title">, og:description and og:image (1200x630), usually in the '
                         "layout.", 0.6),
}


def _f(rule: str, line: int, module: str, source: str, guard: str, sink: str, reason: str, confidence: float = 0.8):
    f = make_finding(rule, line, severity="low", confidence=confidence, source=source, guard=guard, sink=sink,
                     reason=reason)
    f["module"] = module
    f["fix"] = FIX[rule]
    return f


def _mk(rule: str, line: int, module: str, detail: str = "") -> dict:
    src, guard, sink, reason, conf = MSG[rule]
    return _f(rule, line, module, src.format(d=detail)[:120], guard, sink, reason, conf)


def is_email_template(path: Path | str, text: str) -> bool:
    return bool(EMAIL_PATH_RE.search(str(path).replace("\\", "/").lower())) or bool(EMAIL_RE.search(text[:20000]))


def is_document(text: str) -> bool:
    return bool(HEAD_RE.search(text))


def rel_path(path: Path | str, roots=None) -> str:
    """Path below the scan root, so the folder a checkout lives in (/var/www, C:\\staging\\...) never counts.
    Outside any root (a lone file): its folder and name."""
    p = Path(path)
    for r in roots or []:
        try:
            return "/" + p.resolve().relative_to(Path(r).resolve()).as_posix()
        except (ValueError, OSError):
            continue
    return "/" + "/".join(p.parts[-2:])


def is_public_page(path: Path | str, text: str) -> bool:
    p = str(path).replace("\\", "/").lower()
    return not NONSITE_RE.search(p) and not PRIVATE_RE.search(p) and not NOINDEX_RE.search(text)


# ------------------------------------------------------------------ per tag
def img_issues(text: str, css: str = "") -> list[tuple[int, str, str]]:
    text = text.replace("\r\n", "\n")
    starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    out = []
    picture_depth, picture_modern = 0, []
    sized = _sized_classes(css + "\n" + "\n".join(re.findall(r"(?is)<style[^>]*>(.*?)</style>", text)))
    for m in TAG_RE.finditer(text):
        closing, tag = m.group(1) == "/", m.group(2).lower()
        if closing:
            if tag == "picture" and picture_depth:
                picture_depth -= 1
                picture_modern.pop()
            continue
        if tag == "picture":
            end = _tag_end(text, m.end())
            close = text.lower().find("</picture", end)
            picture_depth += 1
            picture_modern.append(bool(WEBP_RE.search(text[end:close if close != -1 else len(text)])))
            continue
        if tag != "img":
            continue
        end = _tag_end(text, m.end())
        attrs = text[m.end():end - 1]
        line = bisect.bisect_right(starts, m.start())
        src = attr(attrs, "src")
        if src is None:
            continue
        alt = attr(attrs, "alt")
        cls = attr(attrs, "class") or ""
        if (alt is not None and not alt.strip()) or \
                re.search(r"(?i)role\s*=\s*[\"']?(?:presentation|none)|aria-hidden\s*=\s*[\"']?true", attrs) or \
                re.search(r"(?i)(?:^|[\s/_-])(?:icons?|sprites?|spacer|pixel|tracking|divider)(?:[\s/_.-]|$)",
                          src + " " + cls):
            continue  # decorative image / icon
        before = text[starts[max(0, line - 3)]:m.start()].rstrip()
        justified = before.endswith(("-->", "*@", "--}}", "%>", "*/")) and re.search(
            r"(?i)(?:^|\n)[ \t]*(?:<!--|@\*|\{\{--|<%#|/\*)(?:(?!-->|\*@|--\}\}).){0,200}(?:legacy|compat|fallback|e-?mail|"
            r"required|must (?:be|stay)|transparen|print|outlook|old browsers)[^<]*$", before, re.S)
        has_w = attr(attrs, "width") is not None or re.search(r"(?i)(?:^|\s)(?::|\[)width\b", attrs)
        has_h = attr(attrs, "height") is not None or re.search(r"(?i)(?:^|\s)(?::|\[)height\b", attrs)
        styled = re.search(r"(?i)aspect-ratio|(?:^|[\s;\"'])(?:height|width)\s*:", attr(attrs, "style") or "")
        spread = re.search(r"\{\s*\.\.\.|v-bind\s*=|\$attributes", attrs)
        tw = re.search(r"(?:^|\s)(?:aspect-[\w\[\]/.-]+|size-[\w\[\]/.-]+)", cls) or \
            (re.search(r"(?:^|\s)w-[\w\[\]/.-]+", cls) and re.search(r"(?:^|\s)h-[\w\[\]/.-]+", cls))
        css_sized = any(c in sized for c in cls.split()) or any(
            k[4:] and re.search(rf"class\s*=\s*[\"'][^\"']*\b{re.escape(k[4:])}\b", text) for k in sized if k.startswith("img@"))
        unsized = not (has_w and has_h) and not styled and not spread and not tw and not css_sized
        # legacy format only on an image that is also unsized: a sized jpg is a fine, deliberate choice on most sites
        if unsized and not _bound(attrs, "src") and LEGACY_IMG_RE.search(src.strip()) and \
                not (picture_depth and picture_modern[-1]) and not src.strip().lower().startswith("data:") and \
                not re.search(r"(?i)srcset\s*=.*\.(?:webp|avif)", attrs) and not justified:
            out.append((line, "SEO_IMG_LEGACY_FORMAT", f"<img src=\"{src.strip()[:80]}\">"))
        if unsized:
            out.append((line, "SEO_IMG_NO_SIZE", "<img> without width and height"))
    return out


def _sized_classes(css: str) -> set[str]:
    """Classes whose images get their box from CSS; "img" when a rule sizes images by element (`.card img`, `img`)."""
    out: set[str] = set()
    for m in re.finditer(r"([^{}]+)\{([^{}]*)\}", css):
        body = m.group(2).lower()
        fixed_h = "aspect-ratio" in body or re.search(r"(?:^|[\s;{])(?:height|block-size)\s*:\s*(?!auto|inherit|initial)", body)
        fixed_any = fixed_h or re.search(r"(?:^|[\s;{])(?:width|inline-size)\s*:\s*(?!auto|100%|inherit|initial)", body)
        sel = m.group(1)
        if fixed_any:
            out |= set(re.findall(r"\.([\w-]+)", sel))
        if fixed_h:  # `.gallery img { aspect-ratio: 4/3 }`: a reset like `img { height: auto }` is not
            for part in sel.split(","):
                mm = re.search(r"(?i)(?:^|\s|>)(?:\.([\w-]+)[^,]*?\s+|)img\b[^\s]*\s*$", part.strip())
                if mm:
                    out.add("img@" + (mm.group(1) or ""))
    return out


def _bound(attrs: str, name: str) -> bool:
    """The attribute is set from code (:src, v-bind:src, [src], src={x}, src="@x" / "{{x}}")."""
    if re.search(rf"(?i)(?:^|\s)(?::|v-bind:|\[){name}\b", attrs):
        return True
    v = attr(attrs, name)
    return v is not None and bool(DYN_TEXT_RE.search(v)) or bool(re.search(rf"(?i)(?:^|\s){name}\s*=\s*\{{", attrs))


def _dev_only(text: str, pos: int) -> bool:
    return any(DEV_COND_RE.search(c) or re.search(r"(?i)<environment[^>]*(?:include\s*=\s*\"[^\"]*develop|"
                                                  r"exclude\s*=\s*\"[^\"]*production)", c)
               for c in conditions(text, pos))


def canonical_issues(text: str) -> list[tuple[int, str, str]]:
    text = text.replace("\r\n", "\n")
    starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    out = []
    for m in re.finditer(r"(?i)<(link|meta)\b", text):
        end = _tag_end(text, m.end())
        attrs = text[m.end():end - 1]
        if m.group(1).lower() == "link":
            rel = (attr(attrs, "rel") or "").lower().split()
            if "canonical" not in rel and not ("alternate" in rel and re.search(r"(?i)hreflang", attrs)):
                continue
            val, what = attr(attrs, "href") or "", "canonical"
        else:
            if (attr(attrs, "property") or attr(attrs, "name") or "").lower() != "og:url":
                continue
            val, what = attr(attrs, "content") or "", "og:url"
        if not val or not LOCAL_URL_RE.search(val) or _dev_only(text, m.start()):
            continue
        out.append((bisect.bisect_right(starts, m.start()), "SEO_CANONICAL_LOCAL", f"{what} = {val.strip()[:80]}"))
    return out


# ------------------------------------------------------------------ per file (lone file, --diff, hooks, fixtures)
def analyze(text: str, lang: str, path: Path | str = "", roots=None, project: bool = False) -> list[dict]:
    """Per-file entry point of the language packs. On a full scan (`project`) the CLI judges every template together
    in project_findings(), so this returns nothing there."""
    if project:
        return []
    p = Path(path) if path else Path("page.html")
    rel = rel_path(p, roots).lstrip("/")
    site = Site([(p, rel, text)], lone=True)
    return [_mk(rule, line, f"{lang}-seo", detail) for _, line, rule, detail in site.findings()]


# ------------------------------------------------------------------ project level
CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".cs", ".php", ".py", ".rb", ".go", ".conf", ".config",
            ".json", ".yml", ".yaml", ".toml", ".cshtml", ".html", ".vue", ".svelte", ".htaccess", ".ejs"}
MAX_READ = 400_000
CODE_MODULE = {"csharp": "csharp-seo", "nodejs": "nodejs-seo", "php": "php-seo"}


def _walk(roots: list[Path]):
    for root in roots:
        for d, dirs, files in os.walk(root):
            dirs[:] = [x for x in dirs if x not in IGNORED_DIRS and (not x.startswith(".") or x == ".well-known")]
            for name in files:
                yield Path(d) / name


def is_template(f: Path, lang: str) -> bool:
    if f.suffix.lower() in {".aspx", ".ascx", ".master"}:
        return False  # WebForms: the razor pack only checks `<%= %>` output there
    return lang in {"html", "razor"} or (lang == "php" and f.name.lower().endswith(".blade.php"))


def project_findings(roots: list[Path], repo_files: list[tuple[Path, str, bytes]]) -> list[tuple[str, dict]]:
    """Full scan: render model over every template, code checks, and (with directory roots) robots / sitemap /
    favicon. Without a directory root (files named on the command line) every file is judged on its own."""
    rootstrs = [str(r) for r in roots]
    templates, code, lang_of = [], [], {}
    for f, lang, src in repo_files:
        if is_template(f, lang):
            templates.append((f, rel_path(f, rootstrs).lstrip("/"), src.decode("utf-8", errors="ignore")))
            lang_of[str(f)] = lang
        elif lang in CODE_MODULE:
            code.append((f, rel_path(f, rootstrs).lstrip("/"), src.decode("utf-8", errors="ignore").replace("\r\n", "\n"),
                         lang))
    css_parts, packages, walked = [], [], []
    for f in _walk(roots):
        walked.append(f)
        n = f.name.lower()
        try:
            if f.suffix.lower() in {".css", ".scss", ".sass", ".less"} and f.stat().st_size < 300_000 and \
                    sum(len(c) for c in css_parts) < 3_000_000:
                css_parts.append(f.read_text(encoding="utf-8", errors="ignore"))
            elif n == "package.json" and f.stat().st_size < 200_000:
                packages.append((rel_path(f, rootstrs).lstrip("/"), f.read_text(encoding="utf-8", errors="ignore")))
            elif n.startswith("vite.config.") and f.stat().st_size < 100_000:
                packages.append((rel_path(f, rootstrs).lstrip("/"), f.read_text(encoding="utf-8", errors="ignore")))
        except OSError:
            continue
    out: list[tuple[str, dict]] = []
    anchors: list[Tpl] = []
    if templates:
        groups = [templates] if roots else [[t] for t in templates]
        for group in groups:
            site = Site(group, lone=not roots, code=[c[:3] for c in code], css="\n".join(css_parts),
                        packages=packages)
            for tpl, line, rule, detail in site.findings():
                out.append((str(tpl.path), _mk(rule, line, f"{lang_of.get(str(tpl.path), 'html')}-seo", detail)))
            anchors += site.public_docs
    for f, rel, text, lang in code:
        for line, rule, detail in code_issues(rel, text):
            if rule != "SEO_CANONICAL_LOCAL" and not anchors:
                continue  # no public page in the project (API, intranet): noindex / blocking robots are the point
            out.append((str(f), _f(rule, line, CODE_MODULE[lang], *_code_msg(rule, detail))))
    if roots:
        out += _site_files(roots, walked, anchors)
    return out


def _code_msg(rule: str, detail: str) -> tuple[str, str, str, str, float]:
    if rule == "SEO_CANONICAL_LOCAL":
        return (detail, "the canonical URL built here is local, private or a dev / staging host", "search results",
                "The page tells search engines its real address is unreachable: build the canonical from the public "
                "base URL in configuration.", 0.7)
    if rule == "SEO_NOINDEX":
        return (detail, "every response gets X-Robots-Tag: noindex", "search results",
                "This header hides every page it is set on. Set it only for admin / private / staging responses "
                "(inside an environment or path condition).", 0.7)
    return (detail, "the /robots.txt route blocks every crawler from the whole site", "search results",
            "Normal on staging; on production serve rules that allow public pages (one robots per environment).", 0.8)


CANON_NAME_RE = re.compile(r"(?i)canonical")
ROBOTS_HDR_RE = re.compile(r"(?i)x-robots-tag")
DISALLOW_ALL_RE = re.compile(r"(?i)Disallow:[ \t]*/[ \t]*(?:\\n|\\r|[\"'`]|$)", re.M)
PRIVATE_CODE_RE = re.compile(r"(?i)admin|private|staging|internal|dashboard|preview|backoffice|share|invite|token|magic|"
                             r"unsubscribe|download|webhook|api/")


def code_issues(rel: str, text: str) -> list[tuple[int, str, str]]:
    """Canonical URLs built in code, X-Robots-Tag noindex headers and /robots.txt routes (.cs / .js / .ts / .php)."""
    low_rel = rel.lower()
    text = text.replace("\r\n", "\n")
    if NONSITE_RE.search(low_rel) or len(text) > MAX_READ:
        return []
    low = text.lower()
    if "canonical" not in low and "x-robots-tag" not in low and "robots" not in low:
        return []
    out = []
    lines = text.split("\n")
    starts = [0]
    for ln in lines:
        starts.append(starts[-1] + len(ln) + 1)
    # a base URL constant on a local host that a canonical is built from (const BASE_URL = 'http://localhost:3000')
    local_consts: dict[str, int] = {}
    for i, ln in enumerate(lines, start=1):
        m = re.search(r"""(?:\$|\b)([A-Za-z_]\w*)['"]?\s*(?:=>|[:=])\s*(["'`])((?:https?:)?//[^"'`\s]+)\2\s*[,;)]?\s*$""",
                      ln.split("//", 1)[0] if ln.lstrip().startswith("//") else ln)
        if m and LOCAL_URL_RE.search(m.group(3)) and not CANON_NAME_RE.search(m.group(1)) and \
                not _dev_only(text, starts[i - 1]):
            local_consts[m.group(1)] = i
    for name, line in local_consts.items():
        if any(CANON_NAME_RE.search(ln) and re.search(rf"(?<![\w$]){re.escape(name)}\b", ln)
               for j, ln in enumerate(lines, start=1) if j != line):
            out.append((line, "SEO_CANONICAL_LOCAL", f"canonical built from {name} = local URL"))
    for i, ln in enumerate(lines, start=1):
        s = ln.strip()
        if s.startswith(("//", "#", "*", "/*")):
            continue
        pos = starts[i - 1] + len(ln) - len(ln.lstrip())
        if CANON_NAME_RE.search(ln):
            for um in re.finditer(r"""(["'`])((?:https?:)?//[^"'`\s]+)""", ln):
                url = um.group(2)
                if not LOCAL_URL_RE.search(url):
                    continue
                ctx = "\n".join(lines[max(0, i - 6):i])
                if [u for u in URL_IN_TEXT_RE.findall(ln) if not LOCAL_URL_RE.search(u)] or \
                        _dev_only(text, starts[i - 1] + um.start()) or \
                        re.search(r"(?i)\b(?:dev|develop|development|local|test|testing|staging)\b\W{0,3}\s*(?::|=>|=|\{|\))",
                                  ctx + "\n" + ln[:um.start()]):
                    continue  # ternary / env branch: the dev value next to the production one
                out.append((i, "SEO_CANONICAL_LOCAL", f"canonical = {url[:80]}"))
                break
        if ROBOTS_HDR_RE.search(ln):
            stmt = " ".join(lines[i - 1:i + 2])
            if re.search(r"(?i)noindex|['\"]none['\"]", stmt) and not conditions(text, pos) and \
                    not PRIVATE_CODE_RE.search(low_rel) and \
                    not re.search(r"(?i)(?:class|function)\s+\w*(?:admin|private|staging|internal|noindex|preview)",
                                  "\n".join(lines[max(0, i - 15):i])) and \
                    not re.search(r"(?i)[\"'`]/?(?:admin|account|dashboard|internal|private|preview|staging|api|"
                                  r"login|auth|search|checkout|cart)\b", "\n".join(lines[max(0, i - 6):i])):
                out.append((i, "SEO_NOINDEX", "X-Robots-Tag: noindex"))
        if DISALLOW_ALL_RE.search(ln):
            near = "\n".join(lines[max(0, i - 8):i + 1]).lower()
            if "robots" in near and not conditions(text, pos):
                out.append((i, "SEO_ROBOTS_BLOCKS_ALL", "robots route: User-agent: * / Disallow: /"))
    return out


def _site_files(roots: list[Path], walked: list[Path], anchors: list[Tpl]) -> list[tuple[str, dict]]:
    robots, has = [], {"sitemap": False, "llms": False, "favicon": False, "robots_route": False}
    code_files = []
    for f in walked:
        n = f.name.lower()
        if n == "robots.txt":
            robots.append(f)
        elif re.match(r"sitemap[\w.-]*\.xml(?:\.gz)?$|sitemap\.(?:ts|js|mjs|tsx|php)$", n):
            has["sitemap"] = True
        elif n in {"llms.txt", "llms-full.txt"}:
            has["llms"] = True
        elif re.match(r"(?:favicon|apple-touch-icon)[\w.-]*\.(?:ico|png|svg)$|icon\.(?:ico|png|svg|tsx|ts|js)$", n):
            has["favicon"] = True
        elif re.match(r"robots\.(?:ts|js|mjs|tsx|php)$", n):
            has["robots_route"] = True
        elif f.suffix.lower() in CODE_EXT or f.name.lower().endswith(".blade.php"):
            code_files.append(f)
    need = {k for k in ("sitemap", "llms", "favicon", "robots_route") if not has[k]}
    pats = {"sitemap": re.compile(rb"(?i)sitemap[\w.-]*\.xml|\bsitemap\b\s*[:=(]|SitemapController|generate-?sitemap"),
            "llms": re.compile(rb"(?i)llms\.txt"),
            "favicon": re.compile(rb"(?i)rel\s*=\s*[\"']?(?:shortcut\s+)?icon|favicon"),
            "robots_route": re.compile(rb"(?i)[\"'`]/?robots\.txt[\"'`]|MapGet\([^)]*robots")}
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
    anchor = sorted(anchors, key=lambda t: (not re.search(r"(?i)(?:_layout|layout|index|app|base|master|default|head)\.",
                                                          t.path.name), t.lrel.count("/"), t.lrel))[0] \
        if anchors else None
    module = "razor-seo" if anchor is not None and anchor.engine == "razor" else "html-seo"

    def add(rule, source, guard, sink, reason, conf=0.7, path=None, line=None):
        if path is None:
            if anchor is None:
                return
            path, line = anchor.path, anchor.line(anchor.head[0])
        out.append((str(path), _f(rule, line, module, source, guard, sink, reason, conf)))

    public_robots = False
    if anchor is None:
        return out  # no public page (API, intranet, admin app): a blocking robots.txt is the point
    for r in robots:
        rel = rel_path(r, [str(x) for x in roots]).lower()
        try:
            content = r.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        comments = " ".join(ln.split("#", 1)[1] for ln in content.splitlines() if "#" in ln).lower()
        if NONSITE_RE.search(rel) or re.search(r"(?:^|[/_.-])(?:staging|private[\w-]*|preview|dev|test|internal)"
                                               r"(?:[/_.-]|$)", rel) or \
                re.search(r"staging|private|preview|development|\bdev\b|\btest|internal|non-?production", comments):
            continue  # robots.txt of a private / staging mode: blocking everything is its purpose
        public_robots = True
        agents, in_rules, sitemap_line = set(), False, False
        for i, raw in enumerate(content.splitlines(), start=1):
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
        if not sitemap_line and has["sitemap"]:  # a sitemap exists but robots does not point to it
            add("SEO_SITEMAP_NOT_IN_ROBOTS", "robots.txt without a Sitemap: line", "crawlers are not told where "
                "the sitemap is", "search engine discovery",
                "Add `Sitemap: https://your-site/sitemap.xml` to robots.txt.", 0.6, r, 1)
        elif sitemap_line:
            has["sitemap"] = True  # advertised at an absolute URL: generated elsewhere
    # Absence rules only for a curated public site that already ships robots.txt or a sitemap: without either, the
    # files may come from the host / CDN and a missing file has no line to point at.
    if not (public_robots or has["sitemap"]):
        return out
    if not robots and not has["robots_route"]:
        add("SEO_NO_ROBOTS_TXT", "no robots.txt in the project", "no robots.txt file or /robots.txt route",
            "search engine crawlers",
            "Add a robots.txt at the site root (public/ or wwwroot/) with the rules and a `Sitemap:` line.")
    if not has["sitemap"]:
        add("SEO_NO_SITEMAP", "no sitemap.xml in the project", "no sitemap file or generator found",
            "search engine discovery", "Add a sitemap.xml (static or generated) listing the public pages.", 0.6)
    if not has["llms"] and os.environ.get("VETGATE_SEO_LLMS") == "1":
        add("SEO_NO_LLMS_TXT", "no llms.txt in the project", "no llms.txt", "AI assistants / answer engines",
            "Optional: an /llms.txt with a short summary of the site and links to its key pages helps AI tools.",
            0.5)
    if not has["favicon"]:
        add("SEO_NO_FAVICON", "no favicon in the project", "no favicon file and no <link rel=\"icon\">",
            "browser tab / bookmarks / search results",
            "Add favicon.ico (or icon.svg / png) at the site root and a <link rel=\"icon\"> in the layout.")
    return out


def project_checks(roots: list[Path], pages: list[tuple[Path, str]]) -> list[tuple[str, dict]]:
    """6.23 API: robots / sitemap / favicon / llms.txt for these full HTML documents."""
    anchors = [Tpl(p, rel_path(p, [str(r) for r in roots]).lstrip("/"), t) for p, t in pages if is_document(t)]
    return _site_files(roots, list(_walk(roots)), anchors) if anchors else []
