"""SEO render model (r3): which head a page really gets once layouts, partials and child sections are put together.

A page's head is rarely in one file. Razor views get `_Layout.cshtml` through `_ViewStart`, Blade views `@extends` a
layout and fill `@yield` / `@stack` slots with `@section` / `@push`, EJS pages `include()` a head partial, Jinja-style
templates `{% extends %}` and override `{% block %}`. A tag missing from a child file is not missing from the page.

`Site` builds that model for a set of templates (a whole project, or one file on a lone / --diff scan) and reports:
- per rendered head: SEO_NO_TITLE / TITLE_LENGTH / NO_META_DESCRIPTION / DESCRIPTION_LENGTH / NO_OPENGRAPH /
  NO_VIEWPORT, and SEO_NOINDEX for an unconditional noindex that reaches a public page;
- per document: SEO_NO_LANG on the <html> line;
- per rendered body: SEO_MULTIPLE_H1 across layout + view + partials;
- per tag: SEO_IMG_LEGACY_FORMAT / SEO_IMG_NO_SIZE, SEO_CANONICAL_LOCAL.
Anything that cannot be resolved (raw output, helpers, unknown components, a layout slot with no child in sight) makes
the matching absence check stay silent.
"""
import bisect
import json
import re
from pathlib import Path

# ------------------------------------------------------------------ path classes (relative posix path, lower case)
# not a site page at all: internal docs, mockups, reports, demos, tests (no document / image checks)
NONSITE_RE = re.compile(r"(?:^|/)(?:docs?|documentation|examples?|samples?|demos?|mockups?|prototypes?|wireframes?|"
                        r"reports?|playground|sandbox|storybook|styleguide|style-guide|design-system|handbook|wiki|"
                        r"runbooks?|playbooks?|internal-docs|notes|kb|test|tests|spec|e2e|__tests__|"
                        r"fixtures?|benchmarks?|\.github)(?:/|$)|"
                        r"(?:^|/)[^/]*(?:mockup|wireframe|prototype|-demo|_demo|demo\.|report\.|-report|_report)[^/]*$")
# private pages: no description / OpenGraph / canonical needed, noindex on purpose, no viewport check (lang still matters)
PRIVATE_RE = re.compile(r"(?:^|[/_.-])(?:admin\w*|dashboard\w*|backoffice|back-office|portal|accounts?|login|logout|"
                        r"signin|sign-in|signup|sign-up|register|auth|identity|passwords?|reset|forgot\w*|profile|"
                        r"settings|internal|private[\w-]*|staging|manage|manager|panel|cms|members?|my-?account|"
                        r"billing|intranet|console|embed|sso|redirect|maintenance|previews?|verify\w*|"
                        r"two-factor|2fa|mfa|invoices?|orders?|tools?|intranet|staff|employees?|backend)(?:[/_.-]|$)")
# public-ish pages where noindex is the right call
INTENT_NOINDEX_RE = re.compile(r"(?:^|[/_.-])(?:thank\w*|confirm\w*|success|search\w*|results?|errors?|error\w*|"
                               r"4\d\d|5\d\d|not-?found|offline|unsubscribe\w*|print|drafts?|checkout|cart|"
                               r"preview\w*|staging|tags?|feed|amp)(?:[/_.-]|$)")
EMAIL_PATH_RE = re.compile(r"(?:^|[/._-])(?:e?mails?|newsletters?|notifications?|mailables?)(?:[/._-]|$)")
EMAIL_RE = re.compile(r"(?i)<!--\[if mso|mso-|bgcolor=|<table[^>]*role\s*=\s*[\"']presentation|<table[^>]*cellpadding")
SITE_DIR_RE = re.compile(r"(?:^|/)(?:public|wwwroot|static|www|htdocs|public_html|views|templates|pages|layouts|"
                         r"_layouts|_includes|site|web|resources)(?:/|$)")

# build output (SvelteKit / Next / Gatsby export, minified bundles): not the source the agent edits
GENERATED_RE = re.compile(r"/_app/immutable/|__NEXT_DATA__|/_next/static/|___gatsby|<!--\s*(?:generated|auto-?generated)|"
                          r"data-sveltekit-preload|<meta name=\"generator\" content=\"(?:Docusaurus|Hugo|Jekyll|"
                          r"MkDocs|Sphinx|Gatsby|VuePress|Hexo)")
FRAGMENT_PATH_RE = re.compile(r"(?:^|/)(?:partials?|includes?|_includes|components?|fragments?|shared/_(?!\w*layout)|"
                              r"_(?!\w*layout)[^/]*$)")
HEAD_RE = re.compile(r"(?i)<head(?=[\s>])")
HEAD_END_RE = re.compile(r"(?i)</head\s*>|<body(?=[\s>])")
HTML_TAG_RE = re.compile(r"(?i)<html(?=[\s>])([^>]*)>")
DYN_TEXT_RE = re.compile(r"@|\{\{|\{%|<\?|\$\{|<%|\{!!")
META_RE = re.compile(r"(?i)<meta\b([^>]*)>")
TITLE_RE = re.compile(r"(?is)<title\b[^>]*>(.*?)</title\s*>")
PLACEHOLDER_TITLE_RE = re.compile(r"(?i)^\s*(?:document|untitled(?: document)?|title|page title|my (?:web)?site|"
                                  r"(?:my )?(?:react|vue|vite|svelte|angular|next\.?js|nuxt|astro) app|"
                                  r"vite(?:\s*\+\s*[\w.]+)+|create react app|todo|lorem ipsum.*|"
                                  r"new page|welcome to (?:react|vue|vite))\s*$")
PLACEHOLDER_DESC_RE = re.compile(r"(?i)^\s*(?:web site created using create-react-app|description|page description|"
                                 r"todo\b.*|lorem ipsum.*|my (?:web)?site|a (?:vite|react|vue) (?:app|project)|"
                                 r"(?:enter|add) (?:a )?description(?: here)?)\s*\.?\s*$")
TITLE_MAX, DESC_MAX = 80, 230  # "far too long" / "extremely long": well past the ~60 / ~160 snippet limits
# shareable content: pages people link to, where a missing OpenGraph card shows (spec: typically article / blog pages)
SHAREABLE_RE = re.compile(r"(?:^|[/_.-])(?:blog|posts?|articles?|news|stor(?:y|ies)|journal|recipes?|products?|"
                          r"events?|press|magazine|podcasts?|episodes?)(?:[/_.-]|$)")
# a page whose own title / heading says it is a thank-you, search, error or preview page
INTENT_TEXT_RE = re.compile(r"(?i)<(?:title|h1)\b[^>]*>[^<]*(?:thank|search results|results for|not found|\b404\b|"
                            r"\b500\b|\berror\b|went wrong|preview|draft|order (?:confirmed|complete|received)|"
                            r"confirmation|unsubscribed|signed out|logged out)")
DESC_INTENT_RE = re.compile(r"(?i)name\s*=\s*[\"']description|@(?:yield|section|hasSection)\(\s*['\"](?:meta[_-]?)?"
                            r"description|ViewData\[\s*\"(?:Meta)?Description\"|ViewBag\.(?:Meta)?Description|"
                            r"\$(?:meta[_-]?)?description\b|<%[=-]\s*(?:\w+\.)?(?:meta[_-]?)?description\b|"
                            r"\{\{\s*(?:\w+\.)?(?:meta[_-]?)?description\b")


def attr(attrs: str, name: str) -> str | None:
    m = re.search(rf"""(?is)(?:^|\s)[:@]?{name}\s*=\s*(?:"([^"]*)"|'([^']*)'|\{{([^}}]*)\}}|([^\s>]+))""", attrs)
    if not m:
        return "" if re.search(rf"(?i)(?:^|\s){name}(?=[\s/>]|$)", attrs) else None
    return next(g for g in m.groups() if g is not None)


def engine_of(path: Path) -> str:
    n = path.name.lower()
    if n.endswith(".blade.php"):
        return "blade"
    s = path.suffix.lower()
    return {".cshtml": "razor", ".razor": "razor", ".ejs": "ejs", ".vue": "component", ".svelte": "component"}.get(
        s, "html")


class Tpl:
    def __init__(self, path: Path, rel: str, text: str):
        text = text.replace("\r\n", "\n")  # CRLF checkouts: same lines, simpler patterns
        self.path, self.rel, self.text = path, rel, text
        self.lrel = rel.lower()
        self.engine = engine_of(path)
        self.starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
        hm = HEAD_RE.search(text)
        self.head = None
        if hm:
            em = HEAD_END_RE.search(text, hm.end())
            self.head = (hm.start(), em.start() if em else min(len(text), hm.start() + 20000))
        hm2 = HTML_TAG_RE.search(text)
        self.html_tag = hm2
        self.email = bool(EMAIL_PATH_RE.search(self.lrel)) or bool(EMAIL_RE.search(text[:20000]))
        self.nonsite = bool(NONSITE_RE.search(self.lrel)) or bool(GENERATED_RE.search(text[:5000]))
        self.name = path.name[:-len(".blade.php")] if self.engine == "blade" else path.stem

    def line(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos)

    def first_code_line(self) -> int:
        for i, ln in enumerate(self.text.split("\n"), start=1):
            s = ln.strip()
            if s and not s.startswith(("@*", "{{--", "<%#", "{#", "<!--")):
                return i
        return 1


# ------------------------------------------------------------------ conditionals
BLADE_OPEN_RE = re.compile(r"@(?:if|unless|env|production|isset|auth|guest|can|cannot|switch|hasSection|"
                           r"sectionMissing|empty|php)\b|\{%-?\s*(?:if|unless|ifequal)\b|\{\{#(?:if|unless)\b")
BLADE_CLOSE_RE = re.compile(r"@end(?:if|unless|env|production|isset|auth|guest|can|cannot|switch|empty|php)\b|"
                            r"\{%-?\s*end(?:if|unless|ifequal)\b|\{\{/(?:if|unless)\b")
COND_HEADER_RE = re.compile(r"(?:\bif\b|\belse\b|\belseif\b|\belif\b|\bunless\b|\bswitch\b|\bcase\b|\?\s*\(?\s*$|"
                            r"&&\s*\(?\s*$|\bv-if\b|\*ngIf\b)")


def conditions(text: str, pos: int, limit: int = 30000) -> list[str]:
    """Headers of the template / code conditionals enclosing `pos` ([] = unconditional)."""
    out: list[str] = []
    lo = max(0, pos - limit)
    # <environment include="..."> (ASP.NET Core tag helper)
    last_open = text.rfind("<environment", lo, pos)
    if last_open != -1 and text.rfind("</environment", last_open, pos) == -1:
        end = text.find(">", last_open)
        out.append(text[last_open:end + 1 if end != -1 else pos])
    # directive blocks (Blade / Jinja / Handlebars)
    depth = 0
    toks = sorted([(m.start(), 1, m) for m in BLADE_OPEN_RE.finditer(text, lo, pos)] +
                  [(m.start(), -1, m) for m in BLADE_CLOSE_RE.finditer(text, lo, pos)], key=lambda t: t[0], reverse=True)
    for start, kind, m in toks:
        if kind == -1:
            depth += 1
        elif depth:
            depth -= 1
        else:
            eol = text.find("\n", start)
            out.append(text[start:eol if eol != -1 else pos])
    # brace blocks (C#, JS, PHP, Razor @if { }, EJS <% if (...) { %>)
    depth, i = 0, pos - 1
    while i >= lo:
        c = text[i]
        if c == "}":
            depth += 1
        elif c == "{":
            if depth:
                depth -= 1
            elif i > 0 and text[i - 1] in "{$" or text[i + 1:i + 2] in "{!":
                pass  # {{ }} / ${ } / {!! !!} are output, not blocks
            else:
                ls = text.rfind("\n", lo, i)
                ls2 = text.rfind("\n", lo, ls) if ls > lo else lo
                header = text[max(ls2, lo):i]
                header = re.sub(r"(?s)^.*(?:;|\}|%>)", "", header)  # only the statement that opens the block
                if COND_HEADER_RE.search(header):
                    out.append(header.strip())
        i -= 1
    return out


DEV_COND_RE = re.compile(r"(?i)develop|\bdev\b|isdev|is_dev|local|debug|NODE_ENV|APP_ENV|environment|staging|"
                         r"\btest(?:ing)?\b|!\s*(?:is)?prod|!==?\s*['\"]prod")


# ------------------------------------------------------------------ head expansion tokens per engine
RZ_TOKEN_RE = re.compile(
    r"@(?:await\s+)?RenderSection(?:Async)?\(\s*\"(?P<sec>\w+)\"[^)]*\)|"
    r"<partial\s+name\s*=\s*\"(?P<part>[^\"]+)\"[^>]*>|"
    r"@(?:await\s+)?Html\.(?:Render)?Partial(?:Async)?\(\s*\"(?P<part2>[^\"]+)\"[^)]*\)|"
    r"(?P<unk>@Html\.Raw\(|@(?:await\s+)?Component\.InvokeAsync|<vc:[\w-]+|@RenderBody\(\)|"
    r"<(?!environment\b)[a-z][a-z0-9]*(?:-[a-z0-9]+)+\b)")
BL_TOKEN_RE = re.compile(
    r"@yield\(\s*['\"](?P<yield>[\w.-]+)['\"]\s*(?:,\s*(?:(?P<q>['\"])(?P<ydef>.*?)(?P=q)|(?P<ydyn>[^)]+\)?))\s*)?\)|"
    r"@stack\(\s*['\"](?P<stack>[\w.-]+)['\"]\s*\)|"
    r"@section\(\s*['\"](?P<ssec>[\w.-]+)['\"]\s*\)(?P<sbody>.*?)@show\b|"
    r"@include(?:If|When|Unless|First)?\(\s*(?:[^,'\"()]+,\s*)?\[?\s*['\"](?P<inc>[\w.\-/:]+)['\"][^\n]*?\)|"
    r"<x-(?!slot\b)(?P<comp>[\w.\-:]+)[^>]*?/?>|"
    r"^[ \t]*\{\{\s*\$(?P<slot>\w+)\s*(?:\?\?[^}]*)?\}\}|"
    r"(?P<unk>\{!!|@(?:inertiaHead|livewire\b|seo\b|meta\b|metadata)[^\n]*)", re.M)
EJS_TOKEN_RE = re.compile(
    r"<%[-=_]?\s*include\(?\s*['\"]?(?P<inc>[\w./-]+?)(?:\.ejs)?['\"]?\s*(?:[,)][^%]*)?-?%>|"
    r"(?P<unk><%-\s*(?!include)[^%]*%>|<[a-z][a-z0-9]*(?:-[a-z0-9]+)+\b)")
JJ_TOKEN_RE = re.compile(
    r"\{%-?\s*block\s+(?P<blk>\w+)\s*-?%\}(?P<bbody>.*?)\{%-?\s*endblock\b[^%]*%\}|"
    r"\{%-?\s*include\s+['\"](?P<inc>[^'\"]+)['\"][^%]*%\}|\{\{>\s*(?P<inc2>[\w./-]+)[^}]*\}\}|"
    r"(?P<unk>\{\{\{[^}]*\}\}\}|\{\{\s*(?:ghost_head|head|meta_tags|seo)\b[^}]*\}\}|<!--#include|"
    r"<[a-z][a-z0-9]*(?:-[a-z0-9]+)+\b)", re.S)
TOKEN_RE = {"razor": RZ_TOKEN_RE, "blade": BL_TOKEN_RE, "ejs": EJS_TOKEN_RE, "html": JJ_TOKEN_RE}


class Head:
    """Concatenated head text of one rendered page, with a map back to the file / position each piece came from."""

    def __init__(self):
        self.parts: list[tuple[int, Tpl | None, int, str]] = []  # (offset in text, tpl, source pos, text)
        self.text = ""
        self.unknown = False

    def add(self, tpl: Tpl, pos: int, text: str):
        if text:
            self.parts.append((len(self.text), tpl, pos, text))
            self.text += text

    def add_synthetic(self, tpl: Tpl, pos: int, text: str):
        """Text that stands for a token (a yield default, an inline section value): every char maps to `pos`."""
        if text:
            self.parts.append((len(self.text), tpl, -pos - 1, text))
            self.text += text

    def source(self, off: int) -> tuple[Tpl, int]:
        i = bisect.bisect_right([p[0] for p in self.parts], off) - 1
        start, tpl, pos, _ = self.parts[max(i, 0)]
        return tpl, (-pos - 1 if pos < 0 else pos + (off - start))


# ------------------------------------------------------------------ the site
class Site:
    def __init__(self, files: list[tuple[Path, str, str]], roots: list[Path] | None = None, lone: bool = False,
                 code: list[tuple[Path, str, str]] | None = None, css: str = "", packages: list[tuple[Path, str]] = ()):
        """files = (path, rel posix path, text) of templates; code = (path, rel, text) of .cs/.js/.ts/.php files."""
        self.lone = lone
        self.tpls = [Tpl(p, r, t) for p, r, t in files]
        self.by_rel = {t.lrel: t for t in self.tpls}
        self.code = code or []
        self.css = css
        self.packages = list(packages)
        self.public_docs: list[Tpl] = []  # documents that render at least one public page
        self.auth_views = auth_views(self.code)
        live = [t for t in self.tpls if not (t.email or t.nonsite)]
        # the project shows it cares about descriptions / social cards somewhere: a page without them is a gap, not a
        # minimal page that never meant to carry them
        self.desc_intent = any(DESC_INTENT_RE.search(t.text) for t in live) or any(
            re.search(r"ViewData\[\s*\"(?:Meta)?Description\"|ViewBag\.(?:Meta)?Description|(?:res\.render|view)\([^;]{0,400}?"
                      r"\b(?:meta[_-]?|page[_-]?)?description['\"]?\s*(?:=>|:)", c[2], re.S) for c in self.code)
        self.og_intent = any(re.search(r"(?i)(?:property|name)\s*=\s*[\"'](?:og|twitter):", t.text) for t in live)
        self.layout_of: dict[int, Tpl] = {}
        self.contrib_of: dict[int, dict] = {}
        self.consumers: dict[int, list[Tpl]] = {}
        self._link()

    # ---------------------------------------------------------- resolution
    def find(self, ref: str, frm: Tpl, kind: str) -> Tpl | None:
        ref = ref.strip().replace("\\", "/")
        cands: list[str] = []
        if kind == "razor":
            r = ref.lstrip("~/")
            if r.endswith((".cshtml", ".razor")):
                cands = [r.lower()]
            else:
                cands = [f"{r.lower()}.cshtml", f"shared/{r.lower()}.cshtml"]
        elif kind == "blade":
            if "::" in ref:
                ref = ref.split("::", 1)[1]
            r = ref.replace(".", "/").lower()
            cands = [f"views/{r}.blade.php", f"{r}.blade.php", f"components/{r}.blade.php",
                     f"views/components/{r}.blade.php", f"{r}/index.blade.php"]
        elif kind == "ejs":
            r = ref.lower()
            if not r.endswith((".ejs", ".html")):
                r += ".ejs"
            base = frm.lrel.rsplit("/", 1)[0] if "/" in frm.lrel else ""
            joined = _norm(f"{base}/{r}" if base else r)
            if joined in self.by_rel:
                return self.by_rel[joined]
            cands = [r.lstrip("./"), f"views/{r.lstrip('./')}"]
        else:
            r = ref.lower().lstrip("./")
            cands = [r]
        hits = [t for c in cands for t in self.tpls if t is not frm and (t.lrel == c or t.lrel.endswith("/" + c))]
        if not hits:
            return None
        if kind == "razor":  # the layout closest to the view (same area / views root)
            return max(hits, key=lambda t: len(_common(t.lrel, frm.lrel)))
        return hits[0]

    def _razor_layout(self, t: Tpl) -> Tpl | None:
        name = t.path.name.lower()
        if name in {"_viewstart.cshtml", "_viewimports.cshtml"} or t.path.suffix.lower() == ".razor":
            return None
        m = None
        for m in re.finditer(r"\bLayout\s*=\s*(null|\"([^\"]*)\")", t.text):
            pass
        if m:
            return None if m.group(1) == "null" else self.find(m.group(2), t, "razor")
        if name.startswith("_") or t.head is not None or \
                re.search(r"/(?:components|editortemplates|displaytemplates)/", t.lrel):
            return None  # partials / view components / templates render without the layout
        parts = t.lrel.split("/")[:-1]
        while parts:  # nearest _ViewStart.cshtml up the tree
            vs = self.by_rel.get("/".join(parts) + "/_viewstart.cshtml")
            if vs:
                mm = re.search(r"\bLayout\s*=\s*\"([^\"]+)\"", vs.text)
                return self.find(mm.group(1), t, "razor") if mm else None
            parts.pop()
        vs = self.by_rel.get("_viewstart.cshtml")
        if vs:
            mm = re.search(r"\bLayout\s*=\s*\"([^\"]+)\"", vs.text)
            return self.find(mm.group(1), t, "razor") if mm else None
        return None

    def _link(self):
        for t in self.tpls:
            lay, contrib = None, {}
            if t.engine == "razor":
                lay = self._razor_layout(t)
                if lay:
                    contrib = razor_sections(t)
            elif t.engine == "blade":
                m = re.search(r"@extends\(\s*['\"]([\w.\-:/]+)['\"]", t.text)
                if m:
                    lay = self.find(m.group(1), t, "blade")
                    contrib = blade_sections(t)
                else:
                    for cm in re.finditer(r"<x-(?!slot\b)([\w.\-:]+)([^>]*)>", t.text):
                        comp = self.component(cm.group(1), t)
                        if comp is not None and self.root_doc(comp) is not None:
                            lay = comp
                            contrib = blade_component_contrib(t, cm)
                            break
            elif t.engine in {"html", "ejs"}:
                m = re.search(r"\{%-?\s*extends\s+['\"]([^'\"]+)['\"]", t.text)
                if m:
                    lay = self.find(m.group(1), t, "html")
                    contrib = jinja_blocks(t)
            if lay is None and t.head is None and t.engine in TOKEN_RE:
                # a page that includes its head (EJS head partial, @include('partials.head'), {% include 'head' %})
                for im in TOKEN_RE[t.engine].finditer(t.text):
                    g = im.groupdict()
                    ref = g.get("inc") or g.get("inc2") or g.get("part") or g.get("part2")
                    if not ref:
                        continue
                    inc = self.find(ref, t, t.engine if t.engine in {"razor", "blade", "ejs"} else "html")
                    if inc is not None and inc.head is not None:
                        lay = inc
                        break
            if lay is not None and lay is not t:
                self.layout_of[id(t)] = lay
                self.contrib_of[id(t)] = contrib
        included = set()  # templates other templates pull in as partials: fragments, not pages
        for t in self.tpls:
            rx = TOKEN_RE.get(t.engine)
            if rx is None or t.engine == "html" and "{%" not in t.text and "{{>" not in t.text:
                continue
            for m in rx.finditer(t.text):
                g = m.groupdict()
                ref = g.get("part") or g.get("part2") or (g.get("inc") if t.engine in {"blade", "razor"} else None)
                if ref:
                    inc = self.find(ref, t, t.engine if t.engine in {"razor", "blade", "ejs"} else "html")
                    if inc is not None and inc.head is None:
                        included.add(id(inc))
        for t in self.tpls:
            if id(t) in included and t.engine == "razor":
                self.layout_of.pop(id(t), None)
        for t in self.tpls:
            root, chain = self.chain(t)
            if root is not None and root is not t:
                self.consumers.setdefault(id(root), []).append(t)

    def component(self, name: str, frm: Tpl) -> Tpl | None:
        r = name.replace("::", "/").replace(".", "/").lower()
        t = self.find(r, frm, "blade") or self.find(f"components/{r}", frm, "blade")
        if t is None and r.endswith("-layout"):  # Breeze: <x-app-layout> renders layouts/app.blade.php
            t = self.find(f"layouts/{r[:-len('-layout')]}", frm, "blade")
        return t

    def chain(self, t: Tpl) -> tuple[Tpl | None, list[Tpl]]:
        """(document that holds the <head>, [t, intermediate layouts...])."""
        seen, cur, path = set(), t, [t]
        while cur is not None and id(cur) not in seen:
            seen.add(id(cur))
            if cur.head is not None:
                return cur, path[:-1]
            cur = self.layout_of.get(id(cur))
            if cur is not None:
                path.append(cur)
        return None, path

    def root_doc(self, t: Tpl) -> Tpl | None:
        return self.chain(t)[0]

    # ---------------------------------------------------------- head expansion
    def expand(self, tpl: Tpl, a: int, b: int, contrib: dict, has_child: bool, head: Head, depth: int = 0):
        if depth > 6:
            head.unknown = True
            return
        rx = TOKEN_RE.get(tpl.engine)
        pos = a
        if rx is not None:
            for m in rx.finditer(tpl.text, a, b):
                if m.end() > b:
                    break
                head.add(tpl, pos, tpl.text[pos:m.start()])
                pos = m.end()
                g = m.groupdict()
                name = g.get("sec") or g.get("yield") or g.get("stack") or g.get("ssec") or g.get("blk") or g.get("slot")
                ref = g.get("part") or g.get("part2") or g.get("inc") or g.get("inc2")
                if g.get("unk"):
                    head.unknown = True
                elif name:
                    items = contrib.get(name.lower())
                    if items:
                        for it in items:
                            if it[0] == "text":
                                head.add_synthetic(it[1], it[2], it[3])
                            else:
                                self.expand(it[1], it[2], it[3], {}, True, head, depth + 1)
                    elif g.get("ydef") is not None:
                        head.add_synthetic(tpl, m.start(), g["ydef"])
                    elif g.get("ydyn"):
                        head.add_synthetic(tpl, m.start(), "{{dyn}}")
                    elif g.get("sbody") is not None or g.get("bbody") is not None:
                        s = m.start("sbody") if g.get("sbody") is not None else m.start("bbody")
                        e = m.end("sbody") if g.get("sbody") is not None else m.end("bbody")
                        self.expand(tpl, s, e, contrib, has_child, head, depth + 1)
                    elif not has_child:
                        head.unknown = True  # a slot and no child in sight: anything may land here
                        head.add_synthetic(tpl, m.start(), "{{dyn}}")
                elif ref:
                    kind = tpl.engine if tpl.engine in {"razor", "blade", "ejs"} else "html"
                    inc = self.find(ref, tpl, kind)
                    if inc is None or inc is tpl:
                        head.unknown = True
                    else:
                        self.expand(inc, 0, len(inc.text), contrib, has_child, head, depth + 1)
                elif g.get("comp"):
                    comp = self.component(g["comp"], tpl)
                    if comp is None:
                        head.unknown = True
                    else:
                        self.expand(comp, 0, len(comp.text), contrib, has_child, head, depth + 1)
        head.add(tpl, pos, tpl.text[pos:b])

    def rendered_head(self, doc: Tpl, child: Tpl | None) -> Head:
        head = Head()
        contrib: dict = {}
        if child is not None:
            _, chain = self.chain(child)
            for t in chain:  # the child's sections win over an intermediate layout's
                for k, v in self.contrib_of.get(id(t), {}).items():
                    contrib.setdefault(k, []).extend(v)
        self.expand(doc, doc.head[0], doc.head[1], contrib, child is not None or self.lone is False and
                    not self.is_layout(doc), head)
        if child is None and FRAGMENT_PATH_RE.search(doc.lrel):
            head.unknown = True  # a head partial nobody in sight includes: the page around it is unknown
        return head

    def is_layout(self, t: Tpl) -> bool:
        return bool(re.search(r"@?RenderBody\(\)|@yield\(\s*['\"]content['\"]|\{\{\s*\$slot\s*\}\}|<%-\s*body\s*%>|"
                              r"\{%-?\s*block\s+(?:content|body|main)\b", t.text))

    # ---------------------------------------------------------- page classes
    def razor_authorized(self, t: Tpl) -> bool:
        if re.search(r"@attribute\s*\[Authorize", t.text):
            return True
        parts = t.lrel.split("/")
        if t.engine != "razor" or len(parts) < 2:
            return False
        ctrl = parts[-2] + "controller"
        for p, rel, text in self.code:
            low = rel.lower()
            if low == t.lrel + ".cs":  # Razor Pages PageModel
                if re.search(r"\[Authorize", text):
                    return True
            elif Path(low).stem == ctrl:
                m = re.search(r"(?s)((?:\[[^\]]*\]\s*)*)(?:public\s+)?(?:sealed\s+)?(?:partial\s+)?class\s+\w+Controller",
                              text)
                if m and "[Authorize" in m.group(1) and "[AllowAnonymous" not in m.group(1):
                    return True
        return False

    def private(self, page: Tpl, doc: Tpl) -> bool:
        return bool(PRIVATE_RE.search(page.lrel) or PRIVATE_RE.search(doc.lrel)) or self.razor_authorized(page) or \
            page.name.lower() in self.auth_views or doc.name.lower() in self.auth_views

    def tpl_private(self, t: Tpl) -> bool:
        """A template that only renders private / not-for-search pages (its own path, layout, auth, or intent)."""
        root = self.root_doc(t) or t
        return self.private(t, root) or bool(INTENT_NOINDEX_RE.search(t.lrel)) or \
            bool(INTENT_TEXT_RE.search(t.text)) or bool(PRIVATE_RE.search(root.lrel))

    def site_page(self, page: Tpl, doc: Tpl) -> bool:
        if page.email or doc.email or page.nonsite or doc.nonsite:
            return False
        if self.lone or page.engine in {"razor", "blade", "ejs"} or doc.engine in {"razor", "blade", "ejs"}:
            return True
        if page.engine == "html" and re.search(r"\{%-?\s*extends", page.text):
            return True
        if SITE_DIR_RE.search(doc.lrel) or self.spa_entry(doc) is not None:
            return True
        if "/" in doc.lrel:
            return False
        # a page at the project root: a static site (an index.html there) unless the root package is a library
        if doc.lrel != "index.html" and "index.html" not in self.by_rel:
            return False
        pkg = next((txt for rel, txt in self.packages if rel.lower() == "package.json"), None)
        return not (pkg and re.search(r'"(?:main|module|exports|files)"\s*:', pkg) and '"private": true' not in pkg)

    def spa_entry(self, doc: Tpl) -> dict | None:
        """Vite / CRA style entry: index.html next to a package.json, with a mount node and a module script."""
        if doc.path.name.lower() != "index.html":
            return None
        d = doc.lrel.rsplit("/", 1)[0] if "/" in doc.lrel else ""

        app_dir = d[:-len("public")].rstrip("/") if d == "public" or d.endswith("/public") else d  # CRA: public/

        def here(rel: str) -> bool:
            return (rel.rsplit("/", 1)[0] if "/" in rel else "") in {d, app_dir}

        pkg = next((txt for rel, txt in self.packages if rel.lower().endswith("package.json") and here(rel)), None)
        vcfg = " ".join(txt for rel, txt in self.packages if "vite.config." in rel.lower() and here(rel))
        mount = re.search(r"(?i)<div[^>]*\bid\s*=\s*[\"'](?:root|app|__next|main|svelte)[\"']", doc.text)
        module = re.search(r"(?i)<script[^>]*type\s*=\s*[\"']module[\"']|/src/main\.|/src/index\.", doc.text)
        if not (mount and (module or pkg)):
            return None
        info = {"lib": False, "managed": False, "private": False}
        if pkg:
            try:
                data = json.loads(pkg)
            except ValueError:
                data = {}
            deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
            if any(k in data for k in ("main", "module", "exports", "files")) and not data.get("private"):
                info["lib"] = True
            if any(re.match(r"react-helmet|@unhead/|@vueuse/head|vite-ssg|vite-react-ssg|vike|vite-plugin-ssr|"
                            r"react-snap|vite-plugin-prerender|@prerenderer/|react-snapshot|vite-plugin-html|"
                            r"@solidjs/meta|svelte-meta|vue-meta|@tanstack/start|astro$|next$|nuxt$|gatsby$", k)
                   for k in deps):
                info["managed"] = True
            name = str(data.get("name") or "")
            if PRIVATE_RE.search("/" + name.lower() + "/"):
                info["private"] = True
        title = TITLE_RE.search(doc.text)
        if title and PRIVATE_RE.search("/" + re.sub(r"\W+", "-", title.group(1).lower()).strip("-") + "/"):
            info["private"] = True
        if re.search(r"\blib\s*:", vcfg):
            info["lib"] = True
        return info

    # ---------------------------------------------------------- checks
    def findings(self) -> list[tuple[Tpl, int, str, str]]:
        """(tpl, line, rule, detail)."""
        out: dict[tuple, tuple] = {}

        def add(tpl, line, rule, detail=""):
            out.setdefault((tpl.rel, line, rule), (tpl, line, rule, detail))

        for doc in self.tpls:
            if doc.head is None:
                continue
            self._doc(doc, add)
        self._h1(add)
        for t in self.tpls:
            if not (t.email or t.nonsite):
                self._tags(t, add)
        return list(out.values())

    def _doc(self, doc: Tpl, add):
        if doc.email or doc.nonsite:
            return
        cons = [c for c in self.consumers.get(id(doc), []) if c.head is None]
        layoutish = self.is_layout(doc) or bool(cons)
        spa = self.spa_entry(doc)
        if spa is not None and spa["lib"]:
            return  # a library's demo / dev page
        pages = [(c, self.rendered_head(doc, c)) for c in cons] or [(None, self.rendered_head(doc, None))]
        # <html lang>: once per document, private pages included
        if doc.html_tag is not None and attr(doc.html_tag.group(1), "lang") is None and \
                not re.search(r"(?i)[:\[]lang\b|xml:lang", doc.html_tag.group(1)) and \
                any(self.site_page(c or doc, doc) for c, _ in pages):
            add(doc, doc.line(doc.html_tag.start()), "SEO_NO_LANG", "<html> without lang")
        if doc.html_tag is None and doc.engine in {"ejs", "html"} and not layoutish and not cons and \
                re.search(r"(?i)<!doctype", doc.text) is None and self.lone is False:
            pass
        head_line = doc.line(doc.head[0])
        issues: dict[tuple, list] = {}  # (rule, tpl.rel, line) -> [pages affected]
        relevant: dict[str, list] = {"public": [], "site": []}
        for child, head in pages:
            page = child or doc
            if not self.site_page(page, doc):
                continue
            relevant["site"].append(child)
            private = self.private(page, doc) or (spa is not None and spa["private"])
            intentional = private or bool(INTENT_NOINDEX_RE.search(page.lrel)) or bool(INTENT_TEXT_RE.search(
                page.text if page is not doc else doc.text))
            private = intentional  # error / search / thank-you pages are not meant to be found: no description needed
            noindex_tags = []
            for mm in META_RE.finditer(head.text):
                a = mm.group(1)
                name = (attr(a, "name") or attr(a, "property") or "").lower()
                content = attr(a, "content") or ""
                if name in {"robots", "googlebot"} and "noindex" in content.lower() and not DYN_TEXT_RE.search(content):
                    noindex_tags.append(mm.start() + max(0, mm.group(0).lower().find("noindex")))
            public = not private and not noindex_tags
            for off in noindex_tags:
                src, pos = head.source(off)
                if intentional or conditions(src.text, pos):
                    public = False
                    continue
                public = True
                issues.setdefault(("SEO_NOINDEX", src.rel, src.line(pos), "tag"), []).append(child)
            if public:
                relevant["public"].append(child)
                if doc not in self.public_docs:
                    self.public_docs.append(doc)
            self._head_items(doc, child, head, head_line, public, spa, issues)
        self._report(doc, issues, relevant, add)

    def _head_items(self, doc, child, head, head_line, public, spa, issues):
        text = head.text
        metas = {}
        for mm in META_RE.finditer(text):
            a = mm.group(1)
            name = (attr(a, "name") or attr(a, "property") or "").lower()
            if name:
                metas.setdefault(name, (mm.start(), attr(a, "content")))
        managed = spa is not None and spa["managed"]
        if not public:
            return  # private / intent pages: only lang is judged (owner decision, round 3)
        if metas.get("viewport") is None and not head.unknown and not managed:
            issues.setdefault(("SEO_NO_VIEWPORT", doc.rel, head_line, "missing"), []).append(child)
        tm = TITLE_RE.search(text)
        if tm is None:
            if not head.unknown and not re.search(r"(?i)<title\b", text) and not managed:
                issues.setdefault(("SEO_NO_TITLE", doc.rel, head_line, "missing"), []).append(child)
        else:
            val = tm.group(1)
            src, pos = head.source(tm.start(1) if tm.group(1) else tm.start())
            if child is not None and doc.engine == "razor" and \
                    re.fullmatch(r"\s*@(?:ViewData\[\"Title\"\]|ViewBag\.Title)\s*", val) and \
                    not any(re.search(r"ViewData\[\"Title\"\]\s*=|ViewBag\.Title\s*=", t.text)
                            for t in self.chain(child)[1]) and \
                    not any(re.search(r"ViewData\[\"Title\"\]\s*=|ViewBag\.Title\s*=", c[2]) for c in self.code):
                issues.setdefault(("SEO_NO_TITLE", src.rel, src.line(pos), "empty (the view never sets it)"),
                                  []).append(child)
            elif not DYN_TEXT_RE.search(val):
                v = " ".join(val.split())
                if not v:
                    issues.setdefault(("SEO_NO_TITLE", src.rel, src.line(pos), "empty"), []).append(child)
                elif PLACEHOLDER_TITLE_RE.match(v) and not managed:
                    issues.setdefault(("SEO_NO_TITLE", src.rel, src.line(pos), "placeholder"), []).append(child)
                elif len(v) > TITLE_MAX:
                    issues.setdefault(("SEO_TITLE_LENGTH", src.rel, src.line(pos), str(len(v))), []).append(child)
        desc = metas.get("description")
        if desc is None:
            if not head.unknown and not managed and (self.desc_intent or spa is not None or
                                                     any(k.startswith("og:") for k in metas)):
                issues.setdefault(("SEO_NO_META_DESCRIPTION", doc.rel, head_line, "missing"), []).append(child)
        else:
            off, content = desc
            content = content or ""
            cm = re.search(r"(?is)content\s*=\s*[\"']", text[off:off + 2000])
            src, pos = head.source(off + (cm.end() if cm else 0))
            if not DYN_TEXT_RE.search(content):
                v = " ".join(content.split())
                if not v or PLACEHOLDER_DESC_RE.match(v):
                    issues.setdefault(("SEO_NO_META_DESCRIPTION", src.rel, src.line(pos), "empty" if not v else
                                       "placeholder"), []).append(child)
                elif len(v) > DESC_MAX:
                    issues.setdefault(("SEO_DESCRIPTION_LENGTH", src.rel, src.line(pos), str(len(v))), []).append(child)
        social = [k for k in metas if k.startswith(("og:", "twitter:"))]
        image = any(k in metas for k in ("og:image", "og:image:url", "og:image:secure_url", "twitter:image"))
        shareable = spa is not None or self.og_intent or bool(SHAREABLE_RE.search((child or doc).lrel)) or \
            bool(re.search(r"(?i)og:type", (child or doc).text))
        if not head.unknown and not managed and (not social or not image) and shareable:
            issues.setdefault(("SEO_NO_OPENGRAPH", doc.rel, head_line, "missing" if not social else "no og:image"),
                              []).append(child)

    def _report(self, doc, issues, relevant, add):
        for (rule, rel, line, kind), affected in issues.items():
            src = self.by_rel.get(rel.lower(), doc)
            pool = relevant["public"]
            if rule == "SEO_NO_OPENGRAPH":  # only the pages meant to be shared count
                pool = [c for c in pool if c is None or self.og_intent or SHAREABLE_RE.search(c.lrel) or
                        re.search(r"(?i)og:type", c.text)]
            if src is not doc and src not in [c for c in affected if c is not None] or rule == "SEO_NOINDEX":
                add(src, line, rule, kind)  # comes from a child / partial (or a tag): its own line
                continue
            if None in affected or len([c for c in pool if c is not None]) <= len(affected):
                add(src, line, rule, kind)  # every page of this layout has it: the layout's line
            else:
                for c in affected:  # only some pages: the page that does not fill the slot
                    add(c, c.first_code_line(), rule, kind)

    # ---------------------------------------------------------- h1
    def _h1(self, add):
        groups: list[list[Tpl]] = []
        for doc in self.tpls:
            if doc.head is None or doc.email or doc.nonsite:
                continue
            cons = [c for c in self.consumers.get(id(doc), []) if c.head is None]
            for c in cons or [None]:
                files = [doc] + (self.chain(c)[1] if c is not None else [])
                groups.append(files)
        covered = {id(t) for g in groups for t in g}
        for t in self.tpls:  # fragments / components nobody includes: judged alone
            if id(t) not in covered and t.head is None and not (t.email or t.nonsite) and not self._included(t):
                groups.append([t])
        for files in groups:
            allf, seen = [], set()

            def walk(t, depth):
                if id(t) in seen or depth > 3:
                    return
                seen.add(id(t))
                allf.append(t)
                rx = TOKEN_RE.get(t.engine)
                if rx is None:
                    return
                for m in rx.finditer(t.text):
                    g = m.groupdict()
                    ref = g.get("part") or g.get("part2") or g.get("inc") or g.get("inc2")
                    if ref:
                        inc = self.find(ref, t, t.engine if t.engine in {"razor", "blade", "ejs"} else "html")
                        if inc is not None:
                            walk(inc, depth + 1)
                    elif g.get("comp"):
                        comp = self.component(g["comp"], t)
                        if comp is not None:
                            walk(comp, depth + 1)

            page = files[1] if len(files) > 1 else files[0]
            if self.tpl_private(page) or (len(files) > 1 and self.tpl_private(files[0])):
                continue  # private / not-for-search page: heading structure is not a search issue there
            for f in files:
                walk(f, 0)
            top, sect = [], []
            for f in allf:
                for line, kind in h1s(f):
                    if kind in {"article", "aside"}:
                        continue  # its own sectioning context (repeated posts, sidebars)
                    (sect if kind else top).append((f, line))
            involved = top if len(top) > 1 else (top + sect if len(sect) == 1 and top else [])
            if len(involved) < 2:
                continue
            files_inv = {id(f) for f, _ in involved}
            for f, line in (involved[1:] if len(files_inv) == 1 else involved):
                add(f, line, "SEO_MULTIPLE_H1", f"{len(involved)} <h1> on the rendered page")

    def _included(self, t: Tpl) -> bool:
        stem = t.name.lower().lstrip("_")
        return any(stem in o.text.lower() for o in self.tpls if o is not t)

    # ---------------------------------------------------------- per tag
    def _tags(self, t: Tpl, add):
        from .seo import img_issues, canonical_issues
        if not self.tpl_private(t):  # page-experience scores only matter for pages search engines rank
            for line, rule, detail in img_issues(t.text, self.css):
                add(t, line, rule, detail)
        for line, rule, detail in canonical_issues(t.text):
            add(t, line, rule, detail)


AUTH_MW_RE = re.compile(r"(?i)\b(?:requireAuth\w*|ensureAuth\w*|isAuth\w*|isLoggedIn|requireLogin|loggedIn|"
                        r"authenticate\w*|requireUser|requireAdmin|isAdmin|checkAuth|protect(?:ed)?|"
                        r"passport\.authenticate)\b")


def auth_views(code) -> set[str]:
    """Names of views rendered only behind authentication (Laravel auth middleware groups / controllers, Express routes
    with an auth middleware). Lower-case last path part of the view name."""
    out: set[str] = set()

    def name(v: str) -> str:
        return re.split(r"[./]", v.strip())[-1].lower()

    for _, rel, text in code:
        low = rel.lower()
        if low.endswith(".php"):
            for m in re.finditer(r"middleware\(\s*\[?[^)]*['\"](?:auth|verified|admin)[\w:,'\" ]*\]?\s*\)", text):
                body = text[m.end():m.end() + 6000]
                g = re.search(r"->group\(\s*function\s*\([^)]*\)\s*\{", body[:200])
                if g:  # route group: up to its closing brace
                    depth, i = 1, g.end()
                    while i < len(body) and depth:
                        depth += {"{": 1, "}": -1}.get(body[i], 0)
                        i += 1
                    seg = body[g.end():i]
                elif "__construct" in text[max(0, m.start() - 300):m.start()]:
                    seg = text  # controller-wide auth middleware
                else:
                    seg = body[:300]
                for v in re.findall(r"(?:\bview\(|Route::view\([^,]+,)\s*['\"]([\w./-]+)['\"]", seg):
                    out.add(name(v))
        elif low.endswith((".js", ".ts", ".mjs", ".cjs")):
            for m in re.finditer(r"\.(?:get|post|all|use)\(\s*['\"`][^'\"`]*['\"`]\s*,([^\n]*)", text):
                if AUTH_MW_RE.search(m.group(1)):
                    for v in re.findall(r"res\.render\(\s*['\"`]([\w./-]+)", text[m.start():m.start() + 1500])[:1]:
                        out.add(name(v))
    return out


def _common(a: str, b: str) -> str:
    out = []
    for x, y in zip(a.split("/"), b.split("/")):
        if x != y:
            break
        out.append(x)
    return "/".join(out)


def _norm(p: str) -> str:
    out: list[str] = []
    for part in p.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if out:
                out.pop()
        else:
            out.append(part)
    return "/".join(out)


def razor_sections(t: Tpl) -> dict:
    out: dict = {}
    for m in re.finditer(r"@section\s+(\w+)\s*\{", t.text):
        depth, i = 1, m.end()
        while i < len(t.text) and depth:
            if t.text[i] == "{":
                depth += 1
            elif t.text[i] == "}":
                depth -= 1
            i += 1
        out.setdefault(m.group(1).lower(), []).append(("range", t, m.end(), i - 1))
    return out


def blade_sections(t: Tpl) -> dict:
    out: dict = {}
    for m in re.finditer(r"@section\(\s*['\"]([\w.-]+)['\"]\s*,\s*(?:(['\"])(.*?)\2|([^\n]*))\s*\)[ \t]*$", t.text,
                         re.M):
        val = m.group(3) if m.group(3) is not None else "{{dyn}}"
        out.setdefault(m.group(1).lower(), []).append(("text", t, m.start(), val))
    for m in re.finditer(r"@(?:section|push|prepend|pushOnce|prependOnce)\(\s*['\"]([\w.-]+)['\"]\s*\)(.*?)"
                         r"@(?:endsection|stop|show|overwrite|endpush|endprepend|endPushOnce|endPrependOnce)\b",
                         t.text, re.S):
        out.setdefault(m.group(1).lower(), []).append(("range", t, m.start(2), m.end(2)))
    return out


def blade_component_contrib(t: Tpl, cm) -> dict:
    out: dict = {}
    for m in re.finditer(r"<x-slot(?::(\w+)|\s+name\s*=\s*['\"](\w+)['\"])[^>]*>(.*?)</x-slot\s*>", t.text, re.S):
        out.setdefault((m.group(1) or m.group(2)).lower(), []).append(("range", t, m.start(3), m.end(3)))
    for am in re.finditer(r"(?:^|\s):?([\w-]+)\s*=\s*\"([^\"]*)\"", cm.group(2)):
        out.setdefault(am.group(1).lower(), []).append(("text", t, cm.start(), am.group(2)))
    return out


def jinja_blocks(t: Tpl) -> dict:
    out: dict = {}
    for m in re.finditer(r"\{%-?\s*block\s+(\w+)\s*-?%\}(.*?)\{%-?\s*endblock\b[^%]*%\}", t.text, re.S):
        out.setdefault(m.group(1).lower(), []).append(("range", t, m.start(2), m.end(2)))
    return out


# ------------------------------------------------------------------ h1 helpers
SECTIONING = {"article", "section", "aside", "nav"}
ELSE_RE = re.compile(r"(?i)@else\b|@elseif\b|\}\s*else\b|\belse\s*\{|\{:else\b|\{\{\s*else\b|\{\{\^|v-else\b|"
                     r"@case\b|\bcase\s+[^:]+:|@empty\b|\{%-?\s*(?:else|elif|elsif)\b|<%\s*\}\s*else|\*ngIf|:else\b")
COND_ATTR_RE = re.compile(r"(?i)\b(?:v-if|v-else(?:-if)?|v-show|\*ngIf|x-if|x-show|@if)\b")
TAG_RE = re.compile(r"<(/?)([A-Za-z][\w:.-]*)(?=[\s/>])")


def h1s(t: Tpl) -> list[tuple[int, str]]:
    """(line, innermost sectioning element: article / section / aside / nav / "") of the <h1> tags of a file's body
    that render together."""
    text = t.text
    start = t.head[1] if t.head else 0
    stack: list[str] = []
    found: list[tuple[int, int, str]] = []
    for m in TAG_RE.finditer(text, start):
        tag = m.group(2).lower()
        if tag in SECTIONING:
            if not m.group(1):
                stack.append(tag)
            elif tag in stack:
                del stack[len(stack) - 1 - stack[::-1].index(tag)]
        elif tag == "h1" and not m.group(1):
            end = text.find(">", m.end())
            attrs = text[m.end():end if end != -1 else m.end()]
            if COND_ATTR_RE.search(attrs) or re.search(r"(?i)\b(?:sr-only|visually-hidden|screen-reader)", attrs):
                continue
            found.append((m.start(), t.line(m.start()), next((x for x in stack if x in {"article", "aside"}), stack[-1] if stack
                                                              else "")))
    out: list[tuple[int, str]] = []
    prev = None
    for pos, line, sect in found:
        if prev is not None and ELSE_RE.search(text[prev:pos]):
            prev = pos
            continue  # alternative branch: only one renders
        prev = pos
        out.append((line, sect))
    return out
