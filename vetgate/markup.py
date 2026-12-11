"""Markup checks shared by HTML, JSX/TSX and Razor files (text scanner, no DOM).

- IMG_NO_ALT          <img> without alt text                       (practices, low)
- CLICK_NO_KEYBOARD   click handler on a non-interactive element    (practices, low)
                      with no keyboard handler / tabindex
- SCRIPT_NO_SRI       external <script src> / stylesheet without    (security, low; medium over http://)
                      integrity=, or loaded over plain http
"""
import re

from .core import make_finding

TAG_RE = re.compile(r"<([A-Za-z][\w.-]*)(?=[\s/>])")
NON_INTERACTIVE = {"div", "span", "li", "td", "tr", "p", "img", "section", "article", "header", "footer",
                   "label", "i", "svg", "figure", "ul", "main", "aside", "h1", "h2", "h3", "h4", "h5", "h6"}
CLICK_RE = re.compile(r"(?:^|\s)(?:onClick|onclick|\(click\)|@click|v-on:click|on:click)\s*=")
KEY_RE = re.compile(r"(?i)(?:^|\s)(?:on:?key(?:down|up|press)|\(key(?:down|up|press)[\w.]*\)|@key(?:down|up|press)|"
                    r"v-on:key(?:down|up|press)|tabindex)\s*=")
ROLE_RE = re.compile(r"""(?i)\brole\s*=\s*["'{]?\s*["']?(?:button|link|checkbox|menuitem|tab|switch|option)""")
SPREAD_RE = re.compile(r"\{\s*\.\.\.")


def _tag_end(text: str, i: int) -> int:
    """Index just past the '>' closing the tag that starts at text[i], skipping quotes and JSX {...}."""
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


def _attr(attrs: str, name: str) -> str | None:
    m = re.search(rf"""(?i)(?:^|\s){name}\s*=\s*(?:"([^"]*)"|'([^']*)'|\{{([^}}]*)\}}|([^\s>]+))""", attrs)
    if not m:
        return "" if re.search(rf"(?i)(?:^|\s){name}(?=[\s/>]|$)", attrs) else None
    return next(g for g in m.groups() if g is not None)


def _f(rule, line, module, severity="low", **kw):
    f = make_finding(rule, line, severity=severity, **kw)
    f["module"] = module
    return f


def analyze(text: str, focuses: list[str], lang: str) -> list[dict]:
    out: list[dict] = []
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

    for m in TAG_RE.finditer(text):
        tag = m.group(1)
        low = tag.lower()
        end = _tag_end(text, m.end())
        attrs = text[m.end():end - 1]
        line = line_of(m.start())
        spread = bool(SPREAD_RE.search(attrs))
        if "practices" in focuses:
            if tag in {"img", "Image"} and _attr(attrs, "alt") is None and not spread and \
                    _attr(attrs, "aria-hidden") is None and not re.search(r"(?i)role\s*=\s*[\"']?(?:presentation|none)", attrs):
                out.append(_f("IMG_NO_ALT", line, f"{lang}-practices", source=f"<{tag}> without alt",
                              guard="no text alternative", sink="screen readers / accessibility",
                              reason='Add alt="description", or alt="" for decorative images.'))
            if tag == low and low in NON_INTERACTIVE and CLICK_RE.search(attrs) and not KEY_RE.search(attrs) \
                    and not spread:
                out.append(_f("CLICK_NO_KEYBOARD", line, f"{lang}-practices", source=f"<{tag}> with a click handler",
                              guard="no keyboard handler / tabindex" + ("" if ROLE_RE.search(attrs) else ", no role"),
                              sink="keyboard-only users",
                              reason="Use a <button>, or add role, tabIndex=0 and an onKeyDown for Enter/Space."))
        if "security" in focuses and low in {"script", "link"}:
            url = _attr(attrs, "src") if low == "script" else _attr(attrs, "href")
            if low == "link" and not re.search(r"(?i)stylesheet|modulepreload|preload", attrs):
                continue
            if not url or not re.match(r"(?i)\s*(?:https?:)?//", url) or \
                    re.match(r"(?i)\s*(?:https?:)?//(?:localhost|127\.0\.0\.1|0\.0\.0\.0|fonts\.googleapis\.com|fonts\.bunny\.net|use\.typekit\.net)\b", url):
                continue
            insecure = url.strip().lower().startswith("http://")
            if insecure or _attr(attrs, "integrity") is None:
                out.append(_f("SCRIPT_NO_SRI", line, f"{lang}-security", severity="medium" if insecure else "low",
                              source=f"<{low}> from {url.strip()[:80]}",
                              guard="loaded over plain http" if insecure else "no integrity= (Subresource Integrity)",
                              sink="code running in your page",
                              reason=("Anyone on the network can replace this file; use https." if insecure else
                                      "If the CDN is compromised the script runs with full page access; add "
                                      'integrity="sha384-..." crossorigin="anonymous" or self-host it.')))
    return out


# ------------------------------------------------------------------ performance (front-end assets in views)
LOOP_OPEN_RE = re.compile(r"@(?:foreach|forelse|for|while)\b|<%[-=_]?\s*[^%]*(?:\bfor\s*\(|\.forEach\s*\(|\.map\s*\()|"
                          r"\{\{#each\b|\{%\s*for\b|v-for\s*=|\*ngFor\s*=|\{#each\b")
LOOP_CLOSE_RE = re.compile(r"@end(?:foreach|forelse|for|while)\b|\{\{/each\}\}|\{%\s*endfor\b|\{/each\}")


def perf_analyze(text: str, lang: str) -> list[dict]:
    """RENDER_BLOCKING_SCRIPT: external <script src> in <head> with no defer / async / type=module.
    IMG_NOT_LAZY: <img> repeated by a template loop with no loading= attribute (every row's image loads up front)."""
    out: list[dict] = []
    module = f"{lang}-performance"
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

    head = re.search(r"(?is)<head\b[^>]*>(.*?)</head\s*>", text)
    if head:
        for m in re.finditer(r"(?i)<script\b", text[head.start(1):head.end(1)]):
            pos = head.start(1) + m.start()
            end = _tag_end(text, pos + 7)
            attrs = text[pos + 7:end - 1]
            src = _attr(attrs, "src")
            typ = (_attr(attrs, "type") or "").lower()
            if not src or _attr(attrs, "defer") is not None or _attr(attrs, "async") is not None or "module" in typ:
                continue
            before = text[head.start(1):pos]
            if before.rfind("<!--") > before.rfind("-->"):
                continue  # inside a comment / IE conditional comment (legacy shim only old browsers load)
            out.append(_f("RENDER_BLOCKING_SCRIPT", line_of(pos), module, source=f"<script src=\"{src.strip()[:60]}\"> in <head>",
                          guard="no defer / async", sink="first paint",
                          reason="The browser stops parsing the page until this script downloads and runs; add "
                                 "defer (or async / type=module), or move it to the end of <body>.", confidence=0.7))
    lines = text.split("\n")
    depth, razor_until = 0, -1
    for i, ln in enumerate(lines):
        opened = bool(LOOP_OPEN_RE.search(ln))
        if opened:
            depth += 1
            if re.search(r"@(?:foreach|for|while)\b", ln) and lang == "razor":
                razor_until = i + 8
        for m in re.finditer(r"<img\b", ln):
            end = _tag_end(ln, m.start() + 4)
            attrs = ln[m.start() + 4:end - 1]
            in_loop = depth > 0 or i <= razor_until or "v-for" in attrs
            if in_loop and _attr(attrs, "loading") is None and _attr(attrs, "fetchpriority") is None:
                out.append(_f("IMG_NOT_LAZY", i + 1, module, source="<img> repeated by a template loop",
                              guard="no loading=\"lazy\"", sink="initial page load",
                              reason='Every image of the list is fetched before first paint; add loading="lazy" '
                                     "(and width / height to avoid layout shift).", confidence=0.6))
        if LOOP_CLOSE_RE.search(ln):
            depth = max(0, depth - len(LOOP_CLOSE_RE.findall(ln)))
        if re.search(r"<%[-_]?\s*\}\s*\)?\s*;?\s*[-_]?%>", ln) and depth > 0:
            depth -= 1
    return out
