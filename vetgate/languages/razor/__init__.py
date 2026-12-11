"""Razor views pack (.cshtml / .razor): unencoded HTML output (XSS_RAW_HTML).

Razor encodes `@expr` by default; XSS comes from explicitly raw output: `@Html.Raw(...)`,
`(MarkupString)...` and `new MarkupString(...)`. Line-based with balanced-paren argument extraction.
"""
import re
from pathlib import Path

from ...core import make_finding
from ..csharp.common import is_test_file  # noqa: F401

NAME = "razor"
EXTENSIONS = {".cshtml", ".razor", ".aspx", ".ascx", ".master"}
CLASSIC_EXTS = {".aspx", ".ascx", ".master"}  # WebForms: only `<%= expr %>` output is checked
FOCUSES = {"security": "razor-security", "practices": "razor-practices", "performance": "razor-performance",
           "seo": "razor-seo"}  # seo: opt-in, not in `all`

RAW_START_RE = re.compile(r"Html\.Raw\s*\(|new\s+MarkupString\s*\(|\(\s*MarkupString\s*\)\s*")
SAFE_ARG_RE = re.compile(
    r"^\s*(?:@?\"[^\"]*\"|(?:string\.Format\(\s*)?(?:[\w.]*\.)?T\(|Url\.\w+\(|Html\.(?:Action|Partial|ActionLink|RouteLink)|'[^']*'|nameof\(|Localizer\[|L\[|T\[|_localizer|Resources?\.|SharedResources|"
    r"Json\.Serialize\(|JsonSerializer\.Serialize\(|JsonConvert\.SerializeObject\(|Html\.Encode|HtmlEncoder|"
    r"[\w.]*[Ss]anitiz\w*\(|[\w.]*[Ee]ncode\w*\(|string\.Empty|\"\"|null)")
MONEY_ARG_RE = re.compile(r"^[\w.?]*\.\w*(?:Price|Total|Tax|Discount|Amount|Subtotal|Fee)\w*$")  # server-formatted money
REQUEST_RE = re.compile(r"\b(?:Request|Context\.Request|HttpContext\.Request|ViewContext\.HttpContext\.Request|"
                        r"Query|Form|RouteData|QueryString)\b")


def _arg_after(text: str, start: int, cast: bool) -> str:
    """Balanced-parenthesis argument starting at text[start] (inside '(' for calls; expression for casts)."""
    if cast:
        m = re.match(r"[\w.\[\]\"()?!]+", text[start:])
        return m.group(0) if m else ""
    depth, i = 1, start
    while i < len(text) and depth:
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
        i += 1
    return text[start:i - 1]


ASP_COMMENT_RE = re.compile(r"<%--.*?--%>", re.S)
ASP_OUTPUT_RE = re.compile(r"<%=(.*?)%>", re.S)
# request members that carry client data; Request.ApplicationPath, IsAuthenticated... do not
ASP_REQUEST_RE = re.compile(
    r"\bRequest\b(?!\s*\.\s*(?!QueryString|Form|Params|Cookies|Headers|RawUrl|PathInfo|Url\b|UserAgent|"
    r"ServerVariables|Item|Unvalidated|ContentType|UrlReferrer)\w)")
ASP_ENCODED_RE = re.compile(r"(?i)encode\w*\s*\(|\bint\.Parse|Convert\.To(?:Int|Bool|Decimal)")


def _classic_asp(text: str) -> list[dict]:
    """WebForms `<%= Request.QueryString["x"] %>` writes the value unencoded (`<%: %>` and `<%# %>` do not match)."""
    text = ASP_COMMENT_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)
    out = []
    for m in ASP_OUTPUT_RE.finditer(text):
        expr = m.group(1).strip()
        if not ASP_REQUEST_RE.search(expr) or ASP_ENCODED_RE.search(expr):
            continue
        line = text.count("\n", 0, m.start()) + 1
        f = make_finding(
            "XSS_RAW_HTML", line, severity="high", source=f"request data '{' '.join(expr.split())[:60]}'",
            guard="<%= %> writes the value to the page without HTML encoding (use <%: %> or HtmlEncode)",
            sink="HTML output (<%= %>)",
            reason="Raw output of request data runs attacker markup in every viewer's browser.")
        f["module"] = "razor-security"
        out.append(f)
    return out


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    from ...markup import analyze as markup_analyze
    text = source.decode("utf-8", errors="ignore")
    if path.suffix.lower() in CLASSIC_EXTS:
        return (_classic_asp(text) if "security" in focuses else []), False
    findings = markup_analyze(text, focuses, NAME)
    if "seo" in focuses:
        from ...seo import analyze as seo_analyze
        findings += seo_analyze(text, NAME, path, options.get("scan_roots"), options.get("seo_project", False))
    if "performance" in focuses:
        from ...markup import perf_analyze
        findings += perf_analyze(text, NAME)
    if "security" not in focuses:
        return findings, False
    line_starts = [0] + [i + 1 for i, ch in enumerate(text) if ch == "\n"]
    for m in RAW_START_RE.finditer(text):
        cast = "MarkupString)" in m.group(0).replace(" ", "")
        arg = _arg_after(text, m.end(), cast).strip()
        if not arg or SAFE_ARG_RE.match(arg) or MONEY_ARG_RE.match(arg):
            continue
        line = next(i for i in range(len(line_starts) - 1, -1, -1) if line_starts[i] <= m.start()) + 1
        from_request = bool(REQUEST_RE.search(arg))
        sink = "Html.Raw" if "Html.Raw" in m.group(0) else "MarkupString"
        f = make_finding(
            "XSS_RAW_HTML", line, severity="high" if from_request else "low",
            confidence=1.0 if from_request else 0.5,
            source=(f"request data '{arg[:60]}'" if from_request else f"view data '{arg[:60]}'"),
            guard=f"{sink} bypasses Razor's automatic HTML encoding",
            sink=f"HTML output ({sink})",
            reason=("Raw output of request data runs attacker markup in every viewer's browser." if from_request else
                    "Raw output of model/view data is stored XSS if that data ever contains user input; make sure it "
                    "is trusted or sanitized (e.g. HtmlSanitizer) before rendering it raw."),
        )
        f["module"] = "razor-security"
        findings.append(f)
    return findings, False
