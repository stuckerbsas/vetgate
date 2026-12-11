"""PHP language pack (.php, .phtml; Blade .blade.php gets only the {!! !!} XSS check)."""
import re
from pathlib import Path

NAME = "php"
EXTENSIONS = {".php", ".phtml"}
FOCUSES = {
    "security": "php-security",
    "debug": "php-debug",
    "quality": "php-quality",
    "practices": "php-practices",
    "performance": "php-performance",
    "seo": "php-seo",  # opt-in, not in `all`: Blade views only
}
TEST_RE = re.compile(r"(?i)(?:^|/)(?:tests?|spec)/|Test\.php$|_test\.php$|\.test\.php$")


def is_test_file(path: Path) -> bool:
    return bool(TEST_RE.search(path.as_posix()))


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    from ...projectfacts import set_scope
    set_scope(options)
    findings: list[dict] = []
    if path.name.lower().endswith(".blade.php"):
        if "security" in focuses:
            from .security import analyze_blade
            findings += analyze_blade(source.decode("utf-8", errors="ignore"))
            from ...sec_r3 import template_raw_output
            findings += template_raw_output("blade", source.decode("utf-8", errors="ignore"), findings, path)
            from .hardening import analyze_blade as blade_hardening
            findings += blade_hardening(source.decode("utf-8", errors="ignore"))
        if "seo" in focuses:
            from ...seo import analyze as seo_analyze
            findings += seo_analyze(source.decode("utf-8", errors="ignore"), NAME, path, options.get("scan_roots"),
                                    options.get("seo_project", False))
        if "performance" in focuses:
            from .qp import blade_perf
            findings += blade_perf(source.decode("utf-8", errors="ignore"))
        for f in findings:
            f.setdefault("language", NAME)
        return findings, False
    if max((len(x) for x in source[:200_000].split(b"\n")), default=0) > 3000:
        return [], False  # minified / generated
    from .common import parser
    root = parser.parse(source).root_node
    foreign: list[dict] = []
    if "security" in focuses:
        from . import cost, security, xfile
        facts: dict = {}
        own = security.analyze(root, source, path, facts=facts)
        findings += own
        # cross-file taint (xfile.py): the same analysis over this file plus the project files it depends on; findings at a
        # line of another file carry `file` + `xfile` and are routed to that file's result by the CLI
        xf = xfile.analyze(path, source, own, options, facts)
        foreign = [f for f in xf if f.get("file")]
        findings += [f for f in xf if not f.get("file")]
        findings += cost.analyze(root, source)
        from . import hardening, payments
        findings += hardening.analyze(root, source, path)
        findings += payments.analyze(root, source, path)
        from ...web import webshell
        findings += webshell(source.decode("utf-8", errors="ignore"), NAME, "php-security")
    if set(focuses) & {"debug", "quality", "practices"}:
        from . import practices
        findings += practices.analyze(root, source, focuses, options.get("thresholds"), path=path)
        from ...money import analyze as money_analyze
        findings += money_analyze(source.decode("utf-8", errors="ignore"), NAME, focuses, root, source, path)
        if "debug" in focuses:
            from .extra import analyze_debug
            findings += analyze_debug(root, source)
        if "quality" in focuses:
            from ...core import overlong_file
            findings += overlong_file(source, NAME, (options.get("thresholds") or {}).get("overlong_file_lines"))
    if {"quality", "performance"} & set(focuses):  # structure rules (quality) + loop rules (performance)
        from . import performance
        findings += performance.analyze(root, source, options.get("thresholds"), focuses)
    if {"quality", "practices", "performance"} & set(focuses):
        from . import qp
        findings += qp.analyze(root, source, focuses, path)
    from ...web import yield_to
    findings = yield_to(findings)
    findings += foreign
    from ... import agentic
    findings += agentic.analyze(root, source, NAME, path, focuses, agentic.is_test_path(path, is_test_file), options)
    if "security" in focuses:  # r3 security rules / clean-trap refinements (vetgate/sec_r3.py)
        from ... import sec_r3
        _text = source.decode("utf-8", errors="ignore")
        findings = sec_r3.refine(NAME, path, _text, findings)
        findings += sec_r3.analyze(NAME, path, _text, findings)
    for f in findings:
        f.setdefault("language", NAME)
    return findings, root.has_error
