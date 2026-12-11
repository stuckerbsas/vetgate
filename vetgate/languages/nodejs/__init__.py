"""Node.js / TypeScript language pack (.js .mjs .cjs .jsx .ts .mts .cts .tsx)."""
from pathlib import Path

from .common import is_test_file, parser_for  # noqa: F401

import re

I18N_PATH_RE = re.compile(r"(?i)/(?:translations?|locales?|i18n|lang|languages|messages)/")

NAME = "nodejs"
EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}
FOCUSES = {
    "security": "nodejs-security",
    "debug": "nodejs-debug",
    "quality": "nodejs-quality",
    "practices": "nodejs-practices",
    "performance": "nodejs-performance",
}


DEV_TOOLING_RE = re.compile(r"(?i)(?:^|/)(?:scripts?|tools?|tooling|seed\w*|e2e|quality|environments?|benchmarks?|demo|examples?|mocks?|fixtures?|playground)/")

def accepts(path: Path) -> bool:
    name = path.name.lower()
    # Minified bundles and type declarations are not source code.
    if name.endswith((".min.js", ".d.ts", ".bundle.js")) or ".chunk." in name:
        return False
    return True


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    from ...projectfacts import set_scope
    set_scope(options)
    if max((len(x) for x in source[:200_000].split(b"\n")), default=0) > 3000:
        return [], False  # minified / generated bundle
    root = parser_for(path).parse(source).root_node
    findings: list[dict] = []
    if "security" in focuses:
        from . import security
        from . import cost
        from . import xfile
        xfile.attach(path, root, source)  # cross-file taint: calls into imported project files (see vetgate/crossfile.py)
        findings += security.analyze(root, source, i18n=bool(I18N_PATH_RE.search(path.as_posix())))
        if DEV_TOOLING_RE.search(path.as_posix()):  # random values built by dev / test tooling are not production secrets
            for f in findings:
                if f.get("rule") == "HARDCODED_SECRET" and f.get("sink") == "connection settings" and f.get("severity") == "high":
                    f["severity"] = "low"  # a default password in a dev / test script
                if f.get("rule") == "INSECURE_RANDOM" and "-> stored in" in str(f.get("source")) and f.get("severity") == "medium":
                    f["severity"] = "low"
        findings += cost.analyze(root, source)
        from . import extra
        from .common import analyzer_for
        findings += extra.analyze_security(root, source, analyzer_for(root, source), path)
        from . import hardening, payments
        findings += hardening.analyze(root, source, path)
        findings += payments.analyze(root, source, path)
        from ...web import webshell
        findings += webshell(source.decode("utf-8", errors="ignore"), NAME, "nodejs-security")
    if set(focuses) & {"debug", "quality", "practices"}:
        from . import practices, extra
        findings += practices.analyze(root, source, focuses, path=path)
        findings += extra.analyze_practices(root, source, focuses, options.get("thresholds"), path)
        from ...money import analyze as money_analyze
        findings += money_analyze(source.decode("utf-8", errors="ignore"), NAME, focuses, root, source, path)
        if "quality" in focuses:
            from ...core import overlong_file
            findings += overlong_file(source, NAME, (options.get("thresholds") or {}).get("overlong_file_lines"))
    if {"quality", "performance"} & set(focuses):  # structure rules (quality) + loop rules (performance)
        from . import performance
        findings += performance.analyze(root, source, options.get("thresholds"), focuses)
    if {"quality", "practices", "performance"} & set(focuses):
        from . import qp
        findings += qp.analyze(root, source, focuses, path)
    if "practices" in focuses:
        from . import imports
        findings += imports.analyze(root, source, path)
    from ...web import yield_to
    findings = yield_to(findings)
    from ... import agentic
    findings += agentic.analyze(root, source, NAME, path, focuses, agentic.is_test_path(path, is_test_file), options)
    if "security" in focuses:  # r3 security rules / clean-trap refinements (vetgate/sec_r3.py)
        from ... import sec_r3
        _text = source.decode("utf-8", errors="ignore")
        findings = sec_r3.refine(NAME, path, _text, findings)
        findings += sec_r3.analyze(NAME, path, _text, findings)
    if path.suffix.lower() in {".jsx", ".tsx"}:
        from ...markup import analyze as markup_analyze
        findings += markup_analyze(source.decode("utf-8", errors="ignore"), focuses, NAME)
    # clipboard / drag-drop data is a source for markup sinks only (XSS); elsewhere it is the user's own input
    findings = [f for f in findings if f.get("rule") == "XSS_RAW_HTML" or "pasted / dropped content" not in str(f.get("source", ""))]
    findings = [f for f in findings if f.get("rule") == "XSS_RAW_HTML" or "DOM text read from the page" not in str(f.get("source", ""))]
    for f in findings:
        f.setdefault("language", NAME)
        if "DOM text read from the page" in str(f.get("source", "")) and f.get("severity") in {"medium", "high"}:
            f["severity"] = "low"
            f["confidence"] = min(float(f.get("confidence", 0.6) or 0.6), 0.5)
        # a caught error is only a weak carrier of the input (parser messages quote it): report, never block
        if str(f.get("source", "")).startswith("exception raised by") and f.get("severity") in {"medium", "high"}:
            f["severity"] = "low"
            f["confidence"] = min(float(f.get("confidence", 0.6) or 0.6), 0.5)
    return findings, root.has_error
