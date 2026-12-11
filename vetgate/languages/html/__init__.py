"""HTML / Vue / Svelte templates: accessibility (IMG_NO_ALT, CLICK_NO_KEYBOARD) and loaded scripts (SCRIPT_NO_SRI)."""
from pathlib import Path

from ...markup import analyze as markup_analyze

NAME = "html"
EXTENSIONS = {".html", ".htm", ".vue", ".svelte", ".ejs"}  # .ejs: raw-output security, asset perf, seo
FOCUSES = {"security": "html-security", "practices": "html-practices", "performance": "html-performance",
           "seo": "html-seo"}  # seo: opt-in, not in `all`


def is_test_file(path: Path) -> bool:
    return any(p.lower() in {"test", "tests", "__tests__", "spec", "e2e"} for p in path.parts)


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    text = source.decode("utf-8", errors="ignore")
    if path.suffix.lower() == ".ejs":  # EJS views: raw output only (vetgate/sec_r3.py); markup rules calibrated on HTML
        from ...sec_r3 import template_raw_output
        findings = template_raw_output("ejs", text, [], path) if "security" in focuses else []
    else:
        findings = markup_analyze(text, focuses, NAME)
    if "performance" in focuses:
        from ...markup import perf_analyze
        findings += perf_analyze(text, NAME)
    if "seo" in focuses:
        from ...seo import analyze as seo_analyze
        findings += seo_analyze(text, NAME, path, options.get("scan_roots"), options.get("seo_project", False))
    for f in findings:
        f.setdefault("language", NAME)
    return findings, False
