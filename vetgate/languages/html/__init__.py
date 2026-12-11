"""HTML / Vue / Svelte templates: accessibility (IMG_NO_ALT, CLICK_NO_KEYBOARD) and loaded scripts (SCRIPT_NO_SRI)."""
from pathlib import Path

from ...markup import analyze as markup_analyze

NAME = "html"
EXTENSIONS = {".html", ".htm", ".vue", ".svelte", ".ejs"}
FOCUSES = {"security": "html-security", "practices": "html-practices", "performance": "html-performance"}


def is_test_file(path: Path) -> bool:
    return any(p.lower() in {"test", "tests", "__tests__", "spec", "e2e"} for p in path.parts)


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    text = source.decode("utf-8", errors="ignore")
    # EJS templates: only the asset-loading checks (the markup rules were calibrated on plain HTML / components)
    findings = [] if path.suffix.lower() == ".ejs" else markup_analyze(text, focuses, NAME)
    if "performance" in focuses:
        from ...markup import perf_analyze
        findings += perf_analyze(text, NAME)
    for f in findings:
        f.setdefault("language", NAME)
    return findings, False
