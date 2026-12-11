"""HTML / Vue / Svelte templates: accessibility (IMG_NO_ALT, CLICK_NO_KEYBOARD) and loaded scripts (SCRIPT_NO_SRI)."""
from pathlib import Path

from ...markup import analyze as markup_analyze

NAME = "html"
EXTENSIONS = {".html", ".htm", ".vue", ".svelte", ".ejs"}
FOCUSES = {"security": "html-security", "practices": "html-practices"}


def is_test_file(path: Path) -> bool:
    return any(p.lower() in {"test", "tests", "__tests__", "spec", "e2e"} for p in path.parts)


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    if path.suffix.lower() == ".ejs":  # EJS views: raw output only (vetgate/sec_r3.py)
        from ...sec_r3 import template_raw_output
        findings = template_raw_output("ejs", source.decode("utf-8", errors="ignore"), [], path) \
            if "security" in focuses else []
        for f in findings:
            f.setdefault("language", NAME)
        return findings, False
    findings = markup_analyze(source.decode("utf-8", errors="ignore"), focuses, NAME)
    for f in findings:
        f.setdefault("language", NAME)
    return findings, False
