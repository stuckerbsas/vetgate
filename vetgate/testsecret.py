"""HARDCODED_SECRET in test files: fixture credentials are not leaks.

A test that registers a user with `password: 'clave-segura-1'`, logs in with `'xxxxxxxx'` or signs a token with
`'test-secret'` sends data to the code under test; nothing real is exposed. Such findings blocked the post-edit hook
at HIGH and cost the agent turns for nothing. In a test file (the language pack's is_test_file, judged relative to
the scan root, without a `fixtures` folder):
  * the finding's lines hold something shaped like a REAL credential (provider key, private key block, JWT with a
    real-looking signature, credentialed URL / connection string to a non-local host, Azure account key, long
    high-entropy token)                                    -> kept at its current severity;
  * a password / passphrase / PIN / OTP literal, or an obvious dummy value -> dropped;
  * anything else (a signing key or API key that is not real-shaped) -> kept at low (shown, never blocking).
This is the --include-tests path (full scan of tests). Without --include-tests, test files report ONLY the
real-shaped HARDCODED_SECRET findings and nothing else (secrets_only; CLI, pre-commit, post-edit and Bash hooks).
Non-test files are not touched. Applied after every pass of a pack (late passes add HARDCODED_SECRET on lines the
early ones missed), from core.apply_path_context, so the CLI and the hook behave the same.
"""
from __future__ import annotations

import re
from pathlib import Path

RULE = "HARDCODED_SECRET"
KEEP_IN_TESTS = {"TEST_WEAKENED", "GATE_BYPASS"}  # rules about the test suite itself: always kept in test files

PROVIDER_RES = [
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}|\bgithub_pat_[0-9A-Za-z_]{40,}"),
    re.compile(r"(?<![0-9A-Za-z_\-])sk-(?:ant-|proj-|svcacct-|admin-)?(?=[0-9A-Za-z\-_]*[0-9])[0-9A-Za-z\-_]{32,}"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}"),
    re.compile(r"(?<![0-9A-Za-z_])whsec_[0-9A-Za-z]{24,}"),
    re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}"),
    re.compile(r"-----BEGIN (?![A-Z ]*(?:FAKE|EXAMPLE|DUMMY|TEST))[A-Z ]*PRIVATE KEY-----"),
]
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.(?P<sig>[A-Za-z0-9_-]{20,})")
URL_CRED_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"]+:(?P<pw>[^@\s/'\"]+)@(?P<host>[^/\s:;'\"?]+)")
CONN_PW_RE = re.compile(r"(?i)(?:^|[;\"'])\s*(?:password|pwd)\s*=\s*(?P<pw>[^;\"'\s]+)")
CONN_HOST_RE = re.compile(r"(?i)(?:server|host|data source|address|addr)\s*=\s*(?:tcp:)?(?P<h>[^;,\"']+)")
ACCOUNT_KEY_RE = re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*(?P<k>[A-Za-z0-9+/=]{20,})")
# local hosts, plus single-label names (docker-compose services: db, postgres, redis, api)
LOCAL_HOST_RE = re.compile(r"(?i)^(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|::1|\[::1\]|\(localdb\).*|\.|"
                           r"host\.docker\.internal|[a-z0-9_\-]+|[\w.\-]+\.(?:local|test|example|invalid|localhost))$")
DEVSTORE_KEY_PREFIX = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsu"  # Azurite's published well-known key
DUMMY_RE = re.compile(r"(?i)test|fake|dummy|mock|sample|example|placeholder|changeme|change[-_ ]?me|secret|"
                      r"password|passw|pass\b|^x+$|^\*+$|^(.)\1+$|^(?:abc|123|qwerty|letmein|foo|bar|baz)")
# a password in a credentialed URL / connection string that is obviously not real (any other value counts)
PLACEHOLDER_PW_RE = re.compile(r"(?i)test|fake|dummy|example|sample|changeme|change[-_ ]?me|placeholder|your[-_]|"
                               r"^x+$|^\*+$|^(.)\1+$|\$\{|\{\{|<|%\w+%")
STRING_RE = re.compile(r"(?P<q>['\"`])(?P<v>(?:\\.|(?!(?P=q)).){1,400}?)(?P=q)")
# what the finding is about: a password-like credential handed to the code under test
PASSWORD_RE = re.compile(r"(?i)pass(?:word|wd|phrase|code)?(?![a-z])|passw|pwd|(?<![a-z])pin(?:code)?(?![a-z])|"
                         r"(?<![a-z])otp|one[-_ ]?time|(?<![a-z])totp|verification[-_ ]?code|contrase|clave")
LINE_REF_RE = re.compile(r"\bline (\d+)\b")


def _entropy(s: str) -> float:
    from .sessions.redact import _entropy as e
    return e(s)


def _high_entropy(v: str) -> bool:
    """A long random-looking token (an API key or signing secret pasted from a provider), not a typed password."""
    v = v.strip()
    if len(v) < 32 or re.search(r"\s", v) or DUMMY_RE.search(v):
        return False
    if not (re.search(r"[A-Za-z]", v) and re.search(r"\d", v)):
        return False
    segs = [x for x in re.split(r"[-_./:]", v) if x]
    if len(segs) >= 3 and sum(1 for x in segs if x.isalpha() or x.isdigit()) / len(segs) >= 0.6:
        return False  # readable words joined by separators
    return _entropy(v) >= (3.5 if re.fullmatch(r"[0-9a-fA-F]+", v) else 4.0)


def real_credential(text: str) -> str | None:
    """Kind of a real-looking credential in `text` (source lines), or None."""
    for pat in PROVIDER_RES:
        if pat.search(text):
            return "provider key"
    m = JWT_RE.search(text)
    if m and _high_entropy(m.group("sig")):
        return "JWT"
    for m in URL_CRED_RE.finditer(text):
        if not LOCAL_HOST_RE.match(m.group("host")) and not PLACEHOLDER_PW_RE.search(m.group("pw")) and len(m.group("pw")) >= 4:
            return "credentialed URL to a non-local host"
    for m in CONN_PW_RE.finditer(text):
        hosts = [h.group("h").strip().split(",")[0].split("\\")[0] for h in CONN_HOST_RE.finditer(text)]
        if hosts and not all(LOCAL_HOST_RE.match(h) for h in hosts) and not PLACEHOLDER_PW_RE.search(m.group("pw")):
            return "connection string to a non-local host"
    for m in ACCOUNT_KEY_RE.finditer(text):
        if not m.group("k").startswith(DEVSTORE_KEY_PREFIX):
            return "account key"
    for m in STRING_RE.finditer(text):
        if _high_entropy(m.group("v")):
            return "high-entropy token"
    return None


def is_test(path: Path, base: Path | None = None) -> bool:
    """The pack's is_test_file on the path relative to the scan root (`base`, a scanned directory: judged from its
    parent, so scanning `test/` counts), else the git top-level, else the cwd; a `fixtures` folder is ignored."""
    from . import languages
    lang = languages.for_path(path)
    if lang is None or not hasattr(lang, "is_test_file"):
        return False
    rel = None
    roots = [base.parent] if base is not None and base.is_dir() else []
    try:
        from .baseline import find_root
        roots.append(find_root(path))
    except Exception:  # noqa: BLE001
        pass
    roots.append(Path.cwd())
    for root in roots:
        try:
            rel = path.resolve().relative_to(root.resolve())
            break
        except (ValueError, OSError):
            continue
    parts = [p for p in (rel.parts if rel is not None else (path.name,)) if p.lower() != "fixtures"]
    return bool(parts) and bool(lang.is_test_file(Path(*parts)))


def _window(f: dict, lines: list[str]) -> str:
    """The finding's line, the two after it (a literal on a continuation line) and any line its source refers to."""
    ln = int(f.get("line") or 0)
    refs = [int(x) for x in LINE_REF_RE.findall(str(f.get("source") or ""))]
    return "\n".join(lines[n - 1] for n in [ln, ln + 1, ln + 2, *refs] if 0 < n <= len(lines))


def secrets_only(path: Path, findings: list[dict], base: Path | None = None, source: bytes | None = None) -> list[dict]:
    """Default for test files (no --include-tests): only HARDCODED_SECRET findings whose lines hold a real-shaped
    credential, at their own severity, plus the rules about the test suite itself (KEEP_IN_TESTS: an agent skipping /
    emptying tests or bypassing the gate); every other finding of the file is dropped."""
    kept = [f for f in findings if f.get("rule") in KEEP_IN_TESTS]
    if not any(f.get("rule") == RULE for f in findings):
        return kept
    lines = _lines(path, source)
    return kept + [f for f in findings if f.get("rule") == RULE and real_credential(_window(f, lines))]


def _lines(path: Path, source: bytes | None) -> list[str]:
    try:
        raw = source if source is not None else path.read_bytes()
    except OSError:
        return []
    return raw.decode("utf-8", errors="ignore").splitlines()


def apply(path: Path, findings: list[dict], base: Path | None = None, source: bytes | None = None) -> list[dict]:
    if not any(f.get("rule") == RULE for f in findings) or not is_test(path, base):
        return findings
    lines = _lines(path, source)

    def text_at(ln: int) -> str:
        return lines[ln - 1] if 0 < ln <= len(lines) else ""

    out = []
    for f in findings:
        if f.get("rule") != RULE:
            out.append(f)
            continue
        ln = int(f.get("line") or 0)
        refs = [int(x) for x in LINE_REF_RE.findall(str(f.get("source") or ""))]
        if real_credential(_window(f, lines)):
            out.append(f)  # a real-shaped credential is a leak in a test file too
            continue
        own = text_at(ln) + "\n" + "\n".join(text_at(n) for n in refs) + "\n" + str(f.get("source") or "")
        values = [m.group("v") for m in STRING_RE.finditer(text_at(ln))]
        if PASSWORD_RE.search(own) or (values and all(DUMMY_RE.search(v) or len(v) < 8 for v in values)):
            continue  # fixture password / PIN / OTP sent to the code under test, or an obvious dummy
        if f.get("severity") not in {"low", "info"}:
            f = {**f, "severity": "low"}
        out.append(f)
    return out
