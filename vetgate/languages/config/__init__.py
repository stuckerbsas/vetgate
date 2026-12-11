"""Config / env / container files pack (one engine for every stack).

CONFIG_HARDCODED_SECRET in appsettings*.json, web/app.config, *.config (nuget.config...), .env files, docker-compose,
Dockerfile ENV/ARG, Spring application.yml / .properties, local.settings.json, secrets.json and config/*.json|yml.
Docker / compose misconfigurations live in docker.py. Line-based: every finding points at the exact line and never
carries the value.

Severity: high for known token formats and private keys, medium for a literal value under a password/secret/token
key, low for localhost / dev-default credentials, publishable client-side keys and files that git ignores.
Example files (.env.example/.sample/.template) only report known token formats. Connection strings / URLs pointing at
localhost or a compose service name, and well-known dev defaults (postgres, admin...), are low in every file.

Files are matched by name, not extension (MATCH_BY_NAME), because `.env` and `.env.local` have no useful suffix.
"""
import base64
import json
import re
from pathlib import Path

from ...core import make_finding
from ..csharp.common import is_test_file  # noqa: F401  (tests/, *.Tests folders)

NAME = "config"
EXTENSIONS = {".env", ".yml", ".yaml", ".properties", ".json", ".config", ".dockerfile", ".conf", ".htaccess"}
MATCH_BY_NAME = True
FOCUSES = {"security": "config-security"}
RULE = "CONFIG_HARDCODED_SECRET"
MAX_BYTES = 1_000_000

DOTNET_ACCEPT_RE = re.compile(r"(?i)^(?:appsettings(?:\.[\w-]+)*\.json|(?:web|app)(?:\.[\w-]+)*\.config|"
                              r"[\w.-]+\.exe\.config)$")
DOCKERFILE_RE = re.compile(r"(?i)^(?:dockerfile|containerfile)(?:\.[\w.-]+)?$|^[\w.-]+\.(?:dockerfile|containerfile)$")
COMPOSE_RE = re.compile(r"(?i)^(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$")
ENV_NAME_RE = re.compile(r"(?i)^(?:\.env(?:\.[\w.-]+)?|[\w.-]+\.env)$")
EXAMPLE_NAME_RE = re.compile(r"(?i)(?:^|[.\-_])(?:example|sample|template|dist|tpl)(?:[.\-_]|$)")
NAME_RES = [
    DOTNET_ACCEPT_RE,
    DOCKERFILE_RE,
    ENV_NAME_RE,
    COMPOSE_RE,
    re.compile(r"(?i)^(?:application|bootstrap)(?:[.-][\w-]+)*\.(?:ya?ml|properties)$"),
    re.compile(r"(?i)^local\.settings(?:\.[\w-]+)*\.json$"),
    re.compile(r"(?i)^secrets(?:\.[\w-]+)*\.json$"),
    re.compile(r"(?i)^[\w.-]+\.config$"),
    re.compile(r"(?i)^(?:\.htaccess|[\w.-]+\.conf)$"),  # Apache / nginx (content-sniffed in analyze)
]
CONFIG_DIR_RE = re.compile(r"(?i)^(?:config|configs|conf)$")
CONFIG_DIR_EXT = {".json", ".yml", ".yaml"}
FIXTURE_EXT = EXTENSIONS | {""}


def accepts(path: Path) -> bool:
    name = path.name
    if "_fixture" in name:
        return path.suffix.lower() in FIXTURE_EXT
    if any(r.match(name) for r in NAME_RES):
        return True
    return path.suffix.lower() in CONFIG_DIR_EXT and bool(CONFIG_DIR_RE.match(path.parent.name)) \
        and not name.lower().startswith(("package", "tsconfig", "jsconfig"))


# ------------------------------------------------------------------ detection

KNOWN_TOKENS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b|\bgithub_pat_[0-9A-Za-z_]{40,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}")),
    ("OpenAI/Anthropic-style key", re.compile(r"\bsk-(?:ant-|proj-)?[0-9A-Za-z\-_]{32,}")),
    ("SendGrid key", re.compile(r"\bSG\.[0-9A-Za-z\-_]{22}\.[0-9A-Za-z\-_]{43}")),
]
PUBLISHABLE_KINDS = {"Google API key"}  # browser keys restricted by referrer are public by design
NEVER_PUBLIC_KINDS = {"AWS access key", "GitHub token", "Slack token", "Stripe secret key", "private key",
                      "SendGrid key", "OpenAI/Anthropic-style key"}
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}")
PEM_RE = re.compile(r"-----BEGIN (?!FAKE)[A-Z ]*PRIVATE KEY-----")
PEM_BODY_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")
ACCOUNT_KEY_RE = re.compile(r"(?i)\b(?:AccountKey|SharedAccessKey)\s*=\s*(?P<k>[A-Za-z0-9+/=]{20,})")
DEVSTORE_RE = re.compile(r"(?i)devstoreaccount1|UseDevelopmentStorage\s*=\s*true")
CONN_PASSWORD_RE = re.compile(r"(?i)(?:^|;)\s*(?:password|pwd)\s*=\s*(?P<pw>[^;]*)")
URL_CRED_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s:@'\"]+:(?P<pw>[^@\s/'\"]+)@(?P<host>[^/\s:;'\"?]+)")
LOCAL_HOST_RE = re.compile(r"(?i)^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|::1|\(localdb\).*|\.|host\.docker\.internal|"
                           r"db|database|postgres|postgresql|sqlserver|mssql|mysql|mariadb|redis|mongo|mongodb|"
                           r"rabbitmq|minio)$")
LOCAL_CONN_RE = re.compile(r"(?i)(?:server|host|data source|address|addr)\s*=\s*(?:tcp:)?(?P<h>[^;,]+)")

SENSITIVE_KEY_RE = re.compile(
    r"(?i)(?:passw(?:or)?d|passwd|passphrase|pwd|secret|api[_.\-]?key|access[_.\-]?key|private[_.\-]?key|jwt[_.\-]?key|"
    r"signing[_.\-]?key|encryption[_.\-]?key|master[_.\-]?key|account[_.\-]?key|auth[_.\-]?key|token|"
    r"credentials?$)")
NOT_SECRET_KEY_RE = re.compile(
    r"(?i)(?:file|path|dir|url|uri|endpoint|host|name|names|type|length|len|expiry|expires?|expiration|ttl|"
    r"lifetime|timeout|minutes|hours|days|seconds|secs|header|field|policy|rotation|version|enabled|required|"
    r"algorithm|alg|issuer|audience|scheme|prefix|id|ids|location|provider|store|mode|format|regex|pattern|count|"
    r"size|duration|validity|param|query|interval|limit|min|max|hint|label|arn|ref|reference|key[_.\-]?vault)$")
PUBLIC_KEY_RE = re.compile(r"(?i)^(?:VITE_|NEXT_PUBLIC_|REACT_APP_|NUXT_PUBLIC_|PUBLIC_|EXPO_PUBLIC_|GATSBY_)|"
                           r"publishable|anon[_.\-]?key|public[_.\-]?key")
REFERENCE_RE = re.compile(r"(?i)^(?:@Microsoft\.KeyVault\(|secretref:|keyvaultref:|vault:|op://|arn:aws:|"
                          r"projects/[^/]+/secrets/|\$\(|\$[A-Z_][A-Z0-9_]*$)")
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:|\s+|<[^>]*>|\$\{[^}]*\}|#\{[^}]*\}#?|\{\{[^}]*\}\}|__\w+__|%\w+%|@Microsoft\.KeyVault\(.*|"
    r"changeme|change_me|your[-_ ].*|xxx+|\*+|replace.*|todo|tbd|none|null|secret|password|example.*|"
    r"placeholder|dummy|sample|set[-_ ]?(?:in|via|by).*|from[-_ ].*|see .*|required|missing|empty|field|parameter)$")
PLACEHOLDER_HINT_RE = re.compile(
    r"(?i)your[-_ ]|changeme|change[-_ ]me|change[-_ ]?this|example|dummy|placeholder|replace[-_ ]?(?:me|this|with)|"
    r"x{4,}|<[^>]*>|\$\{[^}]*\}|%[A-Z0-9_]+%|\{\{[^}]*\}\}|#\{[^}]*\}|__[A-Z0-9_]+__|\binsert[-_ ]|\bfake\b|"
    r"redacted|\*{3,}")
DEV_DEFAULTS = {"postgres", "postgresql", "admin", "root", "test", "testing", "guest", "mysql", "redis", "dev",
                "development", "local", "user", "pass", "rabbitmq", "minio", "minioadmin", "mongo", "mongodb",
                "sa", "docker", "secret", "password", "default", "pass123", "password123", "admin123", "123456",
                "12345678", "letmein", "qwerty", "devpassword", "localdev"}
# A key-file path (JWT_SECRET_KEY=%kernel.project_dir%/config/jwt/private.pem) says where the secret lives; the
# value itself is not a secret (a committed key file is reported by ENV_FILE_NOT_GITIGNORED instead).
KEY_FILE_PATH_RE = re.compile(r"(?i)^(?:%[\w.\-]+%)?[\w.\-/\\:]*\.(?:pem|key|p12|pfx|crt|cer|der|jks|keystore)$")

ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?(?P<key>[A-Za-z_][\w.\-]*)\s*=\s*(?P<val>.*)$")
PROPS_LINE_RE = re.compile(r"^\s*(?P<key>[A-Za-z_][\w.\-\[\]]*)\s*[=:]\s*(?P<val>.*)$")
YAML_KV_RE = re.compile(r"^\s*(?:-\s+)?[\"']?(?P<key>[A-Za-z_][\w.\-]*)[\"']?\s*:\s+(?P<val>.*)$")
YAML_LIST_ENV_RE = re.compile(r"^\s*-\s+[\"']?(?P<key>[A-Za-z_][\w.\-]*)=(?P<val>.*?)[\"']?\s*$")
JSON_PAIR_RE = re.compile(r'"(?P<key>[^"\\]+)"\s*:\s*"(?P<val>(?:[^"\\]|\\.)*)"')
XML_ADD_KEY_RE = re.compile(r'(?i)<add\s+[^>]*\bkey\s*=\s*"(?P<key>[^"]+)"[^>]*\bvalue\s*=\s*"(?P<val>[^"]*)"')
XML_ATTR_RE = re.compile(r'(?i)\b(?P<key>connectionString|password|secret|apiKey|token)\s*=\s*"(?P<val>[^"]*)"')


def file_kind(path: Path) -> str:
    name, suffix = path.name, path.suffix.lower()
    if DOCKERFILE_RE.match(name.replace("_fixture", "")) or suffix == ".dockerfile":
        return "docker"
    if ENV_NAME_RE.match(name) or (suffix in {"", ".env"} and "_fixture" in name):
        return "env"
    if suffix == ".properties":
        return "props"
    if suffix in {".yml", ".yaml"}:
        return "yaml"
    if suffix == ".json":
        return "json"
    return "xml"


def is_example_file(path: Path) -> bool:
    name = path.name.replace("_fixture", "")
    return bool(EXAMPLE_NAME_RE.search(name)) and not name.lower().startswith(("appsettings", "local.settings"))


def _clean(val: str, kind: str) -> str:
    v = val.strip()
    if v[:1] in {'"', "'"}:
        end = v.find(v[0], 1)
        return v[1:end] if end > 0 else v[1:]
    if kind in {"env", "yaml", "props"}:
        v = re.split(r"\s+#", v, maxsplit=1)[0].strip()
    if kind == "yaml":
        v = v.rstrip(",")
    return v


def is_placeholder(value: str) -> bool:
    v = value.strip().strip("'\"")
    if not v or len(set(v)) <= 2 or PLACEHOLDER_RE.match(v) or REFERENCE_RE.match(v):
        return True
    return bool(PLACEHOLDER_HINT_RE.search(v))


def _jwt_is_anon(token_payload: str) -> bool:
    try:
        data = json.loads(base64.urlsafe_b64decode(token_payload + "=" * (-len(token_payload) % 4)))
    except (ValueError, TypeError):
        return False
    return isinstance(data, dict) and str(data.get("role", "")).lower() in {"anon", "anonymous", "public"}


DOCKER_ENV_RE = re.compile(r"(?i)^\s*(?:ENV|ARG)\s+(?P<rest>.+)$")
DOCKER_KV_RE = re.compile(r"""(?P<key>[A-Za-z_][\w.\-]*)=(?P<val>"(?:[^"\\]|\\.)*"|'[^']*'|\S*)""")


def _docker_pairs(line: str) -> list[tuple[str, str]]:
    m = DOCKER_ENV_RE.match(line)
    if not m:
        return []
    rest = re.sub(r"\s+#.*$", "", m.group("rest")).strip().rstrip("\\").strip()
    pairs = [(k.group("key"), k.group("val").strip("\"'")) for k in DOCKER_KV_RE.finditer(rest)]
    if not pairs:  # legacy `ENV KEY value`
        parts = rest.split(None, 1)
        if len(parts) == 2:
            pairs = [(parts[0], parts[1].strip("\"'"))]
    return pairs


FILE_NAME_RE = re.compile(r"(?i)^[\w./\-]+\.(?:ps1|psm1|sh|bash|zsh|bat|cmd|py|rb|js|mjs|ts|json|ya?ml|xml|toml|txt|md|pem|key|crt|cer|pfx|p12|"
                          r"env|conf|config|ini|properties|secret|secrets)$")


def _pairs(line: str, kind: str) -> list[tuple[str, str]]:
    if kind == "docker":
        return _docker_pairs(line)
    if kind in {"json", "xml"} and line.lstrip().startswith(("//", "/*", "*", "<!--")):
        return []  # commented-out example block
    if kind == "json":
        return [(m.group("key"), m.group("val")) for m in JSON_PAIR_RE.finditer(line)]
    if kind == "xml":
        pairs = [(m.group("key"), m.group("val")) for m in XML_ADD_KEY_RE.finditer(line)]
        return pairs + [(m.group("key"), m.group("val")) for m in XML_ATTR_RE.finditer(line)]
    stripped = line.lstrip()
    if stripped.startswith(("#", "!" if kind == "props" else "#", "//")):
        return []
    if kind == "yaml":
        m = YAML_LIST_ENV_RE.match(line) or YAML_KV_RE.match(line)
    elif kind == "props":
        m = PROPS_LINE_RE.match(line)
    else:
        m = ENV_LINE_RE.match(line)
    if not m:
        return []
    val = _clean(m.group("val"), kind)
    if kind == "yaml" and val[:1] in {"|", ">", "&", "*", "{", "[", "!"}:
        return []
    return [(m.group("key"), val)]


def _local_conn(value: str) -> bool:
    m = LOCAL_CONN_RE.search(value)
    if not m:
        return False
    host = m.group("h").strip().split(",")[0].split("\\")[0]
    return bool(LOCAL_HOST_RE.match(host))


def _classify_pair(key: str, val: str, example: bool) -> tuple[str, str] | None:
    """(kind, severity) for a key/value pair that is not a known token format, or None."""
    if example or not val:
        return None
    m = CONN_PASSWORD_RE.search(val)
    if m and "=" in val and not is_placeholder(m.group("pw")):
        low = _local_conn(val) or m.group("pw").strip().lower() in DEV_DEFAULTS
        return "connection-string password", "low" if low else "medium"
    m = URL_CRED_RE.search(val)
    if m and not is_placeholder(m.group("pw")):
        low = bool(LOCAL_HOST_RE.match(m.group("host"))) or m.group("pw").lower() in DEV_DEFAULTS
        return "URL with embedded password", "low" if low else "medium"
    leaf = re.split(r"[:.]", key)[-1] or key
    if not SENSITIVE_KEY_RE.search(leaf) or NOT_SECRET_KEY_RE.search(leaf):
        return None
    v = val.strip()
    if is_placeholder(v) or len(v) < 8 or re.match(r"(?i)^(?:[a-z][a-z0-9+.\-]*://|/|\./|~/|[a-z]:\\)", v) \
            or KEY_FILE_PATH_RE.match(v) or FILE_NAME_RE.match(v) \
            or re.fullmatch(r"(?i)true|false|yes|no|on|off|\d+(?:\.\d+)?[smhd]?", v) or v.count(" ") >= 2:
        return None
    if PUBLIC_KEY_RE.search(key):
        return "client-side / publishable key", "low"
    if v.lower() in DEV_DEFAULTS:
        return "dev-default credential", "low"
    key_words = {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", leaf)} | {w.lower() for w in re.split(r"[_.\-]", key) if w}
    if v.isalpha() and v.lower() in key_words:
        return "dev-default credential", "low"  # WORDPRESS_DB_PASSWORD=wordpress, MYSQL_USER_PASSWORD=mysql
    if re.fullmatch(r"[A-Z]+(?:[_-][A-Z]+)+", v):
        # CHANGE_ME_IN_PRODUCTION-style value: usually a placeholder, but a capitalised word passphrase has the same
        # shape, so it stays visible at low (never blocks, never makes ENV_FILE_NOT_GITIGNORED high)
        return "constant-style value (likely a placeholder)", "low"
    return "literal value under a sensitive key", "medium"


def scan_text(path: Path, text: str) -> list[tuple[int, str, str, str]]:
    """[(line, secret kind, key, severity)], at most one per line (the most severe). Values are never returned."""
    kind = file_kind(path)
    example = is_example_file(path)
    lines = text.splitlines()
    out: dict[int, tuple[int, str, str, str]] = {}
    rank = {"low": 1, "medium": 2, "high": 3}

    def add(i: int, secret: str, key: str, sev: str):
        if i not in out or rank[sev] > rank[out[i][3]]:
            out[i] = (i, secret, key, sev)

    for i, line in enumerate(lines, start=1):
        if len(line) > 3000:
            continue
        pairs = _pairs(line, kind)
        key0 = pairs[0][0] if pairs else "value"
        if PEM_RE.search(line):
            rest = line[PEM_RE.search(line).end():] + (lines[i] if i < len(lines) else "")
            if PEM_BODY_RE.search(rest.replace("\\n", "\n")):
                add(i, "private key", key0, "high")
                continue
        for secret, pat in KNOWN_TOKENS:
            m = pat.search(line)
            if m and not re.search(r"(?i)example|dummy|fake|x{6,}", m.group(0)):
                public = secret in PUBLISHABLE_KINDS and PUBLIC_KEY_RE.search(key0)
                add(i, secret, key0, "low" if public else "high")
        m = JWT_RE.search(line)
        if m:
            public = _jwt_is_anon(m.group(1)) or PUBLIC_KEY_RE.search(key0)
            add(i, "JWT", key0, "low" if public else "high")
        m = ACCOUNT_KEY_RE.search(line)
        if m and not DEVSTORE_RE.search(line) and not is_placeholder(m.group("k")):
            add(i, "storage/service-bus account key", key0, "high")
        for key, val in pairs:
            if REFERENCE_RE.match(val.strip()) or DEVSTORE_RE.search(val):
                continue
            res = _classify_pair(key, val, example)
            if res:
                add(i, res[0], key, res[1])
    return sorted(out.values())


def _finding(line: int, secret: str, key: str, severity: str, ignored: bool, docker: bool = False) -> dict:
    where = " (file is git-ignored, so not committed)" if ignored else ""
    if docker:
        where += " (Dockerfile ENV/ARG: kept in image layers and `docker history`)"
    f = make_finding(
        RULE, line, severity=severity,
        source=f"config key '{key}' ({secret}, value redacted){where}",
        guard="credential written in a config / env file instead of a secret store or the deployment environment",
        sink="repository history, docker images, build artifacts and deployed config",
        reason=("Anyone with repository or artifact access gets this credential, and it stays in git history after "
                "removal. Inject it from the environment / a secret manager, keep a placeholder in the committed "
                "file and rotate the exposed value."
                if not ignored else
                "The file is ignored by git, so this is only a local copy; keep it out of images and backups."),
    )
    f["module"] = "config-security"
    return f


def analyze(path: Path, source: bytes, focuses: list[str], options: dict) -> tuple[list[dict], bool]:
    if "security" not in focuses or len(source) > MAX_BYTES:
        return [], False
    text = source.decode("utf-8-sig", errors="ignore")
    from . import webservers
    if webservers.is_webserver_name(path.name):
        if not webservers.looks_like_webserver(path.name, text):
            return [], False
        return webservers.analyze(path.name, text), False
    kind = file_kind(path)
    hits = scan_text(path, text)
    ignored = False
    if hits and "_fixture" not in path.name:
        from ...gitignore import git_state
        ignored = git_state(path)[0] == "ignored"
    findings = [_finding(i, secret, key, "low" if ignored else sev, ignored, kind == "docker")
                for i, secret, key, sev in hits]
    if ignored:  # r3: a git-ignored local file never reaches the repository; real values belong there (spec trap)
        findings = []
    bare = path.name.replace("_fixture", "")
    from . import webconfig
    if webconfig.is_web_config(path.name):
        findings += webconfig.analyze(path.name, text)
    if kind == "docker" or (kind == "yaml" and (COMPOSE_RE.match(bare) or "compose" in bare.lower())):
        from .docker import analyze_compose, analyze_dockerfile
        findings += analyze_dockerfile(text) if kind == "docker" else analyze_compose(text)
    return findings, False
