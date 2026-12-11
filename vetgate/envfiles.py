"""Repo-level env / secret file checks (security). File-presence checks, so they run from the CLI only:
every file on a full scan, only the listed files with --diff / --files-from (pre-commit), never from the edit hook.

- ENV_FILE_NOT_GITIGNORED  a local env / secret file (.env, .env.local, local.settings.json, *.pfx, id_rsa...) that
                           git does not ignore (medium) or that is committed (worse); high when it holds secrets
- ENV_GITIGNORE_GAP        (low, full scans) a .gitignore ignores `.env` but nothing covers `.env.local` / `.env.*`
"""
import os
import re
from pathlib import Path

from .core import is_copy_dir, IGNORED_DIRS, make_finding
from .gitignore import git_state, is_ignored_by_files, match_rule

LOCAL_ENV_RE = re.compile(r"(?i)^\.env(?:\.(?:local|[\w-]+\.local|development|dev|production|prod|staging|stage|"
                          r"test|qa|uat))?$")
DOTNET_DEV_RE = re.compile(r"(?i)^appsettings(?:\.[\w-]+)*\.development(?:\.[\w-]+)*\.json$")
ALWAYS_NAMES_RE = re.compile(r"(?i)^(?:local\.settings(?:\.[\w-]+)*\.json|secrets\.json|"
                             r"id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]+\.(?:pfx|p12))$")
KEY_FILE_RE = re.compile(r"(?i)^[\w.-]+\.(?:pem|key)$")
PRIVATE_KEY_RE = re.compile(rb"-----BEGIN (?!FAKE)[A-Z ]*PRIVATE KEY-----")
TEST_DIR_RE = re.compile(r"(?i)^(?:tests?|specs?|__tests__|testdata|test-data|e2e)$|\.(?:unit|integration|smoke)?tests?$")
SYMLINK_STUB_RE = re.compile(r"(?:\.{1,2}/)+[\w./-]*\.env[\w.-]*")
RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
MAX_BYTES = 1_000_000


def candidate_kind(path: Path) -> str | None:
    """'env' | 'key' | 'settings' | 'dotnet-dev' when the file is a local secret file worth checking."""
    name = path.name
    if LOCAL_ENV_RE.match(name):
        return "env"
    if DOTNET_DEV_RE.match(name):
        return "dotnet-dev"
    if ALWAYS_NAMES_RE.match(name):
        return "key" if not name.lower().endswith(".json") else "settings"
    if KEY_FILE_RE.match(name):
        return "key"
    return None


def secret_level(path: Path, kind: str) -> str | None:
    """Most severe secret in the file ("high"/"medium"/"low"), "none" when readable and clean, None to skip."""
    try:
        if path.stat().st_size > MAX_BYTES:
            return "none"
        data = path.read_bytes()
    except OSError:
        return None
    if kind == "key":
        lower = path.name.lower()
        if lower.endswith((".pfx", ".p12")) or lower.startswith("id_"):
            return "high" if data.strip() else None
        return "high" if PRIVATE_KEY_RE.search(data) else None  # a .pem / .key with only a certificate is public
    text = data.decode("utf-8-sig", errors="ignore")
    if path.is_symlink() or SYMLINK_STUB_RE.fullmatch(text.strip()):
        return None  # a link to another env file (checked on its own); git writes `../.env` when symlinks are off
    if not any(ln.strip() and not ln.lstrip().startswith(("#", "//")) for ln in text.splitlines()):
        return None  # empty file: nothing to leak
    from .languages.config import scan_text
    return max((h[3] for h in scan_text(path, text)), key=RANK.get, default="none")


def check_file(path: Path) -> dict | None:
    kind = candidate_kind(path)
    if kind is None:
        return None
    level = secret_level(path, kind)
    if level is None or (kind == "dotnet-dev" and level == "none"):
        return None
    state, backend = git_state(path)
    if state == "ignored":
        return None
    has_secret = level in {"high", "medium"}
    # no secret in it (e.g. a committed Vite .env.production with public defaults): report only, never block
    severity = "high" if has_secret else "low"
    contents = "contains secrets" if has_secret else ("dev-only credentials" if level == "low" else "no secret detected")
    if state == "tracked":
        guard = "committed to git: ignore rules no longer apply to it"
        reason = ("The file is in the repository, so everyone with access (and every clone, fork and CI cache) has it. "
                  "Remove it with `git rm --cached`, add it to .gitignore and rotate anything secret it ever held "
                  "(it stays in git history).")
    else:
        how = "git check-ignore" if backend == "git" else "no .gitignore pattern matches it"
        guard = f"not ignored by git ({how})"
        reason = ("The next `git add .` commits it. Add a pattern to .gitignore (e.g. `.env*` with `!.env.example`, "
                  "`*.local`, `*.pfx`) so local secrets never reach the repository.")
    if kind == "env" and state == "tracked" and not has_secret and not path.name.lower().endswith(".local"):
        reason += (" Note: some frameworks (Vite, Next.js) commit .env / .env.production with public defaults only; "
                   "if that is the convention here, suppress with `# vetgate-ignore: ENV_FILE_NOT_GITIGNORED`.")
    f = make_finding("ENV_FILE_NOT_GITIGNORED", 1, severity=severity,
                     source=f"{path.name} ({kind} file, {contents})", guard=guard,
                     sink="git repository and its history", reason=reason)
    f["module"] = "config-security"
    f["language"] = "config"
    f["git_state"] = state
    return f


NODE_ENV_LOCAL_RE = re.compile(r'"(?:next|vite|react-scripts|@vue/cli-service|nuxt|nuxt3|@remix-run/\w+|astro|'
                               r'@sveltejs/kit|dotenv-flow|@next/env|gatsby|@angular/cli|expo|@vitejs/\w+|'
                               r'@nestjs/config|wrangler|vercel|parcel)"\s*:')
SYMFONY_DOTENV_RE = re.compile(r'"symfony/(?:dotenv|framework-bundle|runtime|flex)"')


def _reads_env_local(d: Path) -> bool:
    """Whether the project in `d` uses a toolchain that reads `.env.local` / `.env.*.local` (Node tooling: Next, Vite,
    CRA, dotenv-flow...; Symfony Dotenv). A Laravel / plain PHP app (it reads `.env` and `.env.<APP_ENV>`) or a .NET
    app with no package.json never creates those files, so ignoring `.env` is not a gap there. Unknown: True."""
    if (d / "package.json").exists():  # r3: only toolchains that load .env.local (plain dotenv reads .env alone)
        try:
            pkg = (d / "package.json").read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return True
        return bool(NODE_ENV_LOCAL_RE.search(pkg)) or '"workspaces"' in pkg
    try:
        names = {e.name for e in os.scandir(d)}
    except OSError:
        return True
    php = "composer.json" in names or "artisan" in names
    dotnet = any(n.endswith((".csproj", ".sln", ".fsproj", ".vbproj")) for n in names)
    if not (php or dotnet):
        return True
    if "composer.json" in names:
        try:
            if SYMFONY_DOTENV_RE.search((d / "composer.json").read_text(encoding="utf-8", errors="ignore")):
                return True
        except OSError:
            return True
    return False


def check_gitignore(gitignore: Path) -> dict | None:
    """ENV_GITIGNORE_GAP: this .gitignore ignores `.env` but `.env.local` in the same directory is not ignored."""
    d = Path(os.path.abspath(gitignore.parent))  # match_rule returns absolute dirs: a relative scan path must compare equal
    probe_env = d / ".env"
    ignored, rule, where = match_rule(probe_env, False)
    if not ignored or rule is None or where != d:
        return None
    if is_ignored_by_files(d / ".env.local"):
        return None
    if not _reads_env_local(d):
        return None
    f = make_finding("ENV_GITIGNORE_GAP", rule.line, severity="low",
                     source=f".gitignore pattern '{rule.pattern}' ignores .env only",
                     guard="no pattern covers .env.local (.env.*)",
                     sink="future local env files committed by `git add .`",
                     reason=("Frameworks and tools write secrets to .env.local / .env.development.local. Ignore the whole "
                             "family (`.env*` plus `!.env.example`) instead of the single `.env` name."))
    f["module"] = "config-security"
    f["language"] = "config"
    return f


def walk(targets: list[Path], include_tests: bool) -> tuple[list[Path], list[Path]]:
    """(candidate files, .gitignore files) below the targets, pruning build/vendor dirs and agent worktrees."""
    files, gitignores = [], []
    for t in targets:
        if t.is_file():
            if candidate_kind(t):
                files.append(t)
            elif t.name == ".gitignore":
                gitignores.append(t)
            continue
        if not t.is_dir():
            continue
        for root, dirs, names in os.walk(t):
            dirs[:] = [x for x in dirs if x not in IGNORED_DIRS and not is_copy_dir(Path(root) / x, True)
                       and (include_tests or not TEST_DIR_RE.search(x))]
            for n in names:
                p = Path(root) / n
                if n == ".gitignore":
                    gitignores.append(p)
                elif candidate_kind(p):
                    files.append(p)
    return files, gitignores


def analyze(files: list[Path], gitignores: list[Path]) -> list[tuple[str, dict]]:
    out = []
    for f in files:
        fd = check_file(f)
        if fd:
            out.append((str(f), fd))
    for g in gitignores:
        fd = check_gitignore(g)
        if fd:
            out.append((str(g), fd))
    return out
