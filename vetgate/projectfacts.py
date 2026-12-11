"""Repo-wide "is this control mounted anywhere" facts, so absence rules stay quiet on apps that configure it once.

CSRF validation, security headers and similar controls are usually registered in one startup file while the
controllers / routes live elsewhere. The single-file rules therefore report an absence only when this module can
prove, from one bounded walk of the project (cached per root), that no file mentions the control at all.
Overrun, unreadable tree or no git checkout around the file: every fact answers "present" (the rule stays quiet)."""
import os
import re
import time
from pathlib import Path

from .globallimit import _is_link, project_root

CODE_EXTS = {".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".php", ".config", ".conf", ".json", ".htaccess",
             ".yml", ".yaml"}
SKIP_DIRS = {"node_modules", "vendor", ".git", "bin", "obj", "dist", "build", ".next", "test", "tests", "__tests__",
             "spec", "fixtures", "benchmark", "storage", "cache", "coverage", "docs", ".github", "wwwroot", "bower_components",
             # translations: thousands of data files, never a security control
             "lang", "langs", "locale", "locales", "i18n", "l10n", "translations"}
# .json holds data far more often than config: only config-looking names are read (the controls live in package.json,
# appsettings*.json, vercel / firebase / netlify / host json, *config*.json and *settings*.json). Lockfiles never.
JSON_CONFIG_RE = re.compile(r"(?i)^(?:package|vercel|firebase|netlify|now|host)\.json$|^appsettings.*\.json$|"
                            r"config|settings|headers")
LOCKFILE_RE = re.compile(r"(?i)(?:^|[-.])(?:lock|shrinkwrap)(?:\.|$)|^(?:pnpm-lock|yarn|composer)\.(?:ya?ml|lock)$")


def _worth_reading(name: str, suffix: str) -> bool:
    if LOCKFILE_RE.search(name):
        return False
    return suffix != ".json" or bool(JSON_CONFIG_RE.search(name))
# No limits by default: results matter more than speed (a cold read on Windows can take minutes on a big repo, and giving
# up early silences the absence rules). Set a number to cap the walk; an overrun then answers "present" for every fact.
MAX_ENTRIES = None
TIME_BUDGET = None  # seconds
MAX_BYTES = 600_000

# fact name -> (file suffixes it is searched in, regex). A bare mention counts: the bias is "quiet".
FACTS: dict[str, tuple[set[str], re.Pattern]] = {
    "cs_antiforgery_global": ({".cs"}, re.compile(r"AutoValidateAntiforgery|Filters\.Add\([^;]{0,120}?[Aa]nti[Ff]orgery|"
                                                  r"AddAntiforgery|ValidateAntiForgeryTokenOnAllPosts|AntiForgeryFilter")),
    "js_csrf": ({".js", ".mjs", ".cjs", ".ts", ".tsx", ".json"}, re.compile(r"(?i)csrf|xsrf|csurf|lusca|antiforgery")),
    "js_samesite": ({".js", ".mjs", ".cjs", ".ts", ".tsx"},
                    re.compile(r"(?i)sameSite['\"]?\s*:\s*['\"]?(?:strict|lax|true)|SameSite=(?:Strict|Lax)")),
    "headers_xfo": ({".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".config", ".conf", ".htaccess", ".json", ".yml",
                     ".yaml", ".php"},
                    re.compile(r"(?i)x-frame-options|frame-ancestors|frameguard|helmet|\bUseXfo\b|nwebsec|lusca|"
                               r"XFrameOptions|\bxfo\b|Header\s+(?:always\s+)?(?:set|append)\s+X-Frame")),
    "headers_hsts": ({".cs", ".cshtml", ".js", ".mjs", ".cjs", ".ts", ".config", ".conf", ".htaccess", ".json", ".yml",
                      ".yaml", ".php"},
                     re.compile(r"(?i)strict-transport-security|\bhsts\b|\bUseHsts\b|\bAddHsts\b|helmet|nwebsec|lusca|"
                                r"HttpStrictTransportSecurity")),
    # Framework-level error handling for HTTP handlers (ASYNC_NO_TRY_CATCH, read with proves_fact): a global ASP.NET
    # Core exception handler / filter / ProblemDetails, and Express setups where a rejected async handler reaches the
    # error middleware (express-async-errors patch, promise-aware routers, Express 5 in package.json).
    "cs_exception_handler": ({".cs"}, re.compile(
        r"\bUseExceptionHandler\b|\bAddExceptionHandler\b|\bIExceptionHandler\b|\bAddProblemDetails\b|"
        r"\bUseProblemDetails\b|\bIAsyncExceptionFilter\b|\bIExceptionFilter\b|\bExceptionFilterAttribute\b|"
        r"\bUseMiddleware\s*<\s*\w*Exception\w*\s*>|\bclass\s+\w*Exception\w*Middleware\b")),
    # The app's host / composition root (Program.cs, Startup.Configure): where a global handler would be registered.
    # Without it in the walked tree (a library, a slice of an app) the absence of a handler is not knowable.
    "cs_host_root": ({".cs"}, re.compile(
        r"\bWebApplication\s*\.\s*Create(?:Slim)?Builder\b|\bWebHost\s*\.\s*CreateDefaultBuilder\b|"
        r"\bConfigureWebHost(?:Defaults)?\b|\bUseStartup\s*<|\bvoid\s+Configure\s*\(\s*IApplicationBuilder\b")),
    "js_async_errors": ({".js", ".mjs", ".cjs", ".ts", ".json"}, re.compile(
        r"express-async-errors|express-promise-router|@awaitjs/express|"
        r"\"express\"\s*:\s*\"(?:\^|~|>=?\s*)?5[.\"]")),
    # r3-err: handlers wrapped where they are mounted (another file than the controller that defines them).
    "js_async_wrapper": ({".js", ".mjs", ".cjs", ".ts"}, re.compile(
        r"\b(?:asyncHandler|catchAsync|wrapAsync|asyncWrap\w*|asyncMiddleware|catchErrors|tryCatch|"
        r"withAsyncErrors)\s*\(|\.catch\(\s*next\s*\)|\.catch\(\s*\(?\s*\w+\s*\)?\s*=>\s*next\s*\(")),
    # Express 4 (or older) pinned in a package.json: the only setup where a rejected async handler is lost.
    "js_express4": ({".json"}, re.compile(r"\"express\"\s*:\s*\"(?:\^|~|>=?\s*|=\s*)?v?[1-4](?:[.\"x*]|$)")),
    # Access policy for ENDPOINT_NO_AUTH. ASP.NET Core sets it at the composition root (Program.cs / Startup.cs):
    # a fallback policy, `MapControllers().RequireAuthorization()` or a global AuthorizeFilter covers every action.
    "cs_global_authz": ({".cs"}, re.compile(
        r"\bFallbackPolicy\s*=|\bMapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(|"
        r"\bnew\s+AuthorizeFilter\s*\(|Filters\s*\.\s*Add\s*<\s*AuthorizeFilter\b")),
    # The composition root itself (where that policy would be written), and any sign the app authenticates at all.
    # Legacy ASP.NET counts too (Global.asax HttpApplication, Web API GlobalConfiguration, OWIN, web.config).
    "cs_app_root": ({".cs", ".config"}, re.compile(
        r"\bWebApplication\s*\.\s*Create(?:Slim|Empty)?(?:Builder)?\b|\bUseStartup\s*<|\bConfigureWebHost(?:Defaults)?\s*\(|"
        r"\bIApplicationBuilder\b|\bConfigureFunctionsWorkerDefaults\b|\bFunctionsApplication\s*\.|"
        r"\b(?:Host|WebHost)\s*\.\s*CreateDefaultBuilder\b|\bCreateHostBuilder\b|\bHttpApplication\b|"
        r"\bGlobalConfiguration\s*\.\s*Configure\b|\bIAppBuilder\b|<system\.web(?:Server)?>")),
    "cs_auth_used": ({".cs"}, re.compile(
        r"\[\s*Authorize\b|\bAddAuthentication\s*\(|\bAddJwtBearer\b|\bAddIdentity\w*\s*<|\bAddMicrosoftIdentity\w*\s*\(|"
        r"\bAddCookie\s*\(|\bRequireAuthorization\s*\(")),
    # Express / Koa / Fastify: a router module is mounted by the app file, which may add auth at the mount.
    "js_app_root": ({".js", ".mjs", ".cjs", ".ts", ".tsx"}, re.compile(
        r"\bexpress\s*\(\s*\)|\bfastify\s*\(|\bnew\s+Koa\s*\(|\bNestFactory\s*\.\s*create|\bcreateServer\s*\(|"
        r"\bnew\s+Hono\s*\(|\.\s*listen\s*\(")),
    # Auth middleware mounted app-wide or on a prefix (`app.use(requireAuth)`, `app.use('/api', passport.authenticate(..))`):
    # routers mounted by that app are covered, which prefix cannot be told without following the mounts.
    "js_global_auth": ({".js", ".mjs", ".cjs", ".ts"}, re.compile(
        r"\.\s*use\s*\(\s*(?:['\"`][^'\"`]*['\"`]\s*,\s*)?(?:[\w$]+\s*\.\s*)?"
        r"(?:authenticate|requireAuth|ensureAuth|isAuthenticated|isLoggedIn|requireLogin|requireUser|verifyToken|verifyJwt|"
        r"checkJwt|expressjwt|jwtMiddleware|authMiddleware|authGuard|authenticated|protect|clerkMiddleware|auth(?!or))\w*(?<!outer)(?<!outes)(?<!ontroller)\s*[(,)]",
        re.I)),
    "js_auth_used": ({".js", ".mjs", ".cjs", ".ts", ".tsx"}, re.compile(
        r"(?i)auth|passport|session|jwt|guard|protect|requireUser|ensureLogged|isLogged|verifyToken|clerk|"
        r"getServerSession|currentUser|apiKey|requireAdmin|permission")),
    # Any sign that the app authenticates callers (ENDPOINT_NO_AUTH, read with proves_absent: an app with none of these
    # has no auth scheme an endpoint could be outside of). Wider than cs_auth_used / js_auth_used on purpose: a user /
    # claims / Authorization-header read, an auth handler or a credential check is enough to keep the rule reporting.
    "cs_auth_any": ({".cs"}, re.compile(
        r"\[\s*Authorize\b|\bAddAuthentication\s*\(|\bAddJwtBearer\b|\bAddIdentity\w*\s*<|\bAddMicrosoftIdentity\w*\s*\(|"
        r"\bAddCookie\s*\(|\bRequireAuthorization\s*\(|\bUseAuthentication\s*\(|\bAddAuthorization\w*\s*\(|"
        r"\bUser\s*\.\s*(?:Identity|Claims|FindFirst\w*|IsInRole)\b|\bClaimsPrincipal\b|\bAuthenticationHandler\s*<|"
        r"\bIAuthorization(?:Handler|Filter|Requirement)\b|\bIAsyncAuthorizationFilter\b|\bSignInManager\b|"
        r"\bPasswordSignInAsync\b|\bCheckPasswordAsync\b|\bVerifyHashedPassword\b|\bBCrypt\b|"
        r"(?i:[\"'](?:Authorization|X-Api-Key|Api-Key)[\"'])")),
    "js_inbound_auth": ({".js", ".mjs", ".cjs", ".ts", ".tsx", ".json"}, re.compile(
        r"\b(?:req|request|ctx)\s*\.\s*(?:user|session|auth|isAuthenticated|state\s*\.\s*user)\b|"
        r"(?i:headers\s*(?:\.\s*authorization\b|\[\s*['\"`](?:authorization|x-api-key|api-key)['\"`])|"
        r"\.\s*(?:header|get)\s*\(\s*['\"`](?:authorization|x-api-key|api-key)['\"`])|"
        r"\bpassport\b|jsonwebtoken|\bjwt\s*\.\s*(?:verify|sign)\b|express-session|cookie-session|express-jwt|"
        r"\bexpressjwt\b|express-oauth2-jwt-bearer|\bgetServerSession\b|next-auth|@auth/|@clerk/|\bclerkMiddleware\b|"
        r"@UseGuards|\bAuthGuard\b|\blucia\b|firebase-admin|\bsupabase\s*\.\s*auth\b|"
        r"\b(?:requireAuth|ensureAuth\w*|isAuthenticated|authenticate|verifyToken|verifyJwt|authMiddleware|requireUser|"
        r"requireLogin|requireAdmin|requireRole|isLoggedIn|checkJwt)\b|"
        r"\bbcrypt\w*\s*\.\s*compare\w*|\bargon2\s*\.\s*verify\b")),
    "php_auth_used": ({".php"}, re.compile(
        r"(?i:->\s*middleware\s*\(|\bRoute::middleware\s*\(|['\"]middleware['\"]\s*=>|\bAuth::|\bauth\s*\(\s*['\")]|"
        r"\$request\s*->\s*user\s*\(|\$_SESSION\b|\bsession_start\s*\(|\bIsGranted\b|\bdenyAccessUnlessGranted\b|"
        r"\bis_user_logged_in\b|\bcurrent_user_can\b|\bGate::|\$this\s*->\s*authorize\s*\(|HTTP_AUTHORIZATION|"
        r"PHP_AUTH_|['\"](?:Authorization|X-Api-Key|Api-Key)['\"]|\bpassword_verify\s*\(|\bHash::check\s*\(|"
        r"\bwp_verify_nonce\b|\bcheck_ajax_referer\b|\bgetUser\s*\(|\bJWT::decode\b)")),
    # AUTH_NO_RATE_LIMIT: anything that checks a presented secret against a stored one (hash / password API, sign-in
    # helper, or a plain comparison of a password / hash / token / code). Absent in a whole app (root visible): its
    # "login" accepts any password, so there is nothing to brute-force (that stub is a different bug).
    "cred_verify": ({".cs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".php"}, re.compile(
        r"(?i:\b(?:bcrypt\w*|argon2\w*|scrypt\w*|BCrypt\.Net\.BCrypt|BCrypt)\s*\.\s*(?:compare|verify|check)\w*|"
        r"\bpassword_verify\s*\(|\bHash::check\s*\(|\bAuth::(?:attempt|once|validate)\b|->\s*attempt\s*\(|"
        r"\b(?:CheckPassword|PasswordSignIn|CheckPasswordSignIn|ValidateCredentials)\w*\s*\(|\bVerifyHashedPassword\b|"
        r"\btimingSafeEqual\b|\bFixedTimeEquals\b|\bhash_equals\s*\(|\bpbkdf2\w*|\bpassport\s*\.\s*authenticate\b|"
        r"\bsignInWith\w*Password\b|\b(?:verify|check|compare|validate|match)(?:es)?_?Password\w*\s*\(|"
        r"(?:password|passwd|pwd|hash|secret|token|otp|pin|code)\w*['\"\])]?\s*(?:!==?|===?|<>)|"
        r"(?:!==?|===?|<>)\s*[\w.$>\[\]'\"-]*(?:password|passwd|pwd|hash|secret|token|otp|pin|code)\b|"
        r"(?:password|passwd|pwd|hash|secret|token|otp|pin|code)\w*\s*\.\s*Equals\s*\(|"
        r"(?:password|passwd|pwd)\w*\s*=\s*(?:\$\d|\?|:\w|@\w)|"  # SQL: WHERE email = $1 AND password = $2
        r"\bwhere\w*\s*\(\s*['\"`][\w.]*(?:password|passwd|pwd)|"  # ORM: where('password', ...)
        r"\bldap\w*\s*[.:>-]*\s*bind\b|\bldap_bind\b|\bLdapConnection\b)")),
    # A PHP app's entry points (route registration or front controller): the app is in the scan, not a slice of it.
    "php_app_root": ({".php"}, re.compile(
        r"\bRoute::(?:get|post|put|patch|delete|any|match|resource|apiResource|group|middleware|prefix|controller)\s*\(|"
        r"\bAppFactory::create\b|\$app\s*->\s*(?:get|post|run)\s*\(|\bnew\s+\\?(?:Illuminate\\Foundation\\)?Application\s*\(|"
        r"\bApplication::configure\s*\(|\bKernel\s*\(\s*\$_SERVER")),
    # r4 CSRF_MISSING (C#): an ambient browser credential exists (cookie / Identity / session / Windows / OIDC sign-in)
    "cs_cookie_auth": ({".cs", ".json", ".config"}, re.compile(
        r"\bAddCookie\s*\(|\bAdd(?:Default)?Identity\w*\s*[<(]|\bAddIdentityCookies\b|\bAddSession\s*\(|\bUseSession\s*\(|"
        r"\bSignInAsync\s*\(|\bCookieAuthenticationDefaults\b|\bAddMicrosoftIdentityWebApp\s*\(|\bAddOpenIdConnect\s*\(|"
        r"\bAddNegotiate\s*\(|\bNegotiateDefaults\b|\bwindowsAuthentication\b|\bFormsAuthentication\b|\bHttpContext\.Session\b|"
        r"\bIISDefaults\b|\bIISServerDefaults\b|\bAddCertificate\s*\(|\bCertificateAuthenticationDefaults\b|"
        r"\bBasicAuthentication\w*|AuthenticationHandler\s*<|anonymousAuthentication\b|\bAddAuthentication\s*\(\s*\)\s*\.\s*Add(?!JwtBearer)\w+")),
    # A request-validation middleware mounted app-wide / on a prefix (REQUEST_BODY_UNVALIDATED stays quiet then).
    "js_validation_global": ({".js", ".mjs", ".cjs", ".ts"}, re.compile(
        r"\.\s*use\s*\(\s*(?:['\"`][^'\"`]*['\"`]\s*,\s*)?(?:[\w$]+\s*\.\s*)?\w*(?:[Vv]alidat|celebrate|[Ss]chema)\w*\s*[(,)]")),
    # Model validation switched on for every controller (REQUEST_BODY_UNVALIDATED stays quiet then): an assembly-level
    # [ApiController], a global validation filter, FluentValidation auto-validation.
    "cs_validation_global": ({".cs"}, re.compile(
        r"\[\s*assembly\s*:\s*ApiController|Filters\s*\.\s*Add\w*\s*[<(][^;]{0,120}?(?:Validat|ModelState)|"
        r"AddFluentValidationAutoValidation|AutomaticValidation")),
}
# Lower-case substrings every match of the fact's regex must contain (a superset test: never hides a real match).
PREFILTER: dict[str, tuple[str, ...]] = {
    "cs_antiforgery_global": ("antiforgery",),
    "js_csrf": ("csrf", "xsrf", "csurf", "lusca", "antiforgery"),
    "js_samesite": ("samesite",),
    "headers_xfo": ("x-frame", "frame-ancestors", "frameguard", "helmet", "usexfo", "nwebsec", "lusca", "xframeoptions",
                    "xfo"),
    "headers_hsts": ("strict-transport", "hsts", "helmet", "nwebsec", "lusca", "httpstricttransportsecurity"),
    "cs_exception_handler": ("exception", "problemdetails"),
    "cs_host_root": ("createbuilder", "createslimbuilder", "createdefaultbuilder", "configurewebhost", "usestartup",
                     "iapplicationbuilder"),
    "js_async_errors": ("express",),
    "js_express4": ("express",),
    "js_async_wrapper": ("async", "catch"),
    "cs_global_authz": ("fallbackpolicy", "requireauthorization", "authorizefilter"),
    "cs_app_root": ("webapplication", "usestartup", "configurewebhost", "iapplicationbuilder",
                    "configurefunctionsworkerdefaults", "functionsapplication", "createdefaultbuilder", "hostbuilder",
                    "httpapplication", "globalconfiguration", "iappbuilder", "<system.web"),
    "cs_auth_used": ("authorize", "addauthentication", "addjwtbearer", "addidentity", "addmicrosoftidentity",
                     "addcookie", "requireauthorization"),
    "js_app_root": ("express", "fastify", "koa", "nestfactory", "createserver", "hono", "listen"),
    "js_global_auth": ("use",),
    "js_validation_global": ("use",),
    "cs_validation_global": ("apicontroller", "validat", "modelstate"),
    "js_auth_used": ("auth", "passport", "session", "jwt", "guard", "protect", "requireuser", "ensurelogged",
                     "islogged", "verifytoken", "clerk", "getserversession", "currentuser", "apikey", "requireadmin",
                     "permission"),
    "cs_auth_any": ("authorize", "addauthentication", "addjwtbearer", "addidentity", "addmicrosoftidentity", "addcookie",
                    "requireauthorization", "useauthentication", "addauthorization", "user", "claimsprincipal",
                    "authenticationhandler", "iauthorization", "iasyncauthorizationfilter", "signinmanager",
                    "passwordsigninasync", "checkpasswordasync", "verifyhashedpassword", "bcrypt", "authorization",
                    "api-key"),
    "js_inbound_auth": ("req", "ctx", "header", ".get", "passport", "jsonwebtoken", "jwt", "session", "next-auth", "@auth/",
                        "clerk", "guard", "lucia", "firebase-admin", "auth", "verifytoken", "isloggedin", "bcrypt",
                        "argon2"),
    "php_auth_used": ("middleware", "auth", "$request", "$_session", "session_start", "isgranted", "denyaccessunlessgranted",
                      "is_user_logged_in", "current_user_can", "gate::", "authorize", "php_auth_", "api-key",
                      "password_verify", "hash::check", "wp_verify_nonce", "check_ajax_referer", "getuser", "jwt::decode"),
    "cred_verify": ("bcrypt", "argon2", "scrypt", "password_verify", "hash::check", "auth::", "attempt", "checkpassword",
                    "passwordsignin", "validatecredentials", "verifyhashedpassword", "timingsafeequal", "fixedtimeequals",
                    "hash_equals", "pbkdf2", "passport", "signinwith", "password", "passwd", "pwd", "hash", "secret",
                    "token", "otp", "pin", "code", "ldap"),
    "php_app_root": ("route::", "appfactory", "$app", "application", "kernel"),
    "cs_cookie_auth": ("cookie", "identity", "session", "signinasync", "openidconnect", "negotiate",
                       "windowsauthentication", "formsauthentication", "iisdefaults", "iisserverdefaults", "certificate",
                       "basicauthentication", "authenticationhandler", "anonymousauthentication", "addauthentication"),
}
_cache: dict[str, dict[str, bool] | None] = {}
_walk_allowed = True
_hints = False


def set_scope(options) -> None:
    """Called by each language pack's analyze(). The hook (options["scope"] == "diff") and `--diff` / `--files-from`
    (options["project_walk"] is False) analyze only the touched file: the project walk is off. Full scans and the
    pre-commit gate (`--project-walk`) leave it on."""
    global _walk_allowed, _hints
    _walk_allowed = not (options and (options.get("scope") == "diff" or options.get("project_walk") is False))
    _hints = bool(options and options.get("hints"))


def walk_allowed() -> bool:
    return _walk_allowed


def hints_mode() -> bool:
    """Post-edit hook run that may show hint rules (hook.analyze(hints=True)); reset by every set_scope call."""
    return _hints


def _read_facts(path: str, wanted: list[str], found: dict[str, bool]) -> None:
    """Read one file and mark the facts it proves. Unreadable files count as nothing."""
    try:
        with open(path, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return
    low = text.lower()  # a plain substring test is far cheaper than the regex; it only gates it
    for k in wanted:
        if not found[k] and any(w in low for w in PREFILTER[k]) and FACTS[k][1].search(text):
            found[k] = True


def _walk(root: Path) -> dict[str, bool] | None:
    try:
        root_real = root.resolve()
    except OSError:
        return None
    found = {k: False for k in FACTS}
    deadline = None if TIME_BUDGET is None else time.monotonic() + TIME_BUDGET
    seen = 0
    visited: set[str] = set()
    stack = [root_real]
    while stack:
        d = stack.pop()
        try:
            real = d.resolve()
            if real in visited or (real != root_real and root_real not in real.parents):
                continue
            visited.add(real)
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            while True:
                try:
                    e = next(it)
                except StopIteration:
                    break
                except OSError:
                    break
                seen += 1
                if (MAX_ENTRIES is not None and seen > MAX_ENTRIES) or (deadline is not None and time.monotonic() > deadline):
                    return None
                try:
                    if _is_link(e):
                        continue
                    name = e.name
                    if e.is_dir(follow_symlinks=False):
                        if name not in SKIP_DIRS and not (name.startswith(".") and name != ".platform"):
                            stack.append(Path(e.path))
                        continue
                    suffix = Path(name).suffix.lower() or (name.lower() if name.startswith(".") else "")
                    if suffix not in CODE_EXTS or name.lower().endswith((".min.js", ".d.ts")):
                        continue
                    if not _worth_reading(name, suffix):
                        continue
                    if e.stat(follow_symlinks=False).st_size > MAX_BYTES:
                        continue
                    wanted = [k for k, (sfx, _) in FACTS.items() if not found[k] and suffix in sfx]
                    if wanted:
                        _read_facts(e.path, wanted, found)
                except OSError:
                    continue
        if all(found.values()):
            break
    return found


def has_fact(path, fact: str, local_config: bool = False) -> bool:
    """True when some file below the project root of `path` matches the fact. Unknown (overrun, no path): True.

    Hook / `--diff` scope: no walk. The rule stays silent (True) unless the touched file is itself the config file the
    rule evaluates (`local_config`): then the file-local check the caller already did decides (False = absent)."""
    if not _walk_allowed:
        return not local_config
    if path is None:
        return True
    root = project_root(Path(path))
    if not (root / ".git").exists():
        return True  # no git checkout around the file: never walk an arbitrary directory (home, OneDrive, temp)
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _walk(root)
    facts = _cache[key]
    return True if facts is None else facts[fact]


def proves_fact(path, fact: str) -> bool:
    """The opposite bias of has_fact, for facts that silence a rule when PRESENT (a global error handler): True only
    when a completed walk of a git project found the fact. Hook / `--diff` scope, no path, no git checkout or an
    overrun walk: False (the rule keeps reporting)."""
    if not _walk_allowed or path is None:
        return False
    root = project_root(Path(path))
    if not (root / ".git").exists():
        return False
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _walk(root)
    facts = _cache[key]
    return bool(facts and facts[fact])


def proves_absent(path, facts: tuple[str, ...], text: str | None = None) -> bool:
    """True only when a completed walk of a git project found none of `facts`. Hook / `--diff` scope, no path, no git
    checkout or an overrun walk: False (the caller keeps reporting). For rules whose verdict depends on code that is
    not in the scan: if the composition root is missing and nothing in the project authenticates, the access policy
    is unknowable and the rule stays quiet. `text` (the analyzed file) counts too: the walk skips fixture / test dirs."""
    if not _walk_allowed or path is None:
        return False
    if text is not None and any(FACTS[f][1].search(text) for f in facts):
        return False
    root = project_root(Path(path))
    if not (root / ".git").exists():
        return False
    key = str(root)
    if key not in _cache:
        if len(_cache) > 64:
            _cache.clear()
        _cache[key] = _walk(root)
    found = _cache[key]
    return bool(found) and not any(found[f] for f in facts)
