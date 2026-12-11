"""Web application rules shared by the C#, Node.js / TypeScript and PHP packs (docs/rules/web.md).

They run on the same per-function `Unit`s as the payment rules (vetgate/payments.py): function text with comments
masked, route / attribute context, request roots. Single function, flow-insensitive, single file.

MASS_ASSIGNMENT_ROLE  high    sign-up handler stores a role / admin flag read from the request
                      medium  same in a profile / account update handler, or the whole request body is bound to
                              the user model on sign-up / profile update (PHP Eloquent create/fill: low, $fillable
                              usually guards it)
UNSAFE_FILE_UPLOAD    high    uploaded file saved under its client-supplied name or extension, with no extension /
                              type allow-list, into a folder the web server serves (wwwroot, public/, plain PHP)
                      low     same outside a served folder
WEBSHELL_PATTERN      high    decoded payload executed (eval(base64_decode(...)), eval(Buffer.from(..., 'base64')),
                              Assembly.Load(Convert.FromBase64String(...))), request value called as a function
                              ($_GET['f']($_GET['a']))

UNSAFE_FILE_UPLOAD yields to PATH_TRAVERSAL and WEBSHELL_PATTERN to CODE_INJECTION / CMD_INJ found in the same
place (`yield_to`): one finding per problem, the next one shows after the first fix.
"""
from __future__ import annotations

import re
from pathlib import Path

from .core import make_finding, short
from .payments import Tracker, Unit, tokens

# ------------------------------------------------------------------ MASS_ASSIGNMENT_ROLE

ROLE_FIELDS = {"role", "roles", "rolename", "roleid", "roleids", "userrole", "userroles", "usertype", "accounttype",
               "accesslevel", "isadmin", "admin", "issuperuser", "superuser", "issuperadmin", "superadmin", "isstaff",
               "staff", "permissions", "permission", "privileges", "privilege", "isowner", "ismoderator"}
REGISTER_RE = re.compile(r"\b(?:register\w*|registration|signup|sign up|create (?:user|account)|"
                         r"new (?:user|account)|onboard\w*)\b")
PROFILE_RE = re.compile(r"\b(?:profile|me|my account|update (?:user|me|profile|account)|edit (?:user|profile|account)|"
                        r"settings)\b")
ADMIN_RE = re.compile(r"(?i)admin|Roles\s*=|Policy\s*=|\bstaff\b|back_?office|superuser|can:|role:|permission:|"
                      r"@Roles|RolesGuard|requireRole|checkRole|RequireRole")  # route / attribute context
ADMIN_CHECK_RE = re.compile(r"IsInRole|hasRole|hasAnyRole|isAdmin\s*\(|is_admin\s*\(|->can\s*\(|Gate::|"
                            r"\bauthorize\s*\(|requireRole|checkRole|\.user\.roles?\b|user\(\)\s*->\s*role|"
                            r"\bUser\.HasClaim")  # the handler checks the caller's own role
CHECK_LINE_RE = re.compile(r"==|!=|\bincludes\s*\(|\bin_array\s*\(|IsDefined|\bin:|Rule::in|"
                           r"\bswitch\b|\bcase\b|\.Contains\s*\(|\bif\s*\(")
FILTER_BEFORE_RE = re.compile(r"(?i)\bwhere\b|\bfilter\b|\bfind\w*\s*\(|\bsearch\w*\s*\(")  # a query filter, not a write
WRITE_LINE_RE = re.compile(r"(?<![=!<>])=(?![=])|=>|:(?!:)|\(")
BODY_BIND = {
    "nodejs": re.compile(
        r"\b\w*(?:[Uu]ser|[Aa]ccount|[Mm]ember)\w*\s*\.\s*(?:create|insert\w*|update\w*|findByIdAndUpdate|"
        r"findOneAndUpdate|build|upsert)\s*\(\s*(?:\{\s*data\s*:\s*)?(?:\{\s*\.\.\.\s*)?(?P<root>\w+)\.body\b|"
        r"\bnew\s+(?:\w*User|Account|Member)\s*\(\s*(?:\{\s*\.\.\.\s*)?(?P<root2>\w+)\.body\b|"
        r"Object\.assign\s*\(\s*\w*(?:user|account|member)\w*\s*,\s*(?P<root3>\w+)\.body\b", re.I),
    "php": re.compile(
        r"\b\w*(?:User|Account|Member)\w*\s*::\s*(?P<force>force)?(?:create|firstOrCreate|updateOrCreate|insert)\s*\(\s*"
        r"(?:\$request->(?:all|input|post)\(\s*\)|\$_POST\b)|"
        r"(?:\$\w*(?:user|account|member)\w*|\$request\s*->\s*user\s*\(\s*\)|(?:auth\s*\(\s*\)|Auth\s*::)\s*"
        r"(?:->\s*)?user\s*\(\s*\))\s*->\s*(?P<force2>force)?(?:fill|update)\s*\(\s*"
        r"(?:\$request->(?:all|input|post)\(\s*\)|\$_POST\b)", re.I),
}
CS_ENTITY_PARAM_RE = re.compile(r"\(\s*(?:\[FromBody\]\s*)?(?:(?:Application|App|Identity)?User|Account|Member)\s+"
                                r"(?P<n>\w+)\s*[,)]")


def _role_field(seg: str) -> bool:
    return seg.lstrip("$").replace("_", "").replace("-", "").lower() in ROLE_FIELDS


WRITE_AFTER_FILTER_RE = re.compile(r"(?i)update|save|\bset\b|\$set|fill|create|insert|replace|upsert")


def _filter_read(before: str) -> bool:
    """The read sits in a query filter (where / find), not in the values written after it."""
    ms = list(FILTER_BEFORE_RE.finditer(before))
    if not ms or WRITE_AFTER_FILTER_RE.search(before[ms[-1].start():]):
        return False
    depth = 0
    for ch in before[ms[-1].end():]:  # `where: { id: x }, data: { role: <here>`: the where clause is already closed
        depth += ch in "{([" 
        depth -= ch in "})]"
        if depth < 0:
            return False
        if depth == 0 and ch in "})]":
            return False
    return True


CREATE_VERBS = {"create", "add", "store", "insert", "post", "new", "save"}
USER_WORDS = {"user", "users", "account", "accounts", "member", "members"}
USER_WRITE_RE = re.compile(r"(?i)\b(?:\w*\.)?(?:user|users|account|accounts|member|members)\w*\s*\.\s*"
                           r"(?:create|add\w*|update\w*|upsert|insert\w*|findByIdAndUpdate|findOneAndUpdate|build|save)\s*\(|"
                           r"\b(?:User|Account|Member)\w*\s*::\s*(?:create|update\w*|insert|firstOrCreate)\s*\(|"
                           r"\b\w*(?:user|account|member)\w*\s*->\s*(?:fill|update|save|forceFill)\s*\(|"
                           r"\bnew\s+(?:\w*User|Account|Member)\b")  # the write goes to a user record


def _context_level(unit: Unit) -> str | None:
    ctx = " ".join(tokens(unit.name + " " + unit.context))
    if REGISTER_RE.search(ctx):
        return "register"
    if PROFILE_RE.search(ctx):
        return "profile"
    toks = tokens(unit.name)
    if toks and toks[0] in CREATE_VERBS and USER_WORDS & set(tokens(unit.context)):
        return "create" if USER_WRITE_RE.search(unit.text) else None  # POST /users -> Create(...) in a users controller
    return None


def mass_assignment_role(unit: Unit, lang: str, module: str) -> list[dict]:
    if not unit.endpoint:
        return []
    level = _context_level(unit)
    if ADMIN_RE.search(unit.name + " " + unit.context + " " + unit.guard_text):
        return []
    lines = unit.text.split("\n")
    tr = Tracker(unit)
    hits, checked = [], False
    for i, ln in enumerate(lines):
        for r, start, segs, end, _ in tr.chains(ln):
            if segs:
                field = segs[-1]
            elif _role_field(r) and WRITE_LINE_RE.search(ln[:start]):
                field = r  # `const { role } = req.body` ... User.create({ ..., role })
            else:
                continue
            if not _role_field(field):
                continue
            if _filter_read(ln[:start]):
                continue
            if CHECK_LINE_RE.search(ln):
                checked = True
            elif not segs or WRITE_LINE_RE.search(ln[end:]) or WRITE_LINE_RE.search(ln[:start]):
                if level is None and not USER_WRITE_RE.search(" ".join(lines[max(0, i - 3):i + 2])):
                    continue  # no sign-up / profile context: only a write to a user record counts
                hits.append((i, ln[start:end].strip()))
    # a local copy of the role (`$role = $request->input('role')`) compared or allow-listed on a later line
    for ln in lines:
        if CHECK_LINE_RE.search(ln) and not re.match(r"\s*(?:const|let|var)\b", ln):
            for m in re.finditer(r"\$?\b(\w+)\b", ln):
                if _role_field(m.group(1)) and m.group(1) in tr.roots:
                    checked = True
    if level is None and not hits:
        return []
    out = []
    if hits and not checked and not ADMIN_CHECK_RE.search(unit.text):
        i, expr = hits[0]
        sev = "high" if level == "register" else ("low" if level is None else "medium")
        out.append(_mass(unit, i, expr, sev, module, "a role / admin flag read from the request is stored"))
        return out
    bind = BODY_BIND.get(lang)
    if bind is not None and level is not None:
        for i, ln in enumerate(lines):
            m = bind.search(ln)
            if not m:
                continue
            root = next((g for g in (m.groupdict().get(k) for k in ("root", "root2", "root3")) if g), None)
            if root is not None and root not in tr.roots and root not in {"req", "request", "ctx"}:
                continue
            soft = lang == "php" and not (m.groupdict().get("force") or m.groupdict().get("force2"))
            out.append(_mass(unit, i, m.group(0).strip(), "low" if soft else "medium", module,
                             "the whole request body is bound to the user record"))
            return out
    if lang == "csharp" and level is not None:
        head = unit.text[:600]
        m = CS_ENTITY_PARAM_RE.search(head)
        if m:
            n = re.escape(m.group("n"))
            sink = re.compile(r"\b(?:Add|AddAsync|Update|Attach|CreateAsync|UpdateAsync)\s*\(\s*" + n + r"\b")
            for i, ln in enumerate(lines):
                if sink.search(ln):
                    out.append(_mass(unit, i, ln.strip(), "medium", module,
                                     "the request is bound straight to the user entity and saved"))
                    break
    return out


def _mass(unit: Unit, i: int, expr: str, sev: str, module: str, guard: str) -> dict:
    f = make_finding(
        "MASS_ASSIGNMENT_ROLE", unit.line + i, severity=sev, source=short(expr, 80), guard=guard,
        sink="user record (role / permissions)",
        reason="Set the role on the server (default role); copy only allowed fields from the request, never role or "
               "admin flags.")
    f["module"] = module
    return f


# ------------------------------------------------------------------ UNSAFE_FILE_UPLOAD

CLIENT_NAME_RE = re.compile(
    r"\.originalname\b|\.originalFilename\b|\bgetClientOriginalName\s*\(|\bgetClientOriginalExtension\s*\(|"
    r"\bgetClientFilename\s*\(|\$_FILES\s*\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]|\.files\s*(?:\.\w+|\[[^\]]+\])\.name\b")
CS_CLIENT_NAME_RE = re.compile(r"\.FileName\b")
CS_UPLOAD_RE = re.compile(r"\bIFormFile\b|\.Form\.Files\b|\bIFormFileCollection\b|\bHttpPostedFile")
SAVE_RE = re.compile(
    r"move_uploaded_file\s*\(|->move\s*\(|->storeAs\s*\(|->storePubliclyAs\s*\(|"
    r"File\.(?:Create|WriteAllBytes\w*|OpenWrite|Move|Copy)\s*\(|new\s+FileStream\s*\(|\.SaveAs\w*\s*\(|"
    r"file_put_contents\s*\(|\.mv\s*\(|\b(?:fs\w*\.)?(?:writeFile\w*|createWriteStream|rename\w*|copyFile\w*)\s*\(|"
    r"\b(?:cb|callback|done)\s*\(\s*null\s*,")
ALLOW_RE = re.compile(
    r"(?i)allowed|whitelist|allow_?list|permitted|accepted_?(?:types|ext\w*)|valid_?(?:types|ext\w*)|"
    r"(?:[=!]==?|Equals\s*\(|[Ee]nds[Ww]ith\s*\(|\[|,)\s*['\"]\.[A-Za-z0-9]{2,5}['\"]|['\"](?:jpe?g|png|gif|webp|pdf)['\"]|"
    r"mimetype|mime_?type|\.ContentType\b|getMimeType|getClientMimeType|mime_content_type|finfo|fileFilter|mimes:|"
    r"image/|FileExtensionContentTypeProvider|IsImage|file-?type|fileTypeFromBuffer|exif_imagetype|getimagesize|"
    r"Image\.(?:Load|FromStream|Identify)")
PUBLIC_RE = re.compile(r"(?i)wwwroot|WebRootPath|public_path\s*\(|['\"/\\]public['\"/\\]|['\"]public['\"]|htdocs|"
                       r"['\"/]static['\"/]|/var/www|['\"/]www['\"/]")
LHS_RE = re.compile(r"(?:^\s*|[;{(,]\s*|\b(?:var|let|const|string|\$?\w+)\s+)(?P<lhs>\$?[A-Za-z_]\w*)\s*(?::\s*[\w<>\[\]|]+\s*)?"
                    r"(?:[.+]=|(?<![=!<>])=(?![=>]))")
FORM_REQUEST_RE = re.compile(r"\(\s*(?!Request\b)\w+Request\s+\$\w+")


def unsafe_file_upload(unit: Unit, file_text: str, lang: str, module: str) -> list[dict]:
    text = unit.text
    name_re = CLIENT_NAME_RE
    if lang == "csharp":
        if not CS_UPLOAD_RE.search(text):
            return []
        name_re = CS_CLIENT_NAME_RE
    if lang == "nodejs":  # const f = req.files.avatar; ... f.name
        fvars = re.findall(r"(\w+)\s*=\s*[\w.]*\.files\s*(?:\.\w+|\[[^\]\n]+\])\s*;?\s*$", text, re.M)
        fvars += re.findall(r"(\w+)\s*=\s*\w*[fF]orm\w*\.get\s*\(\s*['\"]\w+['\"]\s*\)", text)  # formData().get('file')
        if fvars:
            name_re = re.compile(name_re.pattern + "|" + "|".join(r"\b" + re.escape(v) + r"\.name\b" for v in fvars))
    if not name_re.search(text) or not SAVE_RE.search(text) or ALLOW_RE.search(text):
        return []
    if lang == "nodejs" and re.search(r"\bfileFilter\b", file_text):
        return []
    if lang == "php" and FORM_REQUEST_RE.search(text[:400]):
        return []  # Laravel FormRequest: rules (mimes:) live in the request class
    lines = text.split("\n")
    tainted: set[str] = set()
    for _ in range(3):
        for ln in lines:
            if name_re.search(ln) or any(re.search(r"(?<![\w$.])" + re.escape(t) + r"\b", ln) for t in tainted):
                for m in LHS_RE.finditer(ln):
                    if m.group("lhs") not in {"if", "return", "await", "new"}:
                        tainted.add(m.group("lhs"))
    for i, ln in enumerate(lines):
        sm = SAVE_RE.search(ln)
        if not sm:
            continue
        if not (name_re.search(ln) or any(re.search(r"(?<![\w$.])" + re.escape(t) + r"\b", ln) for t in tainted)):
            continue
        public = bool(PUBLIC_RE.search(text)) or "move_uploaded_file" in ln
        if not public and lang == "nodejs" and "diskStorage" in file_text:  # multer: destination sits beside filename
            near = file_text.split("\n")[max(0, unit.line - 11):unit.line + len(lines) + 10]
            public = bool(PUBLIC_RE.search("\n".join(near)))
        f = make_finding(
            "UNSAFE_FILE_UPLOAD", unit.line + i, severity="high" if public else "low",
            source=short(ln.strip(), 80),
            guard="client file name / extension kept, no extension or type allow-list"
                  + (", saved where the web server serves it" if public else ""),
            sink="file system" + (" (served folder)" if public else ""),
            reason="Allow-list extensions and check the content type, save under a generated name, outside the "
                   "served folder.")
        f["module"] = module
        if not public:
            f["escalate"] = True
        f["_yield"] = ({"PATH_TRAVERSAL"}, unit.line, unit.line + len(lines) - 1)
        return [f]
    return []


# ------------------------------------------------------------------ WEBSHELL_PATTERN

PHP_DECODE = r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin|convert_uudecode|strrev|" \
             r"rawurldecode|urldecode)"
WEBSHELL = {
    "php": [
        (re.compile(r"\b(?:eval|assert|create_function)\s*\(\s*@?\s*" + PHP_DECODE + r"\s*\("),
         "decoded payload executed"),
        (re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\s*\[[^\]\n]*\]\s*\("), "request value called as a function"),
    ],
    "nodejs": [
        (re.compile(r"(?<![\w.])eval\s*\(\s*(?:Buffer\.from|atob)\s*\(|\bFunction\s*\(\s*(?:Buffer\.from|atob)\s*\(|"
                    r"\.(?:exec|execSync|spawn)\s*\(\s*(?:Buffer\.from|atob)\s*\("), "decoded payload executed"),
    ],
    "csharp": [
        (re.compile(r"\bAssembly\.(?:Load|UnsafeLoadFrom)\s*\(\s*Convert\.FromBase64String\s*\("),
         "assembly loaded from an embedded base64 payload"),
    ],
}
# decoded into a variable first, executed on a later line: (variable regex, executor template with {v})
DECODED_VAR = {
    "nodejs": (re.compile(r"\b(\w+)\s*=\s*(?:await\s+)?(?:Buffer\.from\s*\([^;]*?['\"]base64['\"]|atob\s*\()"),
               r"(?<![\w.])(?:eval|Function|new\s+Function|vm\.run\w+)\s*\(\s*{v}\b"),
    "csharp": (re.compile(r"\b(\w+)\s*=\s*Convert\.FromBase64String\s*\("),
               r"\bAssembly\.(?:Load|UnsafeLoadFrom)\s*\(\s*{v}\b"),
}
PHP_DECODED_VAR_RE = re.compile(r"(\$\w+)\s*=\s*@?\s*(?:" + PHP_DECODE + r"\s*\(\s*@?\s*)+")


def webshell(text: str, lang: str, module: str) -> list[dict]:
    pats = WEBSHELL.get(lang)
    if not pats:
        return []
    out, seen = [], set()

    def add(pos: int, what: str, snippet: str):
        line = text.count("\n", 0, pos) + 1
        if line in seen:
            return
        seen.add(line)
        f = make_finding(
            "WEBSHELL_PATTERN", line, severity="high", source=short(" ".join(snippet.split()), 80), guard=what,
            sink="code execution on the server",
            reason="Remove it: hidden code execution is a backdoor. If it came with a dependency or upload, treat "
                   "the server as compromised.")
        f["module"] = module
        f["_yield"] = ({"CODE_INJECTION", "CMD_INJ"}, line, line)
        out.append(f)

    for rx, what in pats:
        for m in rx.finditer(text):
            add(m.start(), what, text[m.start():m.start() + 80])
    if lang == "php":
        for m in PHP_DECODED_VAR_RE.finditer(text):
            ex = re.search(r"\b(?:eval|assert)\s*\(\s*" + re.escape(m.group(1)) + r"\b", text[m.end():])
            if ex:
                pos = m.end() + ex.start()
                add(pos, "decoded payload executed", text[pos:pos + 80])
    dv = DECODED_VAR.get(lang)
    if dv is not None:
        for m in dv[0].finditer(text):
            ex = re.search(dv[1].replace("{v}", re.escape(m.group(1))), text[m.end():])
            if ex:
                pos = m.end() + ex.start()
                add(pos, "decoded payload executed", text[pos:pos + 80])
    return out


# ------------------------------------------------------------------ entry points

# ------------------------------------------------------------------ heuristics (low, shown once by the hook)

AUTH_RE = re.compile(r"(?i)\bAuthorize\b|authenticat|requireAuth|requireLogin|isAuthenticated|ensureLoggedIn|passport|"
                     r"\bjwt\b|verifyToken|\bprotect\b|withAuth|AuthGuard|UseGuards|->middleware\(\s*\[?\s*['\"]auth|"
                     r"middleware\(\s*\[?\s*['\"]auth|\bAuth::|\bauth\(\)|getServerSession|currentUser|req\.user\b|"
                     r"User\.Identity|ClaimsPrincipal|\$_SESSION|IsGranted|clerk|supabase\.auth|lucia|RequireAuthorization|getSession\b")
ROLE_RE = re.compile(r"Roles\s*=|Policy\s*=|RequireRole|IsInRole|hasRole|hasAnyRole|RolesGuard|@Roles|requireRole|"
                     r"checkRole|[Rr]equire_?[Aa]dmin|isAdmin|is_admin|ensureAdmin|adminOnly|onlyAdmin|AdminGuard|"
                     r"AdminMiddleware|AdminPolicy|\bcan:|\brole:|->can\s*\(|Gate::|\bauthorize\s*\(|@PreAuthorize|"
                     r"\brole\s*[!=]==?|\.roles?\s*(?:[!=]==?|\.includes|\.some)|IsGranted\s*\(\s*['\"](?!IS_AUTHENTICATED|PUBLIC_ACCESS)|"
                     r"denyAccessUnlessGranted|RequireAuthorization\s*\(\s*[\"\w]|\[Authorize\s*\(\s*\"|"
                     r"ROLE_|permission|Permission|HasClaim|RequireClaim|superuser|is_staff|isStaff|"
                     r"\[Authorize\s*<|\w+Requirement\b")  # ASP.NET policy requirement attributes
ADMIN_WORDS = {"admin", "administrator", "backoffice", "staff", "superadmin"}
CS_BASE_RE = re.compile(r"\bclass\s+\w+\s*(?:<[^>]*>)?\s*:\s*(?P<base>\w+)")
CS_FRAMEWORK_BASES = {"Controller", "ControllerBase", "ApiController", "PageModel", "ODataController"}


def _low(rule: str, line: int, source: str, guard: str, sink: str, reason: str, module: str) -> dict:
    f = make_finding(rule, line, severity="low", source=short(source, 80), guard=guard, sink=sink, reason=reason)
    f["module"] = module
    f["escalate"] = True
    return f


def _info(rule: str, line: int, source: str, guard: str, sink: str, reason: str, module: str) -> dict:
    """Informational heuristic (owner decision, 0.15): full report; never counted or failing. The post-edit hook shows
    it only as a one-line non-blocking hint when hookfmt.is_hint says so (`hint_endpoint`, 0.15). `escalate` stays
    only for the one-per-file dedupe in analyze_units."""
    f = _low(rule, line, source, guard, sink, reason, module)
    f["severity"] = "info"
    return f


def _label(unit: Unit) -> str:
    return unit.name or (unit.context.split() or ["?"])[0]


def _first_code_line(unit: Unit) -> int:
    for i, ln in enumerate(unit.text.split("\n")):
        if ln.strip():
            return i
    return 0


CS_ADMIN_CLASS_RE = re.compile(r"\[Authorize(?:\s*\(\s*\))?\][^{;]*?\bclass\s+(?P<cls>\w*Admin\w*)\s*(?:<[^>]*>)?\s*:\s*"
                               r"(?:\w+\.)*(?:Controller|ControllerBase)\b")
PHP_GROUP_RE = re.compile(r"\bRoute\s*::[^;{]*?->\s*group\s*\(|\bRoute\s*::\s*group\s*\(\s*\[[^\]]*\]")
PHP_ADMIN_PREFIX_RE = re.compile(r"""prefix\s*\(\s*['"]/?admin|['"]prefix['"]\s*=>\s*['"]/?admin|->name\s*\(\s*['"]admin\.""",
                                 re.I)


def _php_admin_groups(file_text: str):
    """Laravel route groups under an admin prefix behind `auth` middleware only."""
    for m in PHP_GROUP_RE.finditer(file_text):
        chain = m.group(0)
        if PHP_ADMIN_PREFIX_RE.search(chain) and re.search(r"""middleware\s*\(\s*\[?\s*['"]auth|['"]middleware['"]\s*=>"""
                                                           r"""\s*\[?\s*['"]auth""", chain) and not ROLE_RE.search(chain):
            yield file_text.count("\n", 0, m.start()) + 1, "admin route group"


def admin_route_no_role(units: list[Unit], file_text: str, lang: str, module: str) -> list[dict]:
    """Admin endpoints that require a login but no role: any signed-in user reaches them."""
    if ROLE_RE.search(file_text):
        return []
    if lang == "csharp":
        m = CS_BASE_RE.search(file_text)
        if m and m.group("base") not in CS_FRAMEWORK_BASES:
            return []  # a project base controller may carry the role
    hits = []
    for u in units:
        if not u.endpoint:
            continue
        nest = lang == "nodejs" and u.context.startswith("@")  # decorators + class name / decorators + file
        where = u.context.rsplit(" ", 1)[0] if nest else \
            u.context if lang != "nodejs" else u.context.split(" ")[0] + " " + u.name
        if not ADMIN_WORDS & set(tokens(where)):
            continue
        if not AUTH_RE.search(u.guard_text + " " + (u.context if nest else "") +
                              (" " + file_text if lang in {"csharp", "php"} else "")):
            continue  # no login at all: ENDPOINT_NO_AUTH covers it
        hits.append(u)
    if lang == "csharp" and not hits:  # conventionally routed actions: [Authorize] class AdminXController : Controller
        m = CS_ADMIN_CLASS_RE.search(file_text)
        if m:
            line = file_text.count("\n", 0, m.start("cls")) + 1
            return [_low("ADMIN_ROUTE_NO_ROLE", line, f"admin controller '{m.group('cls')}'",
                         "login required, but no role / policy check", "admin endpoint",
                         "Require an admin role or policy on the controller (any signed-in user can use it now).",
                         module)]
    if lang == "php" and not hits:
        for line, label in _php_admin_groups(file_text):
            return [_low("ADMIN_ROUTE_NO_ROLE", line, label, "login required, but no role / policy check",
                         "admin endpoint", "Require an admin role or policy on the route group (any signed-in user "
                         "can call it now).", module)]
    if not hits:
        return []
    u = hits[0]
    more = f" (+{len(hits) - 1} more in this file)" if len(hits) > 1 else ""
    return [_low("ADMIN_ROUTE_NO_ROLE", u.line + _first_code_line(u), f"admin endpoint '{_label(u)}'{more}",
                 "login required, but no role / policy check", "admin endpoint",
                 "Require an admin role or policy on the route (any signed-in user can call it now).", module)]


ID_NAME = r"(?:id|[A-Za-z]\w*Id|[a-z]\w*_id|uuid|slug)"
LOOKUP_RE = {
    "csharp": re.compile(r"\.(?:Find|FindAsync)\s*\(\s*(?P<a>" + ID_NAME + r")\b|"
                         r"\.(?:First|FirstOrDefault|Single|SingleOrDefault|Where)(?:Async)?\s*\(\s*(\w+)\s*=>\s*\2\."
                         r"\w*Id\s*==\s*(?P<b>" + ID_NAME + r")\s*\)"),
    "nodejs": re.compile(r"\.(?:findById|findByPk|findOne|findUnique|findFirst|findOneBy|get)\s*\(\s*"
                         r"(?:\{\s*(?:where\s*:\s*\{\s*)?(?:_?id\s*:\s*)?)?(?P<a>(?:\w+\.)*" + ID_NAME + r")\s*[,)}]"),
    "php": re.compile(r"(?:::|->)(?:find|findOrFail|findOrNew|firstWhere)\s*\(\s*(?P<a>\$" + ID_NAME + r"|"
                      r"\$request->(?:input|route|get|query)\(\s*['\"]" + ID_NAME + r"['\"]\s*\)|"
                      r"\$_(?:GET|POST|REQUEST)\[\s*['\"]" + ID_NAME + r"['\"]\s*\])"),
}
OWNER_RE = re.compile(r"(?i)user_?id\b|owner|tenant|organi[sz]ation_?id|\borg_?id|account_?id|company_?id|createdBy|"
                      r"author_?id|customer_?id|member_?id|req\.user|request->user\(|\$request->user\b|auth\(\)|"
                      r"Auth::|FindFirst|GetUserId|CurrentUser|User\.Identity|ClaimTypes|\bauthorize\s*\(|"
                      r"\bauthorize\w*Async|Gate::|->can\s*\(|policy|\bsession\s*\??\.|\$_SESSION|IsOwner|belongsTo|"
                      r"getServerSession|ctx\.state\.user|\bme\b")
PUBLIC_WORDS = {"product", "products", "category", "categories", "catalog", "article", "articles", "post", "posts",
                "page", "pages", "blog", "tag", "tags", "country", "countries", "currency", "language", "public",
                "news", "faq", "menu", "plan", "plans", "store", "stores", "event", "events", "health", "status"}


def _route_param(arg: str, unit: Unit, lang: str) -> bool:
    """The looked-up value comes from the URL / request, not from the server."""
    if lang == "nodejs":
        if re.match(r"\w+\.(?:params|query|body)\.", arg):
            return arg.split(".")[0] in unit.roots or arg.split(".")[0] in {"req", "request", "ctx"}
        if arg.startswith("params.") and ("params" in unit.roots or re.search(r"[,(]\s*\{\s*params\b", unit.text[:300])):
            return True  # Next route handler: (req, { params })
        if re.search(r"@(?:Param|Query)\s*\([^)]*\)\s*(?:readonly\s+)?" + re.escape(arg) + r"\b", unit.text):
            return True  # Nest: @Param('id') id
        return bool(re.search(r"\{[^}]*\b" + re.escape(arg) + r"\b[^}]*\}\s*=\s*(?:req|request|ctx)\.(?:params|query)\b"
                              r"|\b" + re.escape(arg) + r"\s*=\s*(?:req|request|ctx)\.(?:params|query)\.", unit.text))
    if lang == "php":
        if not arg.startswith("$") or arg.startswith("$_") or arg.startswith("$request"):
            return True
        return bool(re.search(r"[(,]\s*(?:\??\w+\s+)?" + re.escape(arg) + r"\b", unit.text[:400]))  # action parameter
    sig = r"[(,]\s*(?:\[\w+\]\s*)?(?:int|long|Guid|string)\??\s+" + re.escape(arg) + r"\b"
    return bool(re.search(sig, unit.text[:600])) and \
        re.search(r"\{" + re.escape(arg) + r"(?::\w+)?\}", unit.context + " " + unit.guard_text, re.I) is not None


def idor_unscoped_lookup(unit: Unit, file_text: str, lang: str, module: str) -> list[dict]:
    if not unit.endpoint or lang not in LOOKUP_RE:
        return []
    words = set(tokens(unit.name + " " + unit.context))
    if words & ADMIN_WORDS or words & PUBLIC_WORDS or ROLE_RE.search(unit.guard_text):
        return []
    if not AUTH_RE.search(unit.guard_text + " " + file_text):
        return []  # an app without login: the data is public by design (ENDPOINT_NO_AUTH covers the rest)
    if OWNER_RE.search(unit.text):
        return []
    for i, ln in enumerate(unit.text.split("\n")):
        m = LOOKUP_RE[lang].search(ln)
        if not m:
            continue
        arg = m.group("a") or (m.groupdict().get("b") or "")
        if arg and _route_param(arg, unit, lang):
            return [_low("IDOR_UNSCOPED_LOOKUP", unit.line + i, ln.strip(),
                         "record looked up by an id from the request, no owner / tenant filter or access check",
                         "data access by id",
                         "Filter the lookup by the signed-in user or tenant (or check ownership) before returning it.",
                         module)]
    return []


LOGIN_RE = re.compile(r"\b(?:login|log in|signin|sign in|authenticate|forgot\w*|reset password|password reset|"
                      r"otp|verify (?:otp|code)|two factor|2fa|mfa|reset)\b")
SECRET_IN_RE = re.compile(r"(?i)password|passwd|\bpwd\b|\botp\b|\bcode\b|\bpin\b|\btoken\b")
# a handler that verifies a password / token is a login endpoint whatever it is called (Next `POST`, `handle`)
CRED_CHECK_RE = re.compile(r"\b(?:bcrypt\w*\.compare\w*|argon2\.verify|scrypt\w*\.verify|password_verify|verify_password|"
                           r"check_password|wp_check_password|Hash::check|CheckPasswordAsync|"
                           r"(?:PasswordHasher|passwordHasher)\.VerifyHashedPassword|checkPassword|comparePassword)\s*\(")
LIMIT_RE = re.compile(r"(?i)rate_?limit|ratelimit|throttl|limiter|slow_?down|brute|EnableRateLimiting|"
                      r"lockoutOnFailure\s*:\s*true|tooManyAttempts|RateLimiter|AccessFailed|MaxFailedAccessAttempts|"
                      r"captcha|ThrottlesLogins|\bLoginRequest\s+\$|attempts|ResetsPasswords|SendsPasswordResetEmails|"
                      r"Password::|broker\s*\(")  # Laravel's password broker throttles resets
LIMIT_PACKAGES = {"express-rate-limit", "rate-limiter-flexible", "@nestjs/throttler", "express-slow-down",
                  "express-brute", "@fastify/rate-limit", "@upstash/ratelimit", "next-rate-limit", "limiter",
                  "hono-rate-limiter", "koa-ratelimit", "express-limiter"}
FORM_PAGE_NAME_RE = re.compile(r"(?i)(?:show|send|get|view|render|display)[A-Z_]")
FORM_PAGE_SUFFIX_RE = re.compile(r"(?:[a-z](?:View|Page|Form)|^Configuration)$")
FORM_PAGE_CTX_RE = re.compile(r"(?:^|[\/\s])(?:Render|Show|Display)\w*(?:Page|Form|View)\w*(?:$|\s)")  # Render...PageAction
LOCKOUT_OFF_RE = re.compile(r"\bPasswordSignInAsync\s*\([^;]*?(?:lockoutOnFailure\s*:\s*false|,\s*false\s*\)\s*;?)")


APP_ROOT_FACT = {"csharp": "cs_app_root", "nodejs": "js_app_root", "php": "php_app_root"}
NOT_PLAIN_LOGIN_RE = re.compile(r"\b(?:forgot\w*|reset|otp|verify (?:otp|code)|two factor|2fa|mfa|code|pin)\b")
# hint_endpoint (post-edit hook hint, 0.15): only plain sign-in and password forgot / reset endpoints get the hint
SECOND_FACTOR_RE = re.compile(r"\b(?:otp|verify (?:otp|code)|two factor|2fa|mfa|totp|pin|refresh|api key)\b")
RESET_WORDS_RE = re.compile(r"\b(?:forgot\w*|reset\w*|recover\w*)\b")
SIGNIN_WORDS_RE = re.compile(r"\b(?:login|log in|logon|signin|sign in|authenticate)\b")


def hint_endpoint(unit: Unit, words: str) -> str | None:
    """"login" / "reset" (password forgot / reset) for the endpoints whose missing throttle the hook hints at; None for
    OTP / 2FA / token / anything else. `words` already holds the route and the file's `<dir>/<stem>` (unit.context),
    so a generic handler name (Next `POST` in `forgot-password/route.ts`) is still classified."""
    if SECOND_FACTOR_RE.search(words):
        return None
    if RESET_WORDS_RE.search(words):
        return "reset" if re.search(r"(?i)password|passwd|\bpwd\b", words + " " + unit.text) else None
    if re.search(r"\btokens?\b", words):
        return None  # token issuing / exchange endpoints: no hint
    if SIGNIN_WORDS_RE.search(words) or CRED_CHECK_RE.search(unit.text):
        return "login"
    return None


def _nothing_to_guess(unit: Unit, words: str, file_text: str, lang: str, path) -> bool:
    """A sign-in endpoint of a whole app (its root is in the scan) where nothing anywhere checks the presented password
    against a stored one: the login accepts any password, so throttling guesses protects nothing (that stub is its own
    bug). Reset / OTP endpoints keep reporting. Completed walk of a git project only; hook / --diff: False."""
    if path is None or lang not in APP_ROOT_FACT or NOT_PLAIN_LOGIN_RE.search(words) or \
            CRED_CHECK_RE.search(unit.text):
        return False
    from .authscope import walk_covers
    from .projectfacts import proves_absent, proves_fact
    return walk_covers(path) and proves_fact(path, APP_ROOT_FACT[lang]) and \
        proves_absent(path, ("cred_verify",), file_text)


def auth_no_rate_limit(unit: Unit, file_text: str, lang: str, module: str, declared: set | None,
                       path=None) -> list[dict]:
    if not unit.endpoint:
        return []
    lines = unit.text.split("\n")
    if lang == "csharp":
        for i, ln in enumerate(lines):
            if LOCKOUT_OFF_RE.search(ln):
                f = _info("AUTH_NO_RATE_LIMIT", unit.line + i, ln.strip(), "lockoutOnFailure: false",
                          "login", "Pass lockoutOnFailure: true so repeated wrong passwords lock the account.",
                          module)
                f["hint_endpoint"] = "login"  # PasswordSignInAsync: a password sign-in
                return [f]
    words = " ".join(tokens(unit.name + " " + unit.context))
    if FORM_PAGE_NAME_RE.match(unit.name) or FORM_PAGE_SUFFIX_RE.search(unit.name) or FORM_PAGE_CTX_RE.search(unit.context):
        return []  # a form page or a response helper, not the endpoint that checks the secret
    if not (LOGIN_RE.search(words) or CRED_CHECK_RE.search(unit.text)) or not SECRET_IN_RE.search(unit.text):
        return []
    if LIMIT_RE.search(file_text + " " + unit.guard_text):
        return []
    if lang == "nodejs" and declared and declared & LIMIT_PACKAGES:
        return []  # a limiter package is installed: it is usually mounted globally, in another file
    if path is not None and re.search(r"(?i)(?:^|/)(?:strateg\w*|middlewares?|guards?|policies)/", Path(str(path)).as_posix()):
        return []  # an auth strategy / middleware verifies a presented token; it is not the endpoint that takes credentials
    if lang == "csharp" and "PasswordSignInAsync" in unit.text:
        return []  # Identity lockout applies
    from .globallimit import has_global_limiter
    from .projectfacts import hints_mode, walk_allowed
    kind = hint_endpoint(unit, words)
    # post-edit hook hint (0.15): no project walk there, so a global limiter cannot be ruled out; login / reset
    # endpoints still get the one-line, non-blocking, hedged hint (hookfmt.HINT_RULES). Every other run: as before.
    hint_only = hints_mode() and not walk_allowed() and kind is not None
    if not hint_only and has_global_limiter(path):
        return []  # a limiter is mounted for the whole app (middleware, route group, reverse proxy)
    if _nothing_to_guess(unit, words, file_text, lang, path):
        return []
    i = _first_code_line(unit)
    f = _info("AUTH_NO_RATE_LIMIT", unit.line + i, f"login endpoint '{_label(unit)}'",
              "no rate limit, throttle or lockout visible", "login / password reset",
              "Rate-limit this endpoint per IP and account (or lock the account after failed attempts).",
              module)
    if kind:
        f["hint_endpoint"] = kind
    if hint_only:
        f["hint_only"] = True  # emitted only for the hint: never a low / blocking finding, whatever [severity] says
    return [f]


EXPORT_WORDS = {"export", "exports", "download", "dump", "backup", "csv", "xlsx", "excel"}
UNBOUNDED_RE = re.compile(r"\.ToList(?:Async)?\s*\(\s*\)|\.findAll\s*\(\s*\)|\.find\s*\(\s*(?:\{\s*\})?\s*\)|"
                          r"\.findMany\s*\(\s*\)|::all\s*\(\s*\)|->get\s*\(\s*\)|"
                          r"(?i:SELECT\s+\*\s+FROM\s+\w+\s*['\"`])")
BOUND_RE = re.compile(r"(?i)\btake\b|\bskip\b|\blimit\b|paginat|\bpage|chunk|cursor|lazy|\bfirst\s*:|\bwhere\b|"
                      r"\bfilter\b|between|\bfrom\s*:|\bsince\b|\bdate|\btop\b|batch|stream(?!Download)")
DOWNLOAD_RE = re.compile(r"(?i)content-disposition|text/csv|\.csv['\"`]|\.xlsx['\"`]|\btoCsv\b")  # a download whatever the handler is called


def unbounded_export(unit: Unit, lang: str, module: str) -> list[dict]:
    if not unit.endpoint or not (EXPORT_WORDS & set(tokens(unit.name + " " + unit.context)) or
                                 DOWNLOAD_RE.search(unit.text)):
        return []
    if BOUND_RE.search(unit.text) or ROLE_RE.search(unit.guard_text):
        return []
    for i, ln in enumerate(unit.text.split("\n")):
        if UNBOUNDED_RE.search(ln):
            return [_low("UNBOUNDED_EXPORT", unit.line + i, ln.strip(), "whole table loaded, no limit, page or filter",
                         "export endpoint",
                         "Page or cap the export and restrict it to the caller's own records (or to admins).",
                         module)]
    return []


def analyze_units(units: list[Unit], file_text: str, lang: str, module: str,
                  declared: set | None = None, path=None) -> list[dict]:
    out: list[dict] = admin_route_no_role(units, file_text, lang, module)
    for u in units:
        out += mass_assignment_role(u, lang, module)
        out += unsafe_file_upload(u, file_text, lang, module)
        out += idor_unscoped_lookup(u, file_text, lang, module)
        out += auth_no_rate_limit(u, file_text, lang, module, declared, path)
        out += unbounded_export(u, lang, module)
    seen: set[str] = set()  # heuristics: one per rule and file, the hook shows it once
    kept = []
    # the hook hints only at login / password reset ones: when several fire in a file, keep one of those
    out = sorted(out, key=lambda f: 0 if f.get("hint_endpoint") or f["rule"] not in HEURISTIC_RULES else 1)
    for f in out:
        if f.get("escalate") and f["rule"] in HEURISTIC_RULES:
            if f["rule"] in seen:
                continue
            seen.add(f["rule"])
        kept.append(f)
    return kept


HEURISTIC_RULES = {"AUTH_NO_RATE_LIMIT"}


def yield_to(findings: list[dict]) -> list[dict]:
    """Drop a web finding when a rule it yields to already reports the same place at the same or a higher
    severity; strip the `_yield` marker."""
    rank = {"info": -1, "low": 0, "medium": 1, "high": 2, "critical": 3}
    by_rule: dict[str, list[tuple[int, int]]] = {}
    for f in findings:
        by_rule.setdefault(f["rule"], []).append((f["line"], rank.get(f.get("severity"), 0)))
    out = []
    for f in findings:
        y = f.pop("_yield", None)
        if y is not None:
            rules, lo, hi = y
            mine = rank.get(f.get("severity"), 0)
            if any(lo <= ln <= hi and sev >= mine for r in rules for ln, sev in by_rule.get(r, ())):
                continue
        out.append(f)
    return out
