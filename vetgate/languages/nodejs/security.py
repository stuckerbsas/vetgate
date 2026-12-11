"""nodejs-security: high-signal rules for Node.js / TypeScript backends and front-ends."""
import os
import re

from .common import (ACTIVE_SINK, H3_WRAPPERS, analyzer_for, 
    COERCED, FUNCTION_LIKE, STRING_NODES, TaintAnalyzer, call_args, callee, collect_const_names, dynamic_parts, enclosing,
    is_constant, is_string_building, is_tagged_template, iter_nodes, line_of, literal_text, make_finding,
    module_bindings, node_text, object_props, short, unwrap,
)

MODULE = "nodejs-security"

SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:select\s|insert\s+into|update\s+\w+\s+set|delete\s+from|where\s|order\s+by|"
                            r"group\s+by|limit\s|values\s*\(|create\s+table|drop\s+table|alter\s+table|exec\s)")
# PostgreSQL statements without a DML keyword (SET search_path, COPY, CALL, DDL...): SQL text only for the statement methods
PG_STMT_RE = re.compile(r"(?i)^[\s'\"`(;]*(?:set|copy|call|do|create|drop|alter|truncate|lock|listen|unlisten|notify|grant|revoke|"
                        r"vacuum|analyze|refresh|reindex|comment|declare|fetch|savepoint|explain|show|prepare|discard|reset)\s")
PG_COPY_MODULES = {"pg-copy-streams"}
SQL_METHODS = {"query", "execute", "raw", "$queryRawUnsafe", "$executeRawUnsafe", "unsafe", "exec", "run", "all",
               "get", "prepare", "whereRaw", "orderByRaw", "havingRaw", "joinRaw", "selectRaw", "fromRaw",
               "queryRaw", "sql",
               # pg-promise
               "any", "many", "manyOrNone", "multi", "multiResult", "none", "one", "oneOrNone", "result"}
SQL_STATEMENT_METHODS = {"query", "execute", "raw", "unsafe", "queryRaw", "$queryRawUnsafe", "$executeRawUnsafe", "prepare"}
SQL_STMT_RE = re.compile(r"(?i)['\"`]\s*(?:select\b[^'\"`]{0,300}?\bfrom\b|insert\s+into\b|update\s+\w+\s+set\b|delete\s+from\b|"
                         r"copy\s|set\s+(?:local\s+|session\s+)?[\w.]+\s*(?:to\b|=))")
PLACEHOLDER_PART_RE = re.compile(r"=>\s*['\"`](?:\?\??|\$\d*|:\w+)['\"`]|placeholders?|bindings")
MONGO_LIB_RE = re.compile(r"(?:require\(|from\s+)['\"](?:mongoose|mongodb|monk|mongojs|marsdb|@typegoose/typegoose)['\"]|\.collection\(|Collection\b")
MONGO_METHODS = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne",
                 "updateMany", "deleteOne", "deleteMany", "countDocuments", "replaceOne", "findById", "count",
                 "remove", "update", "findOneAndRemove"}
HASH_RECEIVER_RE = re.compile(r"(?i)hmac|hash|digest|cipher|crypto|sign|verif|md5|sha\d*")
FS_METHODS = {"readFile", "readFileSync", "createReadStream", "createWriteStream", "writeFile", "writeFileSync",
              "appendFile", "appendFileSync", "unlink", "unlinkSync", "rm", "rmSync", "rmdir", "readdir",
              "readdirSync", "open", "openSync", "copyFile", "copyFileSync", "rename", "renameSync", "access",
              "stat", "statSync", "mkdir", "mkdirSync", "readlink", "lstat", "exists", "existsSync", "link", "linkSync"}
# fs-extra / newer fs methods (only on an fs / fs-extra binding: names like remove/copy are generic)
FSX_METHODS = {"opendir", "opendirSync", "emptyDir", "emptyDirSync", "emptydir", "emptydirSync", "outputFile",
               "outputFileSync", "outputJson", "outputJsonSync", "outputJSON", "readJson", "readJsonSync", "readJSON",
               "writeJson", "writeJsonSync", "writeJSON", "remove", "removeSync", "ensureDir", "ensureDirSync",
               "ensureFile", "ensureFileSync", "mkdirs", "mkdirsSync", "mkdirp", "mkdirpSync", "move", "moveSync",
               "copy", "copySync", "truncate", "truncateSync", "chmod", "chmodSync", "symlink", "symlinkSync"}
HTTP_CLIENT_FNS = {"fetch", "got", "needle", "ky", "request", "superagent", "axios"}
HTTP_CLIENT_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "options"}
HTTP_CLIENT_RECEIVERS = {"axios", "got", "http", "https", "needle", "superagent", "ky", "undici", "request",
                         "client", "httpClient", "api", "instance"}
MERGE_FNS = {"merge", "mergeWith", "defaultsDeep", "set", "setWith", "extend", "deepmerge", "deepMerge",
             "assignDeep", "mergeDeep"}
LOG_RECEIVERS_RE = re.compile(r"(?i)^(?:console|logger|log|this\.logger|this\.log|pino|winston|fastify\.log|req\.log)$")
LOG_METHODS = {"log", "info", "warn", "error", "debug", "trace", "fatal", "verbose"}
SENSITIVE_NAME_RE = re.compile(r"(?i)^(?:.*_)?(?:password|passwd|pwd|secret|client_?secret|api_?key|access_?token|"
                               r"refresh_?token|id_?token|token|private_?key|connection_?string|otp|jwt|"
                               r"authorization)$|(?-i:^[A-Za-z0-9]*"
                               r"(?:Password|Passwd|Secret|ApiKey|PrivateKey|AccessToken|RefreshToken|ConnectionString)$)")
NOT_SENSITIVE_RE = re.compile(r"(?i)id$|count|length|type|expir|name$|url$|header|provider|policy|status|path|hash$|"
                              r"^_?(?:encrypted|hashed|masked|redacted)")
# callee names of one-way / masking transforms (a whole-call initializer, checked on the AST)
LOG_SAFE_FN_RE = re.compile(r"^(?:hash\w*|\w*Hash(?:Sync)?|bcrypt\w*|scrypt\w*|encrypt\w*|digest|mask\w*|redact\w*)$")
SECRET_KEY_RE = re.compile(r"(?i)^(?:secret|client_?secret|jwt_?secret|session_?secret|api_?key|apikey|password|"
                           r"private_?key|access_?token|auth_?token|signing_?key|token_?secret|cookie_?secret)$")
SECRET_SUFFIX_RE = re.compile(r"(?i)^[a-z0-9_.$]*?(?:secret|password|passwd|api_?key|private_?key|access_?token|"
                              r"auth_?token|api_?token|signing_?key)$")  # prefixed: dbPassword, stripeWebhookSecret
PLACEHOLDER_RE = re.compile(
    r"(?i)^(?:|\s+|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|changeme|change_me|your[-_ ].*|xxx+|\*+|replace.*|todo|tbd|"
    r"secret|password|example.*|placeholder|dummy|sample|test|keyboard cat|default|none|null|undefined|"
    r"process\.env.*)$")
# Page-object / test-selector maps: 'password' => '[data-test-password]', password: '#login-password'.
CSS_SELECTOR_RE = re.compile(r"\[[\w\-:]+(?:[~|^$*]?=[\"']?[^\]\"']*[\"']?)?\]|[#.][a-z][a-z0-9]*(?:[-_][a-z0-9%]+)+")
PROVIDER_PATTERNS = [
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub token", re.compile(r"gh[pousr]_[0-9A-Za-z]{36}")),
    # Left boundary + a digit: `task-list-completion-slot`, `mask-recipient-tokens-...` are not keys.
    ("OpenAI/Anthropic-style key", re.compile(r"(?<![0-9A-Za-z_\-])sk-(?:ant-|proj-)?(?=[0-9A-Za-z\-_]*[0-9])"
                                              r"[0-9A-Za-z\-_]{20,}")),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe secret key", re.compile(r"sk_live_[0-9A-Za-z]{16,}")),
    ("Stripe webhook secret", re.compile(r"(?<![0-9A-Za-z_])whsec_[0-9A-Za-z]{16,}")),
    ("PEM private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\[rn]|\s)*[A-Za-z0-9+/=]{40,}")),
]
CONN_URI_RE = re.compile(r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://"
                         r"[^:/\s@]+:(?P<pw>[^@\s]+)@")
RANDOM_SECURITY_RE = re.compile(r"(?i:token|passw|secret|otp|nonce|salt|api_?key|reset|verif|session|csrf|xsrf|"
                                r"invite|activation|recovery|credential)|\bkey\b|(?<![a-z])Key\b|[a-z]Key\b|\bcode\b|(?<!Char)Code\b|\bpin\b")
RANDOM_BENIGN_RE = re.compile(r"(?i)jitter|delay|backoff|retry|sample|shuffle|color|colour|test|demo|fake|seed|"
                              r"noise|animation|position|width|height|offset|percent|chart|mock|avatar|placeholder")
PATH_GUARDS = [re.compile(p) for p in (r"\.includes\(\s*['\"]\.\.", r"\.indexOf\(\s*['\"]\.\.", r"\.startsWith\(", r"\.test\(", r"\bisValid\w*\(",
                                         r"\b\w*(?:allow|Allow|whitelist|Whitelist)\w*\.(?:includes|has)\(")]
# .replace(/\.\./g, '') / .replace(/[..]/g, "") / .replace(/^(\.\.[\/\\])+/, ''): removes dots from a path
DOT_STRIP_RE = re.compile(r"\.replace(?:All)?\(\s*/(?:[^/\\\n\[]|\\.|\[[^\]\n]*\])*?(?:\\\.|\[[^\]\n]*\.[^\]\n]*\])"
                          r"(?:[^/\\\n\[]|\\.|\[[^\]\n]*\])*/[a-z]*\s*,\s*(?:''|\"\"|``)\s*\)")
URL_GUARDS = [re.compile(p) for p in (r"(?<![/\w])[A-Za-z_]\w*\.test\(", r"\.hostname\b", r"\.host\b", r"\.origin\b", r"\.startsWith\(",
                                        r"\b\w*(?:allow|Allow|trusted|Trusted|whitelist)\w*\.(?:includes|has)\(",
                                        r"\bis\w*(?:Allowed|Authori[sz]ed|Safe|Trusted|Valid|Local|Relative|Whitelisted)\w*\(", r"\bvalidate\w*(?:Url|Uri|Redirect)\w*\(")]
DEV_GUARD_RE = re.compile(r"(?i)NODE_ENV|isDev|isProduction|isProd|development|process\.env\.\w*(?:DEBUG|VERIFY|TLS|SSL|INSECURE)")
# The user turns verification off with an explicit setting (`if (credentials.allowUnauthorizedCerts)`): an opt-in, default on.
TLS_OPT_OUT_RE = re.compile(r"(?i)allow_?unauthori[sz]ed|ignore_?(?:ssl|tls|https|cert)|skip_?(?:ssl|tls|cert|verif)|"
                            r"allow_?insecure|insecure_?(?:ssl|tls|https|skip)|disable_?(?:ssl|tls)_?(?:verif|valid|check)|"
                            r"verify_?(?:ssl|tls|cert)|reject_?unauthori[sz]ed")


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


class Ctx:
    @property
    def logger_names(self) -> set[str]:
        if self._logger_names is None:
            self._logger_names = _logger_variables(self.root, self.src)
        return self._logger_names

    def __init__(self, root, src: bytes):
        self.root, self.src = root, src
        self.taint = analyzer_for(root, src)
        self.archive_flows: dict[tuple, dict] = {}  # (scope id, origin) -> first PATH_TRAVERSAL finding of that entry flow
        self.consts = collect_const_names(root, src)
        self.orm_ns, self.orm_fns = module_bindings(root, src, ORM_MODULES)
        self.http_ns, self.http_fns = module_bindings(root, src, HTTP_CLIENT_MODULES)
        self._logger_names = None
        self.cp_ns, self.cp_fns = module_bindings(root, src, {"child_process", "shelljs", "execa"})
        self.fs_ns, self.fs_fns = module_bindings(root, src, {"fs", "fs/promises", "fs-extra", "graceful-fs", "original-fs"})
        pl_ns, pl_fns = module_bindings(root, src, {"open", "opn", "resolve", "prettier", "open-file"})
        self.pathlib_ns = pl_ns | pl_fns  # modules whose default call / sync() / resolveConfig() open or resolve a path
        self.vm_ns, self.vm_fns = module_bindings(root, src, {"vm"})
        self.xlib_ns, self.xlib_fns = module_bindings(root, src, EXEC_LIBS)
        self.tpl_ns, _ = module_bindings(root, src, TEMPLATE_MODS)
        self.cp_promised_fns, self.cp_promised_ns = _promisified_cp(root, src, self.cp_ns, self.cp_fns)
        self.dirlib_ns, self.dirlib_fns = module_bindings(root, src, {"rimraf", "mkdirp", "make-dir", "del", "trash"})
        self.lodash_ns, self.lodash_fns = module_bindings(root, src, {"lodash", "lodash.merge", "deepmerge", "merge",
                                                                       "lodash.set", "jquery", "extend", "deep-extend"})
        self.crypto_ns, _ = module_bindings(root, src, {"crypto"})
        self.code = src.decode("utf-8", errors="ignore")
        self.is_mongo = bool(MONGO_LIB_RE.search(self.code))
        self.is_i18n = False
        self.qb_names = None


def _local_value(ctx: Ctx, ident) -> object | None:
    """Initializer of a local declared before `ident` in the same function (for SQL text in variables)."""
    if ident is None or ident.type != "identifier":
        return None
    name = node_text(ident, ctx.src)
    fn = enclosing(ident, FUNCTION_LIKE)
    while True:  # this function first, then the enclosing ones (db.task(t => t.one(query)))
        best = None
        for d in iter_nodes(fn or ctx.root, FUNCTION_LIKE):
            if d.type == "variable_declarator" and d.start_byte < ident.start_byte:
                n = d.child_by_field_name("name")
                if n is not None and n.type == "identifier" and node_text(n, ctx.src) == name:
                    best = d.child_by_field_name("value")
        if best is not None or fn is None:
            return best
        fn = enclosing(fn, FUNCTION_LIKE)


# ------------------------------------------------------------------ rules on call/new expressions

# template engines: compiling / rendering a request-controlled TEMPLATE string runs code (server-side template injection)
TEMPLATE_MODS = {"pug", "jade", "dot", "ejs", "nunjucks", "lodash", "handlebars", "mustache", "hogan.js", "eta",
                 "squirrelly", "underscore", "doT", "swig", "dust", "dustjs-linkedin", "liquidjs", "twig"}
TEMPLATE_METHODS = {"compile", "render", "renderString", "template", "precompile", "renderFile_"}
ANGULAR_SINKS = {"$apply", "$applyAsync", "$eval", "$evalAsync", "$watch", "$watchCollection", "$watchGroup"}
ANGULAR_FNS = {"$compile", "$parse", "$interpolate"}
EXEC_LIBS = {"cross-spawn", "cross-spawn-async", "exec", "exec-async", "execa", "foreground-child", "mz/child_process",
             "child-process-promise", "exec-sh", "shell-exec"}
CP_EXEC_NAMES = {"exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync"}
PROMISIFY_RE = re.compile(r"(?i)promisify|thenify|^pify$")
XLIB_METHODS = {"sync", "shell", "shellSync", "stdout", "stderr", "node", "exec", "spawn", "command", "commandSync", "execSync"}


def _promisified_cp(root, src: bytes, cp_ns: set, cp_fns: set):
    """Names bound to a promisified child_process function (`promisify(cp.exec)`) or namespace (`promisifyAll(cp)`)."""
    fns, nss = set(), set()
    if not (cp_ns or cp_fns):
        return fns, nss
    for d in iter_nodes(root):
        if d.type != "variable_declarator":
            continue
        name, val = d.child_by_field_name("name"), unwrap(d.child_by_field_name("value"))
        if name is None or name.type != "identifier" or val is None or val.type != "call_expression":
            continue
        recv, cname = callee(val, src)
        if not PROMISIFY_RE.search(cname) and not PROMISIFY_RE.search(recv.split(".")[-1]):
            continue
        args = call_args(val)
        a = unwrap(args[0]) if args else None
        if a is None:
            continue
        text = re.sub(r"\.bind\([^)]*\)$", "", node_text(a, src).strip())
        parts = text.split(".")
        if len(parts) == 2 and parts[0] in cp_ns and parts[1] in CP_EXEC_NAMES:
            fns.add(node_text(name, src))
        elif len(parts) == 1 and parts[0] in cp_fns and parts[0] in CP_EXEC_NAMES:
            fns.add(node_text(name, src))
        elif len(parts) == 1 and parts[0] in cp_ns:
            nss.add(node_text(name, src))
        elif a.type == "call_expression" and callee(a, src)[1] == "require" and call_args(a) and                 node_text(call_args(a)[0], src).strip("'\"`") in {"child_process", "node:child_process"}:
            nss.add(node_text(name, src))
    return fns, nss


def rule_cmd_libs(node, ctx: Ctx, out):
    """Command strings handed to promisified child_process functions and to third-party exec libraries."""
    if node.type != "call_expression":
        return
    fn = node.child_by_field_name("function")
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if fn is None or not args:
        return
    label = None
    r0 = recv.split(".")[0] if recv else ""
    if not recv and name in ctx.cp_promised_fns:
        label = name
    elif recv and r0 == recv and recv in ctx.cp_promised_ns and name in CP_EXEC_NAMES:
        label = f"{recv}.{name}"
    elif not recv and (name in ctx.xlib_ns or name in ctx.xlib_fns) and fn.type == "identifier":
        label = name
    elif recv and recv in ctx.xlib_ns and name in XLIB_METHODS:
        label = f"{recv}.{name}"
    elif fn.type == "call_expression" and ctx.cp_ns | ctx.cp_fns and PROMISIFY_RE.search(callee(fn, ctx.src)[1]) and             call_args(fn) and re.fullmatch(r"(\w+)\.(?:exec|execSync|execFile|spawn)(?:\.bind\([^)]*\))?",
                                           node_text(call_args(fn)[0], ctx.src).strip()) and             node_text(call_args(fn)[0], ctx.src).split(".")[0] in ctx.cp_ns:
        label = "promisified child_process call"
    else:
        inner = fn.child_by_field_name("object") if fn.type == "member_expression" else fn  # require("lib")(x) / .sync(x)
        if inner is not None and inner.type == "call_expression" and callee(inner, ctx.src)[1] == "require":
            ia = call_args(inner)
            mod = node_text(ia[0], ctx.src).strip("'\"`") if ia else ""
            if mod in EXEC_LIBS and (fn is inner or name in XLIB_METHODS):
                label = f"require('{mod}')" + (f".{name}" if fn is not inner else "")
    if label is None:
        return
    origin = ctx.taint.taint_at(node, args[0])
    if origin:
        out.append(_f("CMD_INJ", node, "high", source=origin, guard="request data in the command / executable without an allowlist",
                      sink=f"process execution ({label})",
                      reason=("Shell metacharacters or a chosen executable let the caller run arbitrary commands on the "
                              "server. Use a fixed binary with an argument array, and allowlist values.")))


def _resolved(ctx: Ctx, expr):
    """`expr` unwrapped; an identifier is replaced by the initializer of its local declaration (args arrays, options objects)."""
    e = unwrap(expr)
    if e is not None and e.type == "identifier":
        v = _local_value(ctx, e)
        if v is not None:
            return unwrap(v)
    return e


def _shell_enabled(ctx: Ctx, opts) -> bool:
    """Options object with `shell: true` / a non-empty shell path (also `{ shell }` with a constant local)."""
    if opts is None or opts.type != "object":
        return False
    v = object_props(opts, ctx.src).get("shell")
    v = _resolved(ctx, v) if v is not None else None
    if v is None:
        return False
    if v.type == "true":
        return True
    return v.type == "string" and node_text(v, ctx.src).strip("'\"` ") != ""


def rule_cmd(node, ctx: Ctx, out):
    recv, name = callee(node, ctx.src)
    via_ns = recv.split(".")[-1] in ctx.cp_ns
    via_fn = not recv and name in ctx.cp_fns
    if not (via_ns or via_fn) or name not in {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync",
                                              "fork", "execa", "execaSync", "execaCommand", "$"}:
        if not (via_fn and name in ctx.cp_fns and name in {"execa", "execaCommand"}):
            return
    args = call_args(node)
    if not args:
        return
    shell_cmd = name in {"exec", "execSync", "execaCommand"}
    opts = next((a for a in args[1:] if _resolved(ctx, a) is not None and _resolved(ctx, a).type == "object"), None)
    shell_on = opts is not None and _shell_enabled(ctx, _resolved(ctx, opts))
    origin = ctx.taint.taint_at(node, args[0])
    arg_origin = None
    arg_list = None
    if not shell_cmd and len(args) > 1:
        a1 = _resolved(ctx, args[1])
        if a1 is not None and a1.type in {"array", "call_expression", "identifier", "member_expression"}:
            arg_list = a1
            arg_origin = ctx.taint.taint_at(node, args[1]) or (ctx.taint.taint_at(node, a1) if a1 is not args[1] else None)
    # spawn(shell, ['-c', cmd]) / spawn('cmd.exe', ['/C', ..., cmd]): the shell binary runs its argument as a command line
    exe_text = node_text(args[0], ctx.src).strip("'\"` ")
    shell_binary = arg_list is not None and \
        re.match(r"(?i)^\[?\s*['\"](?:-c|/c)['\"]", node_text(arg_list, ctx.src)) is not None and \
        re.search(r"(?i)(?:^|[/\\])(?:sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?)$|^(?:sh|shell|bash)$", exe_text) is not None
    sink = f"process execution ({name})"
    if origin:
        out.append(_f("CMD_INJ", node, "high", source=origin,
                      guard="request data in the command / executable without an allowlist",
                      sink=sink, reason=("Shell metacharacters or a chosen executable let the caller run arbitrary "
                                         "commands on the server. Use execFile/spawn with a fixed binary and an "
                                         "argument array, and allowlist values.")))
    elif arg_origin and (shell_on or shell_binary):
        out.append(_f("CMD_INJ", node, "high", source=arg_origin, guard="argument array passed through a shell (shell: true)",
                      sink=sink, reason="With shell: true the argument array is joined into a shell command line, so request data can inject commands."))
    elif shell_cmd and is_string_building(args[0], ctx.consts, ctx.src):
        parts = dynamic_parts(args[0], ctx.consts, ctx.src)
        out.append(_f("CMD_INJ", node, "low", confidence=0.6, source=", ".join(short(p, 40) for p in parts[:4]),
                      guard="shell command built by string interpolation", sink=sink,
                      reason="Dynamic shell strings are one tainted value away from command injection; prefer execFile with an argument array."))


def rule_code_injection(node, ctx: Ctx, out):
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    target, label = None, None
    if node.type == "call_expression" and not recv and name == "eval" and args:
        target, label = args[0], "eval"
    elif node.type == "new_expression" and name == "Function" and args:
        target, label = args[-1], "new Function"
    elif name in {"setTimeout", "setInterval", "setImmediate"} and not recv and args and \
            unwrap(args[0]) is not None and unwrap(args[0]).type not in FUNCTION_LIKE | {"identifier", "member_expression"}:
        target, label = args[0], name
    elif name in {"runInNewContext", "runInThisContext", "runInContext", "compileFunction"} and \
            (recv.split(".")[-1] in ctx.vm_ns or name in ctx.vm_fns) and args:
        target, label = args[0], f"vm.{name}"
    elif node.type == "new_expression" and name == "Script" and recv.split(".")[-1] in ctx.vm_ns and args:
        target, label = args[0], "new vm.Script"
    elif node.type == "call_expression" and args and recv and recv in ctx.tpl_ns and name in TEMPLATE_METHODS:
        target, label = args[0], f"{recv}.{name} (template source)"
    elif node.type == "call_expression" and args and ("angular" in ctx.code or "$scope" in ctx.code) and (
            (recv.split(".")[-1] in {"$scope", "scope", "$rootScope", "$$scope"} and name in ANGULAR_SINKS) or
            (not recv and name in ANGULAR_FNS)):
        target, label = args[0], f"AngularJS {name} (expression string)"
    if target is None or is_constant(target, ctx.consts, ctx.src):
        return
    origin = ctx.taint.taint_at(node, target)
    if origin:
        out.append(_f("CODE_INJECTION", node, "high", source=origin, guard="request data evaluated as code",
                      sink=f"JavaScript evaluation ({label})",
                      reason="The caller's text runs as code inside the server process: full remote code execution."))
    elif label == "eval":
        out.append(_f("CODE_INJECTION", node, "low", confidence=0.5, source=short(node_text(target, ctx.src), 60),
                      guard="eval of a non-constant string", sink="JavaScript evaluation (eval)",
                      reason="eval of dynamic text becomes code execution as soon as any part is attacker-influenced; use JSON.parse or a lookup table."))


def _is_query_builder(ctx: Ctx, recv: str) -> bool:
    """Receiver of a TypeORM clause call: a chain through createQueryBuilder / `...QueryBuilder`, or a local initialised by one
    (`const qb = repo.createQueryBuilder('v'); qb.andWhere(...)`)."""
    if "QueryBuilder" in recv:
        return True
    root = re.match(r"[A-Za-z_$][\w$]*", recv or "")
    if root is None or b"QueryBuilder" not in ctx.src:
        return False
    if ctx.qb_names is None:
        names: set[str] = set()
        for d in iter_nodes(ctx.root):
            if d.type == "variable_declarator":
                nm, val = d.child_by_field_name("name"), d.child_by_field_name("value")
                if nm is not None and val is not None and nm.type == "identifier" and "QueryBuilder" in node_text(val, ctx.src):
                    names.add(node_text(nm, ctx.src))
        ctx.qb_names = names
    return root.group(0) in ctx.qb_names


def _is_copy_stream(ctx: Ctx, recv: str, name: str) -> bool:
    """`copyTo(sql)` / `copyFrom(sql)` of pg-copy-streams: the argument is the COPY statement that runs on the server."""
    if b"pg-copy-streams" not in ctx.src:
        return False
    ns, fns = module_bindings(ctx.root, ctx.src, PG_COPY_MODULES)
    if not recv:
        return name in fns
    return (recv in ns and name in {"to", "from"}) or "pg-copy-streams" in recv


def rule_sql(node, ctx: Ctx, out):
    if node.type != "call_expression" or is_tagged_template(node):
        return
    recv, name = callee(node, ctx.src)
    qb_clause = name in {"where", "andWhere", "orWhere", "having", "andHaving", "orHaving", "orderBy", "addOrderBy", "groupBy", "addGroupBy"}         and _is_query_builder(ctx, recv)  # TypeORM: repo.createQueryBuilder('u').where(`u.name = '${n}'`), qb.andWhere(...)
    raw_method = name in {"whereRaw", "orWhereRaw", "havingRaw", "orderByRaw", "joinRaw", "selectRaw", "fromRaw", "groupByRaw"} or (
        name in {"raw", "lit"} and recv.split(".")[-1] == "sql")  # drizzle / kysely `sql.raw(text)`, `sql.lit(v)`
    copy_stream = _is_copy_stream(ctx, recv, name)
    fragment = qb_clause or raw_method
    sequelize_literal = name == "literal" and (not recv or recv.split(".")[-1] in {"Sequelize", "sequelize"}) and bool(ctx.orm_ns | ctx.orm_fns)
    if sequelize_literal:
        fragment = True
    if name not in SQL_METHODS and not qb_clause and not sequelize_literal and not raw_method and not copy_stream:
        return
    args = call_args(node)
    if not args:
        return
    expr = unwrap(args[0])
    via = ""
    if expr is not None and expr.type == "object":  # query({ sql: ..., values }) / db.one({ text: ... })
        props = object_props(expr, ctx.src)
        expr = unwrap(props.get("sql") or props.get("text"))
    if expr is not None and expr.type == "identifier":
        val = _local_value(ctx, expr)
        if val is not None:
            via = f" (via '{node_text(expr, ctx.src)}')"
            expr = unwrap(val)
    if expr is not None and expr.type not in {"template_string", "binary_expression"} and (
            qb_clause or sequelize_literal or raw_method):
        origin = ctx.taint.taint_at(node, expr)  # TypeORM / Sequelize fragment taken straight from a request value
        if origin:
            out.append(_f("SQL_INJ", node, "high", source=origin + via, guard="request value used as a raw SQL fragment (identifier / clause)",
                          sink=f"SQL fragment ({name})",
                          reason="Identifiers and clauses cannot be parameterised: check the value against a list of known columns."))
        return
    if expr is not None and expr.type not in {"template_string", "binary_expression"} and (name in SQL_STATEMENT_METHODS or copy_stream):
        # the statement text is built elsewhere (helper, class, steps with +=): follow the data
        origin = ctx.taint.taint_at(node, args[0]) if unwrap(args[0]).type != "object" else \
            ctx.taint.taint_at(node, expr)
        if origin and (SQL_STMT_RE.search(ctx.code) or (ctx.taint.xf is not None and ctx.taint.xf.sqlish(args[0])) or
                       recv.split(".")[0] in _orm_variables(ctx) or
                       (recv.startswith("this.") and recv.split(".")[1] in _orm_variables(ctx))):
            out.append(_f("SQL_INJ", node, "medium", confidence=0.8, source=origin + via,
                          guard="SQL text assembled from request data in several steps instead of placeholders ($1, ?)",
                          sink=f"SQL execution ({name})",
                          reason=("Quotes or keywords in the value change the query (read/modify/delete other rows). Pass "
                                  "values as parameters, or use the driver's tagged template.")))
        return
    if expr is None or expr.type not in {"template_string", "binary_expression"}:
        return
    stmt = name in SQL_STATEMENT_METHODS or copy_stream
    if not fragment and not SQL_KEYWORD_RE.search(literal_text(expr, ctx.src)) and not (
            stmt and PG_STMT_RE.search(literal_text(expr, ctx.src))):
        return  # a raw SQL fragment method (whereRaw, QueryBuilder.where) needs no keyword to be SQL
    parts = [p for p in dynamic_parts(expr, ctx.consts, ctx.src)
             if not re.search(r"(?i)^(?:placeholders?|columns?|cols|fields|setClause|whereClause|sql\w*|\w*Sql)$", p.strip())
             and not re.match(r"^\$\d+$|^\?$", p.strip())]
    if not parts:
        return
    origin = ctx.taint.taint_at(node, expr)
    if not origin and all(_from_literal_allowlist(p.strip(), ctx.code) for p in parts):
        return  # every piece is picked from a constant table of literal SQL words (sort column / direction maps)
    if not origin and not SQL_KEYWORD_RE.search(literal_text(expr, ctx.src)):
        # a keyword-less fragment (`${col} asc`) or a statement without a DML keyword (SET / COPY / DDL / SAVEPOINT: migrations
        # and session setup template their own table prefixes and ids) is only reported when request data reaches it
        return
    if not origin and all(PLACEHOLDER_PART_RE.search(p) for p in parts):
        return  # only placeholder lists like ids.map(() => '?').join(',')
    out.append(_f("SQL_INJ", node, "high" if origin else "low", confidence=1.0 if origin else 0.5,
                  source=(origin or ", ".join(short(p, 40) for p in parts[:5])) + via,
                  guard="SQL text built with ${...} / + instead of placeholders ($1, ?) or a tagged sql`` template",
                  sink=f"SQL execution ({name})",
                  reason=("Quotes or keywords in the value change the query (read/modify/delete other rows). Pass "
                          "values as parameters, or use the driver's tagged template (sql`...`, Prisma $queryRaw`...`).")))


_LIT = r"(?:'[^'\\\n]*'|\"[^\"\\\n]*\")"
_MAP_ENTRIES_RE = re.compile(rf"\[\s*(?:\[\s*{_LIT}\s*,\s*{_LIT}\s*\]\s*,?\s*)+\]")
_OBJ_ENTRIES_RE = re.compile(rf"\{{\s*(?:(?:\w+|{_LIT})\s*:\s*{_LIT}\s*,?\s*)+\}}")


def _from_literal_allowlist(name: str, code: str) -> bool:
    """`const dir = DIRECTIONS.get(key)` / `const col = COLUMNS[key]` where the table is a `const` Map or object literal
    holding only string literals: the value is one of those literals (or undefined), never request text."""
    if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
        return False
    decls = re.findall(rf"\bconst\s+{re.escape(name)}\s*=\s*([A-Za-z_$][\w$]*)\s*(?:\.\s*get\s*\(\s*[\w$.?]+\s*\)|"
                       rf"\[\s*[\w$.?]+\s*\])(?:\s*(?:\?\?|\|\|)\s*{_LIT})?\s*(?:;|\n)", code)
    if len(decls) != 1 or len(re.findall(rf"(?<![\w$.]){re.escape(name)}\s*=(?!=)", code)) != 1:
        return False  # declared once, as a const, from a plain key lookup (no other text joined to it)
    table = decls[0]
    m = re.search(rf"\bconst\s+{re.escape(table)}\s*=\s*(?:new\s+Map\s*\(\s*(\[.*?\])\s*\)|"
                  rf"(?:Object\.freeze\s*\(\s*)?(\{{.*?\}}))", code, re.S)
    if not m:
        return False
    if m.group(1) is not None:
        return bool(_MAP_ENTRIES_RE.fullmatch(m.group(1)))
    return bool(_OBJ_ENTRIES_RE.fullmatch(m.group(2)))


AWS_QUERY_KEYS = {"QueryString", "Statement", "Expression", "sql", "Sql"}


def _built_with(expr, ctx: Ctx):
    """Taint origin when `expr` is a template / concatenation that embeds request data (not a bare passthrough)."""
    expr = unwrap(expr)
    if expr is None or expr.type not in {"template_string", "binary_expression"}:
        return None
    return ctx.taint.taint_at(expr, expr)


def rule_sql_clients(node, ctx: Ctx, out):
    """GraphQL queries and AWS query-language strings (Athena, PartiQL, S3 Select, RDS Data API) built from request data."""
    if node.type == "call_expression" and "graphql" in ctx.code.lower():
        recv, name = callee(node, ctx.src)
        args = call_args(node)
        if not args:
            return
        is_gql = name in {"graphql", "graphqlSync"} or (
            name == "request" and "graphql" in node_text(args[0], ctx.src).lower())
        if not is_gql:
            return
        for a in args:
            a = unwrap(a)
            origin = None
            if a is not None and a.type == "object":
                q = object_props(a, ctx.src).get("query") or object_props(a, ctx.src).get("source")
                origin = _built_with(q, ctx)
            else:
                origin = _built_with(a, ctx)
            if origin:
                out.append(_f("SQL_INJ", node, "medium", source=origin,
                              guard="GraphQL query text built by interpolation instead of query variables",
                              sink=f"GraphQL execution ({name})",
                              reason=("A quote or brace in the value changes the query (extra fields, other objects). Pass "
                                      "values as GraphQL variables.")))
                return
    elif node.type == "pair" and ("aws-sdk" in ctx.code):
        k = node.child_by_field_name("key")
        v = node.child_by_field_name("value")
        if k is None or v is None or node_text(k, ctx.src).strip("'\"`") not in AWS_QUERY_KEYS:
            return
        origin = _built_with(v, ctx)
        if origin:
            out.append(_f("SQL_INJ", node, "medium", source=origin,
                          guard="query text (Athena / PartiQL / S3 Select / RDS Data API) built by interpolation",
                          sink=f"AWS query API ({node_text(k, ctx.src).strip(chr(39) + chr(34))})",
                          reason="Quotes in the value change the query: use parameters / ExecutionParameters instead of string building."))


def rule_nosql(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    if name not in MONGO_METHODS or not recv or not ctx.is_mongo or recv.split(".")[-1] in {"err", "error", "e"}:
        return
    if name in {"update", "count"} and HASH_RECEIVER_RE.search(recv):
        return  # hmac.update(body), crypto.createHash(...).update(...)
    args = call_args(node)
    if not args:
        return
    a0 = unwrap(args[0])
    if a0 is None or a0.type in FUNCTION_LIKE:
        return  # Array.prototype.find(cb)
    scope = ctx.taint.scope_of(node)
    aliases = ctx.taint.request_aliases(scope)
    taint = ctx.taint.tainted(scope) if scope is not None else {}
    if a0.type in {"identifier", "member_expression", "subscript_expression"}:
        origin = ctx.taint.expr_taint(a0, taint, aliases)
        if origin and name != "findById":
            out.append(_f("NOSQL_INJ", node, "high", source=origin, guard="request object used directly as a query filter",
                          sink=f"MongoDB query ({name})",
                          reason=("A body like {\"$ne\": null} or {\"$where\": ...} becomes a query operator: login bypass, "
                                  "data dump. Build the filter from validated scalar fields.")))
        elif not origin and a0.type == "identifier":
            hit = _filter_field_source(ctx, a0, node, taint, aliases)
            if not hit:  # filter object built field by field elsewhere (helper result, parameter): a tainted raw field
                for key, o in ctx.taint.tainted_fields(taint, a0).items():
                    if o.startswith("HTTP request data") and COERCED not in o and not key.startswith("$"):
                        hit = (key, o)
                        break
            if hit:
                key, origin = hit
                out.append(_f("NOSQL_INJ", node, "medium", confidence=0.8, source=origin,
                              guard=f"request value stored in filter field '{key}' without String()/type validation",
                              sink=f"MongoDB query ({name})",
                              reason=("Body/query values can be objects ({\"$gt\": \"\"}), turning an equality check into an "
                                      "operator (auth bypass). Coerce with String(...) or validate with a schema.")))
        return
    if a0.type == "object":
        for key, val in object_props(a0, ctx.src).items():
            v = unwrap(val)
            if key == "$where":
                origin = ctx.taint.expr_taint(v, taint, aliases)
                if origin:
                    out.append(_f("NOSQL_INJ", node, "high", source=origin, guard="request data in $where (server-side JavaScript)",
                                  sink=f"MongoDB query ({name})", reason="$where runs JavaScript on the database server."))
                    return
            if v is not None and v.type in {"member_expression", "subscript_expression", "identifier", "call_expression"}:
                origin = _raw_request_value(ctx, v, taint, aliases, node)
                if origin:
                    out.append(_f("NOSQL_INJ", node, "medium", confidence=0.8, source=origin,
                                  guard=f"request value used as filter field '{key}' without String()/type validation",
                                  sink=f"MongoDB query ({name})",
                                  reason=("Body/query values can be objects ({\"$gt\": \"\"}), turning an equality check into an "
                                          "operator (auth bypass). Coerce with String(...) or validate with a schema.")))
                    return


def _raw_request_value(ctx: Ctx, v, taint, aliases, call) -> str | None:
    """Origin when v is request data itself (req.body.x) or a local holding it, not a value derived from it,
    and the enclosing functions never check its type (`typeof v`)."""
    v = unwrap(v)
    if v is not None and v.type == "call_expression" and ctx.taint._local_callees(v):
        # a same-file helper that hands the request value back unchanged: findOne({ owner: readOwner(req) })
        o = ctx.taint._value(v, taint, aliases, "any")[0]
        return o if o and o.startswith("HTTP request data") and COERCED not in o else None
    if v is None or v.type not in {"member_expression", "subscript_expression", "identifier"}:
        return None
    origin = ctx.taint.expr_taint(v, taint, aliases)
    if not (origin and (ctx.taint.source_of(v, aliases) or (
            v.type in {"identifier", "member_expression"} and origin.startswith("HTTP request data") and COERCED not in origin))):
        return None
    vtxt = re.sub(r"\s+", "", node_text(v, ctx.src)).replace("?.", ".")
    check = re.compile(rf"typeof\(?{re.escape(vtxt)}(?![\w$.\[])")
    scope = enclosing(call, FUNCTION_LIKE)
    while scope is not None:  # a typeof check on the same expression before the call
        before = ctx.src[scope.start_byte:call.start_byte].decode("utf-8", errors="ignore")
        if check.search(re.sub(r"\s+", "", before).replace("?.", ".")):
            return None
        scope = enclosing(scope, FUNCTION_LIKE)
    return origin


def _filter_field_source(ctx: Ctx, ident, call, taint, aliases):
    """(field, origin) when the filter variable `ident` is an object whose fields are request values: built as
    `{ f: req.body.f }` or filled with `q.f = req.body.f` before the call, in this function or an enclosing one."""
    name = node_text(ident, ctx.src)
    scope = enclosing(call, FUNCTION_LIKE)
    while True:
        root = scope if scope is not None else ctx.root
        for d in iter_nodes(root, FUNCTION_LIKE):
            if d.start_byte >= call.start_byte:
                break
            if d.type == "variable_declarator":
                n, val = d.child_by_field_name("name"), unwrap(d.child_by_field_name("value"))
                if n is not None and node_text(n, ctx.src) == name and val is not None and val.type == "object":
                    for key, v in object_props(val, ctx.src).items():
                        o = _raw_request_value(ctx, v, taint, aliases, call)
                        if o:
                            return key, o
            elif d.type == "assignment_expression":
                left, right = d.child_by_field_name("left"), d.child_by_field_name("right")
                if left is not None and left.type in {"member_expression", "subscript_expression"}:
                    obj = left.child_by_field_name("object")
                    if obj is not None and obj.type == "identifier" and node_text(obj, ctx.src) == name:
                        o = _raw_request_value(ctx, right, taint, aliases, call)
                        if o:
                            prop = left.child_by_field_name("property") or left.child_by_field_name("index")
                            return (node_text(prop, ctx.src) if prop is not None else "?"), o
        if scope is None:
            return None
        scope = enclosing(scope, FUNCTION_LIKE)


def _dot_stripped(t, src: bytes) -> bool:
    """The target had its dots stripped. A leading-only strip (`^(../)+`) is not enough without a normalize()."""
    text = node_text(t, src)
    if not DOT_STRIP_RE.search(text):
        return False
    if re.search(r"\.replace(?:All)?\(\s*/\^", text) and "normalize(" not in text:
        return False
    return True


def _promisified_fs_call(node, ctx: Ctx) -> bool:
    """`util.promisify(fs.readFileSync)(p)`: the callee is a promisify call wrapping an fs method."""
    f = node.child_by_field_name("function")
    if f is None or f.type != "call_expression":
        return False
    frecv, fname = callee(f, ctx.src)
    fargs = call_args(f)
    if not fargs or not (PROMISIFY_RE.search(fname) or PROMISIFY_RE.search(frecv.split(".")[-1])):
        return False
    m = re.fullmatch(r"(\w+)\.(\w+)", node_text(fargs[0], ctx.src).strip())
    return bool(m) and m.group(2) in FS_METHODS and (m.group(1) in ctx.fs_ns or m.group(1) in {"fs", "fse", "promises"})


DENO_FS_METHODS = {"readFile", "readTextFile", "readFileSync", "readTextFileSync", "open", "openSync", "writeFile", "writeTextFile",
                   "writeFileSync", "writeTextFileSync", "remove", "removeSync", "readDir", "readDirSync", "stat", "statSync",
                   "mkdir", "mkdirSync", "copyFile", "copyFileSync", "rename", "renameSync", "truncate", "readLink"}


def rule_path(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if not args:
        return
    r = recv.split(".")[-1]
    label = None
    if name in FS_METHODS and (r in ctx.fs_ns or r in {"fs", "fsp", "promises", "fse"} or (not recv and name in ctx.fs_fns)):
        label = f"fs.{name}"
        targets = args[:2] if name in {"rename", "renameSync", "copyFile", "copyFileSync"} else args[:1]
    elif (recv == "Bun" and name in {"file", "write"}) or (recv == "Deno" and name in DENO_FS_METHODS):
        label, targets = f"{recv}.{name}", args[:1]  # runtime file API: the path argument is opened as given
    elif name in {"sendFile", "download", "attachment", "sendfile"} and r in {"res", "response", "reply", "ctx"}:
        opts = next((a for a in args[1:] if unwrap(a) is not None and unwrap(a).type == "object"), None)
        if opts is not None and "root" in object_props(unwrap(opts), ctx.src):
            return  # express rejects ../ outside `root`
        label, targets = f"res.{name}", args[:1]
    elif name in FSX_METHODS and (r in ctx.fs_ns or r in {"fs", "fse"}):
        label, targets = f"fs.{name}", args[:1]
    elif (not recv and (name in ctx.dirlib_ns or name in ctx.dirlib_fns)) or \
            (recv and recv.split(".")[0] in ctx.dirlib_ns):
        label, targets = f"{recv + '.' if recv else ''}{name}", args[:1]  # rimraf.sync(p), mkdirp(p), del(p)
    elif not recv and name == "require" and node.type == "call_expression":
        label, targets = "require()", args[:1]  # loads (and runs) a module from a caller-chosen path
    elif name == "Writer" and not recv and unwrap(args[0]) is not None and unwrap(args[0]).type == "object" and \
            "path" in object_props(unwrap(args[0]), ctx.src):
        label, targets = "fstream.Writer", [object_props(unwrap(args[0]), ctx.src)["path"]]  # entry.pipe(Writer({path: p}))
    elif name in {"pdf", "screenshot"} and (r in {"page", "Page"} or re.search(r"puppeteer|playwright", ctx.code)) and \
            unwrap(args[0]) is not None and unwrap(args[0]).type == "object" and "path" in object_props(unwrap(args[0]), ctx.src):
        label, targets = f"page.{name}", [object_props(unwrap(args[0]), ctx.src)["path"]]
    elif name in FS_METHODS and recv and PROMISIFY_RE.search(recv) and re.search(r"\b(?:fs|fse|fsExtra|gracefulFs)\b", recv):
        label, targets = f"fs.{name}", args[:1]  # require("pify")(fs).readFileSync(p) / promisifyAll(fs).readFileSync(p)
    elif name == "mv" and re.search(r"\bfiles?\b", recv):
        label, targets = "upload.mv", args[:1]  # req.files.upload.mv(destination)
    elif name in {"pipeStdout", "pipeStderr", "pipeAll"} and ctx.xlib_ns | ctx.xlib_fns:
        label, targets = f"execa.{name}", args[:1]  # subprocess.pipeStdout(file): writes the output to the file
    elif _promisified_fs_call(node, ctx):
        label, targets = "promisified fs call", args[:1]  # util.promisify(fs.readFileSync)(p)
    elif ctx.pathlib_ns and ((not recv and name in ctx.pathlib_ns) or (recv in ctx.pathlib_ns and name in {"sync", "resolveConfig", "getFileInfo"})):
        label, targets = f"{recv + '.' if recv else ''}{name}", args[:1]  # open(file), resolve.sync(id), prettier.resolveConfig(p)
    elif (name in ctx.xlib_fns or name in ctx.xlib_ns or recv in ctx.xlib_ns or name == "$") and any(
            unwrap(a) is not None and unwrap(a).type == "object" and {"inputFile"} & set(object_props(unwrap(a), ctx.src))
            for a in args):
        o = next(unwrap(a) for a in args if unwrap(a) is not None and unwrap(a).type == "object" and "inputFile" in object_props(unwrap(a), ctx.src))
        label, targets = f"{name} (inputFile option)", [object_props(o, ctx.src)["inputFile"]]
    elif name in CP_EXEC_NAMES and (r in ctx.cp_ns or (not recv and name in ctx.cp_fns)):
        cwd = next((object_props(unwrap(a), ctx.src).get("cwd") for a in args[1:]
                    if unwrap(a) is not None and unwrap(a).type == "object" and "cwd" in object_props(unwrap(a), ctx.src)), None)
        if cwd is None:
            return
        label, targets = f"{name} (cwd option)", [cwd]  # execSync("x", { cwd: p }): runs inside a caller-chosen directory
    else:
        return
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    body = node_text(scope, ctx.src)
    before = ctx.src[scope.start_byte:node.start_byte].decode("utf-8", errors="ignore")
    guarded = ctx.taint.guarded_names(scope, PATH_GUARDS, at=node)
    # p = p.replace(/\.\./g, ''): the dots are stripped before the path is used
    guarded |= {m.group(1) for m in re.finditer(rf"(?<![\w$.])([A-Za-z_$][\w$]*)\s*=\s*\1{DOT_STRIP_RE.pattern}", body)}
    taint = ctx.taint.tainted_excluding(scope, "any", guarded)
    aliases = ctx.taint.request_aliases(scope)
    for t in targets:
        if _dot_stripped(t, ctx.src):
            continue
        with ctx.taint.checked_paths_blocked(scope, node):
            origin = ctx.taint.expr_taint(t, taint, aliases)
        if origin:
            if origin.startswith("archive entr"):
                # One extraction loop / callback over archive entries is one issue: report its first filesystem
                # sink and name the later ones in that finding.
                first = ctx.archive_flows.get((scope.id, origin))
                if first is not None:
                    first["reason"] += f" Also written at line {line_of(node)} ({label})."
                    return
            out.append(_f("PATH_TRAVERSAL", node, "low" if "(cwd option)" in label else "high", source=origin,
                          guard="no path.basename / resolve+startsWith(base) / allowlist check",
                          sink=f"filesystem access ({label})",
                          reason=("'../' or an absolute path lets the caller read or overwrite files outside the intended "
                                  "folder (source code, .env, keys).")))
            if origin.startswith("archive entr"):
                ctx.archive_flows[(scope.id, origin)] = out[-1]
            return


def rule_ssrf(node, ctx: Ctx, out):
    if node.type not in {"call_expression", "new_expression"}:
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if not args:
        return
    r = recv.split(".")[-1]
    url = None
    if node.type == "new_expression":
        if name in {"WebSocket", "ws", "EventSource"} and re.search(r"websocket|['\"]ws['\"]|eventsource|WebSocket", ctx.code):
            url = args[0]  # new WebSocket(url): outbound connection to a caller-chosen host
    elif not recv and (name in HTTP_CLIENT_FNS or name in ctx.http_ns or name in ctx.http_fns):
        url = args[0]
    elif name in HTTP_CLIENT_METHODS and (r in HTTP_CLIENT_RECEIVERS or r in ctx.http_ns):
        url = args[0]
    elif name in {"create", "extend"} and (r in {"axios", "ky", "got"} or r in ctx.http_ns) and unwrap(args[0]) is not None and unwrap(args[0]).type == "object":
        base = object_props(unwrap(args[0]), ctx.src)  # a client factory fixes the origin every later request goes to
        url = base.get("baseURL") or base.get("prefixUrl") or base.get("prefix_url") or base.get("baseUrl")
        if url is None:
            return
    elif name == "fromURL" and r == "JSDOM":
        url = args[0]
    elif (name == "goto" and r in {"page", "Page"}) or (name == "navigate" and r == "Page"):
        url = args[0]  # puppeteer page.goto(url), chrome-remote-interface client.Page.navigate({ url })
    if url is None:
        return
    u = unwrap(url)
    if u is not None and u.type == "identifier":  # options = {}; options.url = x; request(options)
        field = _object_field(ctx, u, node, {"url", "uri", "baseURL"})
        if field is not None:
            url = field
    elif u is not None and u.type == "object":
        url = object_props(u, ctx.src).get("url") or object_props(u, ctx.src).get("baseURL")
        if url is None:
            return
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    guarded = ctx.taint.guarded_names(scope, URL_GUARDS, at=node)
    lead = ctx.taint.tainted_excluding(scope, "leading", guarded)
    with ctx.taint.checked_paths_blocked(scope, node):
        origin = ctx.taint.leading_taint(url, lead, ctx.taint.request_aliases(scope))
    if not origin and u is not None and u.type in {"identifier", "member_expression"} and             node_text(u, ctx.src) not in ctx.taint.request_aliases(scope):
        # options object built in steps or by a helper: its url / uri / baseURL field carries the taint
        origin = ctx.taint.field_taint(lead, u, ("url", "uri", "baseURL"))
    if origin:
        out.append(_f("SSRF", node, "high", source=origin, guard="request data controls the URL scheme/host; no host allowlist",
                      sink=f"server-side HTTP request ({(r + '.') if r else ''}{name})",
                      reason=("The server fetches a URL chosen by the caller: internal services, cloud metadata "
                              "(169.254.169.254) and localhost admin ports become reachable. Fix the base URL and "
                              "allowlist hosts.")))


def _object_field(ctx: Ctx, ident, call, fields: set[str]):
    """Value stored in a field of the local object `ident` before `call`: `{ url: x }` initializer or `o.url = x`
    (last write wins), searched in this function and the enclosing ones. None when ident is not such an object."""
    name = node_text(ident, ctx.src)
    scope = enclosing(call, FUNCTION_LIKE)
    while True:
        best, is_obj = None, False
        for d in iter_nodes(scope if scope is not None else ctx.root, FUNCTION_LIKE):
            if d.start_byte >= call.start_byte:
                break
            if d.type == "variable_declarator":
                n, val = d.child_by_field_name("name"), unwrap(d.child_by_field_name("value"))
                if n is not None and node_text(n, ctx.src) == name:
                    is_obj = val is not None and val.type == "object"
                    best = None
                    if is_obj:
                        props = object_props(val, ctx.src)
                        best = next((props[f] for f in fields if f in props), None)
            elif d.type == "assignment_expression":
                left = d.child_by_field_name("left")
                if left is not None and left.type == "member_expression":
                    obj, prop = left.child_by_field_name("object"), left.child_by_field_name("property")
                    if obj is not None and node_text(obj, ctx.src) == name and prop is not None and \
                            node_text(prop, ctx.src) in fields:
                        best = d.child_by_field_name("right")
        if is_obj or best is not None:
            return best
        if scope is None:
            return None
        scope = enclosing(scope, FUNCTION_LIKE)


def rule_redirect(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    r = recv.split(".")[-1]
    args = call_args(node)
    if not args:
        return
    target = None
    if name == "redirect" and r in {"res", "response", "reply", "ctx", "NextResponse", "Response"}:
        if r in {"res", "response", "reply"}:
            # express res.redirect(status?, url), restify res.redirect(status?, url, next), koa/hapi variants: the URL is the argument
            # that is neither a status code nor the continuation callback
            cands = [a for a in args if unwrap(a) is not None and unwrap(a).type != "number"
                     and not (unwrap(a).type == "identifier" and node_text(unwrap(a), ctx.src) in {"next", "cb", "done", "callback"})]
            target = cands[-1] if cands else args[-1]
        else:
            target = args[0]
    elif name == "redirect" and not recv:
        target = args[0]  # next/navigation redirect(), remix redirect()
    elif name in {"assign", "replace"} and r == "location":
        target = args[0]  # location.assign(x), window.location.replace(x), win.location.assign(x)
    elif name in {"setHeader", "header", "set", "append", "writeHead"} and len(args) >= 2 and re.split(r"[.(]", recv)[0] in {"res", "response", "reply", "ctx"}             and unwrap(args[0]) is not None and unwrap(args[0]).type == "string" and node_text(unwrap(args[0]), ctx.src).strip("'\"`").lower() == "location":
        target = args[1]  # res.setHeader('Location', x) / res.status(302).set('Location', x)
    if target is None:
        return
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    guarded = ctx.taint.guarded_names(scope, URL_GUARDS, at=node)
    lead = ctx.taint.tainted_excluding(scope, "leading", guarded)
    with ctx.taint.checked_paths_blocked(scope, node):
        origin = ctx.taint.leading_taint(target, lead, ctx.taint.request_aliases(scope))
    if origin:
        out.append(_f("OPEN_REDIRECT", node, "medium", source=origin, guard="redirect target not restricted to relative paths / allowlist",
                      sink="HTTP redirect (Location)",
                      reason="Links on your domain can bounce users to phishing sites or leak OAuth codes. Allow only relative paths or listed hosts."))


def _redirect_decorated(fn, ctx: Ctx) -> bool:
    """NestJS handler method decorated with @Redirect(...): the framework redirects to the `url` of the returned object."""
    if fn is None or fn.type != "method_definition":
        return False
    decos = [c for c in fn.children if c.type == "decorator"]
    prev = fn.prev_sibling  # class members: the decorators are the siblings right before the method_definition
    while prev is not None and prev.type in {"decorator", "comment"}:
        if prev.type == "decorator":
            decos.append(prev)
        prev = prev.prev_sibling
    if any(re.match(r"@\s*Redirect(?![A-Za-z0-9_])", node_text(d, ctx.src)) for d in decos):
        return True
    return False


def rule_redirect_return(node, ctx: Ctx, out):
    """`return { url: x }` from a NestJS @Redirect() handler: the returned url becomes the Location header."""
    if node.type != "return_statement" or not node.named_children:
        return
    fn = enclosing(node, FUNCTION_LIKE)
    if not _redirect_decorated(fn, ctx):
        return
    a = unwrap(node.named_children[0])
    if a is None or a.type != "object":
        return
    target = object_props(a, ctx.src).get("url")
    if target is None:
        return
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    guarded = ctx.taint.guarded_names(scope, URL_GUARDS, at=node)
    lead = ctx.taint.tainted_excluding(scope, "leading", guarded)
    origin = ctx.taint.leading_taint(target, lead, ctx.taint.request_aliases(scope))
    if origin:
        out.append(_f("OPEN_REDIRECT", node, "medium", source=origin, guard="redirect target not restricted to relative paths / allowlist",
                      sink="HTTP redirect (@Redirect handler returns { url })",
                      reason="Links on your domain can bounce users to phishing sites or leak OAuth codes. Allow only relative paths or listed hosts."))


NON_HTML_TYPE_RE = re.compile(r"(?i)\.(?:type|contentType)\(\s*['\"`](?:text/plain|application/(?!xhtml)[\w.+-]+|text/(?:css|csv|xml)|image/)")
NON_HTML_HEADER_RE = re.compile(r"(?i)(?:setHeader|header|set|writeHead)\([^)]*content-type['\"`]\s*[,:]\s*['\"`](?:text/plain|"
                                r"application/(?!xhtml)[\w.+-]+|text/(?:css|csv|xml))")


def _sets_non_html_type(call, ctx: Ctx) -> bool:
    """res.setHeader / header / set / writeHead with a Content-Type that is not text/html (a computed value counts:
    we cannot tell, and a response that picks its own type is not the plain `res.send(string)` case)."""
    recv, name = callee(call, ctx.src)
    if name not in {"setHeader", "header", "set", "writeHead", "append", "type", "contentType"}:
        return False
    text = node_text(call, ctx.src)
    if name in {"type", "contentType"}:
        return NON_HTML_TYPE_RE.search("." + text) is not None
    return re.search(r"(?i)content-type", text) is not None and not re.search(r"(?i)text/html|xhtml", text)


def _non_html_header_before(send, ctx: Ctx) -> bool:
    """A non-HTML Content-Type is set before `send` in a block that also contains `send` (not in a sibling branch)."""
    fn = enclosing(send, FUNCTION_LIKE)
    sf = send.child_by_field_name("function")
    sobj = sf.child_by_field_name("object") if sf is not None and sf.type == "member_expression" else None
    chain_end = sobj.end_byte if sobj is not None else send.start_byte  # res.set(...).send(x): the header call is in the chain
    while fn is not None:
        for c in iter_nodes(fn, FUNCTION_LIKE):
            if c.type != "call_expression" or not _sets_non_html_type(c, ctx):
                continue
            if not (c.end_byte <= send.start_byte or (c.start_byte >= send.start_byte and c.end_byte <= chain_end)):
                continue
            blk = c.parent
            while blk is not None and blk.type not in {"statement_block", "program"} and blk is not fn:
                blk = blk.parent
            if blk is None or (blk.start_byte <= send.start_byte and send.end_byte <= blk.end_byte):
                return True
        fn = enclosing(fn, FUNCTION_LIKE)
    return False


def rule_xss_response(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    r = recv.split(".")[-1]
    if name not in {"send", "write", "end"} or not re.match(r"^(?:res|response|reply)$", r or recv):
        if not (name in {"send", "write", "end"} and re.search(r"\b(?:res|response)\.(?:status|type|contentType|set|header|setHeader|append|cookie|vary)\(", recv)):
            return
    args = call_args(node)
    if not args:
        return
    if NON_HTML_TYPE_RE.search(recv):
        return  # res.status(200).type('text/plain').send(...): the browser does not render it as markup
    if _non_html_header_before(node, ctx):
        return  # the handler sets a non-HTML Content-Type before sending, on the path that reaches this send
    a = unwrap(args[0])
    if a is None or a.type in {"object", "array"} or (a.type == "call_expression" and callee(a, ctx.src)[1] in {"stringify"}):
        return
    origin = ctx.taint.taint_at(node, a)
    if not origin:
        return
    html_like = "<" in literal_text(a, ctx.src) or (ctx.taint.xf is not None and ctx.taint.xf.htmlish(a)) or a.type in {"identifier", "member_expression", "subscript_expression"} or         (a.type == "call_expression" and callee(a, ctx.src)[1] in {"format", "sprintf", "printf"} and "<" in node_text(a, ctx.src))
    text_like = a.type in {"binary_expression", "template_string"}
    if html_like or text_like:
        out.append(_f("XSS_RAW_HTML", node, "high" if html_like else "low", confidence=1.0 if html_like else 0.6,
                      source=origin, guard="request data written to an HTML response without escaping",
                      sink=f"HTTP response ({r or 'res'}.{name})",
                      reason=("res.send(string) is served as text/html: <script> in the value runs in the victim's browser. "
                              "Escape it, render with a template engine, or send JSON.")))


def _returns_response(fn, ctx: Ctx) -> bool:
    """The value a function returns is the HTTP response body: h3 / Nitro event handlers and hapi route handlers."""
    par = fn.parent
    if par is not None and par.type == "arguments" and par.parent is not None and par.parent.type == "call_expression":
        return callee(par.parent, ctx.src)[1] in H3_WRAPPERS
    if par is not None and par.type == "pair" and node_text(par.child_by_field_name("key"), ctx.src).strip("'\"") == "handler":
        route = par.parent.parent if par.parent is not None else None
        return route is not None and route.type == "arguments" and re.search(r"(?i)route", node_text(route.parent.child_by_field_name("function"), ctx.src) or "") is not None
    return False


def rule_xss_return(node, ctx: Ctx, out):
    """`return page` from a handler whose return value is sent as the response (a string is served as text/html)."""
    if node.type != "return_statement" or not node.named_children:
        return
    fn = enclosing(node, FUNCTION_LIKE)
    if fn is None or not _returns_response(fn, ctx):
        return
    a = unwrap(node.named_children[0])
    if a is None or a.type in {"object", "array", "await_expression"} or (a.type == "call_expression" and callee(a, ctx.src)[1] in {"stringify", "json", "send"}):
        if not (a is not None and a.type == "await_expression"):
            return
    body_text = node_text(fn, ctx.src)
    if re.search(r"(?i)content-type['\"`]?\s*[,:]\s*['\"`](?!text/html)", body_text) and not re.search(r"(?i)text/html", body_text):
        return  # a non-HTML Content-Type is set
    html = any(n.type in {"string", "template_string", "string_fragment"} and re.search(r"<[A-Za-z!/]", node_text(n, ctx.src)) for n in iter_nodes(fn))
    if not html:
        return
    origin = ctx.taint.taint_at(node, a)
    if origin:
        out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard="request data returned in an HTML response body without escaping",
                      sink="HTTP response (handler return value)",
                      reason="A string returned from the handler is served as text/html: <script> in the value runs in the victim's browser. Escape it or return JSON."))


DOM_URL_PROPS = {"href", "src", "action", "formAction", "formaction"}
ANGULAR_BYPASS = {"bypassSecurityTrustHtml", "bypassSecurityTrustScript", "bypassSecurityTrustStyle",
                  "bypassSecurityTrustUrl", "bypassSecurityTrustResourceUrl"}


RESPONSE_CTORS = {"Response", "NextResponse"}
HTML_CT_RE = re.compile(r"""(?i)['"]?content-type['"]?\s*:\s*['"]text/html""")


def rule_xss_extra(node, ctx: Ctx, out):
    """new Response(x, {headers: {'Content-Type': 'text/html'}}), new JSDOM(x, {runScripts: 'dangerously'}),
    {dangerouslySetInnerHTML: {__html: x}} passed as props outside JSX."""
    value, label = None, None
    if node.type == "new_expression":
        ctor = node.child_by_field_name("constructor")
        cname = node_text(ctor, ctx.src).split(".")[-1] if ctor is not None else ""
        args = call_args(node)
        if cname in RESPONSE_CTORS and len(args) >= 2 and HTML_CT_RE.search(node_text(args[1], ctx.src)):
            value, label = args[0], f"new {cname}(.., text/html)"
        elif cname == "JSDOM" and len(args) >= 2 and re.search(r"runScripts\s*:\s*['\"]dangerously", node_text(args[1], ctx.src)):
            value, label = args[0], "new JSDOM(.., runScripts: dangerously)"
    elif node.type == "pair" and node_text(node.child_by_field_name("key"), ctx.src).strip("'\"") == "dangerouslySetInnerHTML" \
            and not (node.parent is not None and node.parent.parent is not None and node.parent.parent.type.startswith("jsx")):
        inner = node.child_by_field_name("value")
        for n in iter_nodes(inner) if inner is not None else ():
            if n.type == "pair" and node_text(n.child_by_field_name("key"), ctx.src).strip("'\"") == "__html":
                value, label = n.child_by_field_name("value"), "dangerouslySetInnerHTML (props object)"
                break
    if value is None:
        return
    origin = ctx.taint.taint_at(node, value)
    if origin and not _sanitized_call(value, ctx):
        out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard=f"{label}: the value is rendered as HTML",
                      sink=f"HTML ({label})", reason="URL / request data rendered as markup runs attacker scripts."))


URL_ATTR_NAMES = {"href", "src", "action", "formaction", "xlink:href"}


def _dom_url_sink(node, recv, name, args, ctx: Ctx, out) -> bool:
    """Client-side URL sinks fed with leading URL data: setAttribute('href', x), $(..).attr('src', x), $('<a>', {href: x}),
    importScripts(x), new Worker(x), history.push(x). True when the call is one of these shapes (reported or not)."""
    target, label, sev = None, None, "medium"
    attr_key = lambda a: node_text(a, ctx.src).strip("'\"`").lower()  # noqa: E731
    if node.type == "new_expression":
        if name in {"Worker", "SharedWorker"} and args:
            target, label = args[0], f"new {name}()"
        else:
            return False
    elif name == "importScripts" and (not recv or recv in {"self", "window", "globalThis"}) and args:
        target, label = args[0], "importScripts"
    elif name == "navigate" and recv == "navigation" and args:
        target, label = args[0], "navigation.navigate()"
    elif name in {"push", "replace"} and args and recv.split(".")[-1] in {"history", "myHistory", "router", "browserHistory"}:
        target, label, sev = args[0], f"{recv}.{name}()", "low"
    elif name == "setAttribute" and len(args) >= 2 and attr_key(args[0]) in URL_ATTR_NAMES:
        target, label = args[1], f"setAttribute({attr_key(args[0])})"
    elif name == "setAttributeNS" and len(args) >= 3 and attr_key(args[1]) in URL_ATTR_NAMES:
        target, label = args[2], f"setAttributeNS({attr_key(args[1])})"
    elif name == "attr" and recv and JQ_RECV_RE.match(recv) and args:
        a0 = unwrap(args[0])
        if len(args) >= 2 and attr_key(args[0]) in URL_ATTR_NAMES:
            target, label = args[1], f".attr({attr_key(args[0])})"
        elif a0 is not None and a0.type == "object":
            props = object_props(a0, ctx.src)
            key = next((k for k in props if k.lower() in URL_ATTR_NAMES), None)
            if key:
                target, label = props[key], f".attr({{{key}}})"
    elif name in {"$", "jQuery"} and not recv and len(args) >= 2 and unwrap(args[1]) is not None and unwrap(args[1]).type == "object":
        props = object_props(unwrap(args[1]), ctx.src)  # $("<a>", { href: x })
        key = next((k for k in props if k.lower() in URL_ATTR_NAMES), None)
        if key:
            target, label = props[key], f"$(el, {{{key}}})"
    if target is None:
        return False
    origin = ctx.taint.taint_at(node, target, "leading")
    if origin and "user-controlled URL data" in origin:
        out.append(_f("OPEN_REDIRECT", node, sev, confidence=1.0 if sev == "medium" else 0.5, source=origin,
                      guard=f"{label} receives a URL taken from the page address", sink=f"client-side URL sink ({label})",
                      reason="javascript: URLs or external hosts in the value give XSS or phishing navigation."))
        if label.startswith(("setAttribute", ".attr", "$(")):
            out.append(_f("XSS_RAW_HTML", node, "low", confidence=0.5, source=origin,
                          guard=f"{label} accepts a javascript: URL", sink=f"DOM URL attribute ({label})",
                          reason="A javascript: URL taken from the page address runs script when the element is activated."))
    return True


def rule_dom_xss(node, ctx: Ctx, out):
    """innerHTML / outerHTML / insertAdjacentHTML / document.write / dangerouslySetInnerHTML."""
    value, label = None, None
    if node.type == "new_expression":
        recv, name = callee(node, ctx.src)
        nargs = call_args(node)
        if name == "SafeString" and nargs and not is_constant(nargs[0], ctx.consts, ctx.src):
            origin = ctx.taint.taint_at(node, nargs[0])
            if origin:
                out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard="Handlebars SafeString marks the value as trusted markup",
                              sink="DOM (Handlebars.SafeString)", reason="The value skips template escaping and is written as markup."))
            return
        _dom_url_sink(node, recv, name, nargs, ctx, out)
        return
    if node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        if left is not None and left.type == "member_expression":
            prop = node_text(left.child_by_field_name("property"), ctx.src)
            if prop in {"innerHTML", "outerHTML"}:
                value, label = node.child_by_field_name("right"), prop
            elif prop in {"href", "location"} and re.search(r"location$|^location", node_text(left, ctx.src)):
                tgt = node.child_by_field_name("right")
                origin = ctx.taint.taint_at(node, tgt, "leading")
                if origin and "pasted / dropped" not in origin:
                    out.append(_f("OPEN_REDIRECT", node, "medium", source=origin, guard="location set from URL data",
                                  sink="client-side navigation", reason="javascript: URLs or external hosts in the value give XSS or phishing redirects."))
                return
            elif prop in DOM_URL_PROPS:  # link.href / iframe.src / form.action = URL data
                tgt = node.child_by_field_name("right")
                origin = ctx.taint.taint_at(node, tgt, "leading")
                if origin and "user-controlled URL data" in origin:
                    out.append(_f("OPEN_REDIRECT", node, "medium", source=origin, guard=f"element {prop} set from URL data",
                                  sink=f"DOM URL attribute ({prop})",
                                  reason="javascript: URLs or external hosts in the value give XSS or phishing navigation when the element is used."))
                return
    elif node.type == "call_expression":
        recv, name = callee(node, ctx.src)
        args = call_args(node)
        if name == "insertAdjacentHTML" and len(args) >= 2:
            value, label = args[1], name
        elif name in {"write", "writeln"} and recv == "document" and args:
            value, label = args[0], "document.write"
        elif name in ANGULAR_BYPASS and args:
            value, label = args[0], name  # Angular DomSanitizer.bypassSecurityTrust*
        elif name == "parseFromString" and len(args) > 1 and re.search(r"html", node_text(args[1], ctx.src)) and "xmldom" not in ctx.code:
            value, label = args[0], "parseFromString"  # new DOMParser().parseFromString(x, ...): markup / XML parsed from the value
        elif name == "jGrowl" and recv in {"$", "jQuery"} and args:
            value, label = args[0], "$.jGrowl"  # jGrowl renders its message as HTML
        elif name in {"setInnerHTMLUnsafe", "setOuterHTMLUnsafe"} and len(args) >= 2:
            value, label = args[1], f"WinJS {name}"
        elif args and (name in {"createContextualFragment", "trustAsHtml", "trustAsCss", "trustAsJs",
                                "trustAsResourceUrl"} or (name == "trustAs" and len(args) >= 2)):
            value, label = args[-1], name  # range.createContextualFragment(x) / AngularJS $sce.trustAs*(x)
            origin = ctx.taint.taint_at(node, value)
            if origin:
                out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard=f"{name} treats the value as trusted markup",
                              sink=f"DOM ({name})", reason="URL / request data parsed or trusted as markup runs attacker scripts."))
            return
        elif _dom_url_sink(node, recv, name, args, ctx, out):
            return
        elif name in {"createElement", "createFactory"} or node.type == "new_expression":
            pass
        elif args and (name == "html" or (name in JQ_INSERT_METHODS and JQ_RECV_RE.match(recv or ""))):
            # jQuery / d3 .html(x), $(..).append(x) ...: markup parsed from the value. Reported only when URL /
            # request / pasted data reaches it (a plain variable there is usually app-built markup).
            value, label = args[0], f".{name}()"
            if value.type in {"arrow_function", "function_expression"}:
                body = value.child_by_field_name("body")
                value = body if body is not None and body.type != "statement_block" else value
            origin = ctx.taint.taint_at(node, value)
            if origin and not _sanitized_call(value, ctx):
                out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard=f"{label} parses the value as HTML",
                              sink=f"DOM ({label})", reason="URL / request / pasted data parsed as markup runs attacker scripts."))
            return
        elif name in {"$", "jQuery"} and not recv and args:
            # $(x) builds elements when x starts with '<': tainted leading text or a markup literal + tainted part
            value = args[0]
            first = value
            while first is not None and first.type == "binary_expression":
                first = first.child_by_field_name("left")
            markup = first is not None and first.type == "string" and node_text(first, ctx.src).strip("'\"`").lstrip().startswith("<")
            origin = ctx.taint.taint_at(node, value, "leading") or (markup and ctx.taint.taint_at(node, value))
            if origin and "(location object)" in origin:
                return  # $(location) wraps the object, it does not parse it
            if origin and not _sanitized_call(value, ctx):
                out.append(_f("XSS_RAW_HTML", node, "high", source=origin, guard="$(...) parses a string starting with '<' as HTML",
                              sink="DOM (jQuery $(html))", reason="URL / request data passed to $() creates attacker-controlled elements and runs their scripts."))
            return
    elif node.type == "jsx_attribute":
        if node_text(node, ctx.src).startswith("dangerouslySetInnerHTML"):
            m = re.search(r"__html\s*:\s*", node_text(node, ctx.src))
            if m:
                for n in iter_nodes(node):
                    if n.type == "pair" and node_text(n.child_by_field_name("key"), ctx.src) == "__html":
                        value, label = n.child_by_field_name("value"), "dangerouslySetInnerHTML"
                        break
    if value is None or is_constant(value, ctx.consts, ctx.src):
        return
    v = unwrap(value)
    if v is not None and v.type == "call_expression":
        _, vname = callee(v, ctx.src)
        if re.match(r"(?i)sanitiz|purify|escape|encode|marked\.parseInline$", vname or "") or \
                re.search(r"(?i)DOMPurify|sanitize|xss\(|escape", node_text(v, ctx.src)[:60]):
            return
    origin = ctx.taint.taint_at(node, value)
    if not origin and NUMERIC_VALUE_RE.match(node_text(value, ctx.src).strip()):
        return  # a count / length / index written into the DOM cannot carry markup
    if label in ANGULAR_BYPASS:
        # Severity follows the innerHTML convention: high when URL / route / request data reaches the call, low
        # (review) for any other non-literal value. Literals and literal-only constants returned above.
        out.append(_f("XSS_RAW_HTML", node, "high" if origin else "low", confidence=1.0 if origin else 0.5,
                      source=origin or f"value '{short(node_text(value, ctx.src), 50)}'",
                      guard=f"{label} turns off Angular's built-in sanitizer for this value",
                      sink=f"Angular DomSanitizer ({label})",
                      reason=("Route / URL / request data is trusted as markup, script or URL: the attacker's payload runs "
                              "in the victim's browser. Drop the bypass (bind text) or sanitize with DOMPurify first."
                              if origin else
                              "The value is trusted without sanitizing. If it can ever hold user input (API data, route "
                              "parameters, stored content) this is XSS; sanitize with DOMPurify or avoid the bypass.")))
        return
    if label == "parseFromString":
        # A DOMParser document is inert (no script runs while parsing); rich-text editors ingest pasted HTML this
        # way. Reported for review only: the risk starts when the parsed markup reaches a real HTML sink.
        out.append(_f("XSS_RAW_HTML", node, "low", confidence=0.5,
                      source=origin or f"value '{short(node_text(value, ctx.src), 50)}'",
                      guard="parseFromString builds an inert document from the value",
                      sink="DOM (parseFromString)",
                      reason=("The parsed document does not run scripts. It becomes XSS only if its markup is later written "
                              "to innerHTML / outerHTML / document.write; sanitize it (DOMPurify) before that.")))
        return
    out.append(_f("XSS_RAW_HTML", node, "high" if origin else "low", confidence=1.0 if origin else 0.5,
                  source=origin or f"value '{short(node_text(value, ctx.src), 50)}'",
                  guard=f"{label} bypasses HTML escaping", sink=f"DOM ({label})",
                  reason=("URL/request data rendered as markup runs attacker scripts." if origin else
                          "Raw HTML from props/state/API data is stored XSS if it ever contains user input; sanitize it (DOMPurify) or render text.")))


JQ_INSERT_METHODS = {"append", "prepend", "after", "before", "replaceWith", "wrap", "wrapAll", "wrapInner"}
JQ_RECV_RE = re.compile(r"^(?:\$|jQuery)\s*\(|^\$\w*$|^\w*\$$")


def _sanitized_call(value, ctx: Ctx) -> bool:
    v = unwrap(value)
    if v is None or v.type != "call_expression":
        return False
    _, vname = callee(v, ctx.src)
    return bool(re.match(r"(?i)sanitiz|purify|escape|encode", vname or "")) or (vname == "text" and bool(call_args(v))) or \
        bool(re.search(r"(?i)DOMPurify|sanitize|xss\(|escape", node_text(v, ctx.src)[:60]))


NUMERIC_VALUE_RE = re.compile(r"^(?:Number|parseInt|parseFloat)\([^()]*\)$|"
                              r"^[\w.?]*(?:\.length|[Cc]ount|[Ll]ineCount|[Ii]ndex)(?:\([^()]*\))?$|"
                              r"^[\w.]*(?:[Cc]ount|[Ll]ength)\w*\((?:[^()]|\([^()]*\))*\)$")


def rule_proto_pollution(node, ctx: Ctx, out):
    if node.type == "call_expression":
        recv, name = callee(node, ctx.src)
        r = recv.split(".")[-1]
        # a bare call counts only for merge-like names: `{ omit, isString } = require('lodash')` are not sinks
        if name not in MERGE_FNS:
            return
        if recv and r not in ctx.lodash_ns | {"_", "lodash", "$", "jQuery", "deepmerge", "Hoek", "hoek"}:
            return
        if name == "extend" and "true" not in node_text(node.child_by_field_name("arguments"), ctx.src)[:8]:
            return  # $.extend without deep flag
        cargs = call_args(node)
        if name in {"set", "setWith"}:
            cargs = cargs[1:2]  # _.set(obj, path, value): only a request-controlled PATH reaches __proto__
        for a in cargs:
            origin = ctx.taint.taint_at(node, a)
            if origin:
                out.append(_f("PROTOTYPE_POLLUTION", node, "medium", source=origin,
                              guard="deep merge / set with request data (no __proto__/constructor filtering)",
                              sink=f"object graph ({(r + '.') if r else ''}{name})",
                              reason=("A body containing __proto__ or constructor.prototype modifies Object.prototype for the "
                                      "whole process: auth checks, templating and child_process options can be subverted.")))
                return
    elif node.type == "assignment_expression":
        left = node.child_by_field_name("left")
        if left is not None and left.type == "member_expression":
            _proto_single_key(node, left, ctx, out)
            return
        if left is None or left.type != "subscript_expression":
            return
        inner = left.child_by_field_name("object")
        if inner is not None and inner.type == "identifier":
            _proto_recursive_merge(node, left, inner, ctx, out)
            return
        if inner is None or inner.type != "subscript_expression":
            return
        k1, k2 = inner.child_by_field_name("index"), left.child_by_field_name("index")
        o1 = ctx.taint.taint_at(node, k1) if k1 is not None else None
        o2 = ctx.taint.taint_at(node, k2) if k2 is not None else None
        if o1 and o2:
            out.append(_f("PROTOTYPE_POLLUTION", node, "medium", source=o1,
                          guard="nested obj[key1][key2] = value with request-controlled keys",
                          sink="object graph (dynamic property write)",
                          reason="key1='__proto__' makes the write land on Object.prototype. Reject __proto__/constructor/prototype keys or use Map."))


PROTO_SINGLE_GUARDS = [re.compile(p) for p in (r"hasOwn", r"__proto__", r"\bconstructor\b", r"\.includes\(", r"\.has\(",
                                                 r"\.startsWith\(", r"Object\.keys\(")]


def _proto_single_key(node, left, ctx: Ctx, out):
    """`obj[key].prop = value` with a request-controlled key: key='__proto__' writes to Object.prototype. Low: in-memory
    stores (`users[id].name = ...`) look the same."""
    inner = left.child_by_field_name("object")
    if inner is None or inner.type != "subscript_expression":
        return
    base, key = inner.child_by_field_name("object"), inner.child_by_field_name("index")
    if base is None or key is None or base.type not in {"identifier", "member_expression"} or "this" == node_text(base, ctx.src):
        return
    scope = ctx.taint.scope_of(node)
    origin = ctx.taint.taint_at(node, key)
    if not origin or "HTTP request data" not in origin:
        return
    names = {node_text(i, ctx.src) for i in iter_nodes(key) if i.type == "identifier"}
    if names & ctx.taint.guarded_names(scope, PROTO_SINGLE_GUARDS, at=node):
        return
    out.append(_f("PROTOTYPE_POLLUTION", node, "low", confidence=0.5, source=origin,
                  guard="property write through obj[requestKey] without rejecting __proto__ / constructor",
                  sink="object graph (obj[key].prop = value)",
                  reason="key='__proto__' makes the write land on Object.prototype. Reject __proto__/constructor/prototype keys, use Map, or Object.create(null)."))


PROTO_KEY_GUARD_RE = re.compile(r"(?i)(?:unsafe|dangerous|forbidden|blocked|reserved)_?keys?|is_?safe_?\w*key|"
                                r"is_?valid_?key|is_?prototype_?polluted|Object\.create\(null\)")


def _loop_key(key, ctx: Ctx):
    """True when identifier `key` is the variable of an enclosing `for (k in obj)` or of a callback of
    Object.keys(obj).forEach(k => ...) / Object.entries(...)."""
    name = node_text(key, ctx.src)
    n = key.parent
    while n is not None:
        if n.type == "for_in_statement":
            left = n.child_by_field_name("left")
            if left is not None and name in ([node_text(left, ctx.src)] if left.type == "identifier"
                                             else ctx.taint._pattern_names(left)):
                op = n.child_by_field_name("operator")
                right = node_text(n.child_by_field_name("right"), ctx.src) if n.child_by_field_name("right") else ""
                return (op is not None and node_text(op, ctx.src) == "in") or right.startswith("Object.")
        if n.type in FUNCTION_LIKE:
            call = n.parent.parent if n.parent is not None and n.parent.type == "arguments" else None
            if call is not None and call.type == "call_expression":
                recv, cname = callee(call, ctx.src)
                params = ctx.taint._params(n)
                if cname == "forEach" and re.match(r"^Object\.(?:keys|entries|getOwnPropertyNames)\(", recv) and params:
                    p0 = params[0]
                    names = [node_text(p0, ctx.src)] if p0.type == "identifier" else ctx.taint._pattern_names(p0)
                    if names and names[0] == name:
                        return True
                # forOwn(obj, (value, key) => ...), _.each / _.forIn / _.forOwn
                if cname in {"forOwn", "forIn", "each", "forEachOwn"} and len(params) > 1 and \
                        params[1].type == "identifier" and node_text(params[1], ctx.src) == name:
                    return True
            return False
        n = n.parent
    return False


def _loop_source(key, ctx: Ctx):
    """Object iterated by the `for (k in obj)` loop (or Object.keys(obj) / entries) that binds `key`."""
    name = node_text(key, ctx.src)
    n = key.parent
    while n is not None:
        if n.type == "for_in_statement":
            left = n.child_by_field_name("left")
            if left is not None and name in ([node_text(left, ctx.src)] if left.type == "identifier"
                                             else ctx.taint._pattern_names(left)):
                right = unwrap(n.child_by_field_name("right"))
                if right is not None and right.type == "call_expression" and                         re.match(r"^Object\.(?:keys|entries|getOwnPropertyNames)$", ".".join(callee(right, ctx.src)).strip(".")) and call_args(right):
                    return call_args(right)[0]
                return right
        n = n.parent
    return None


def _proto_recursive_merge(node, left, target, ctx: Ctx, out):
    """dst[key] = ... in a recursive merge helper: key comes from iterating the source object, the helper calls
    itself on nested values and never filters __proto__ / constructor. Reported low: no request source is known."""
    key = unwrap(left.child_by_field_name("index"))
    if key is None or key.type != "identifier" or not _loop_key(key, ctx):
        return
    rhs = unwrap(node.child_by_field_name("right"))
    if rhs is not None and rhs.type in {"object", "array"} and not rhs.named_children:
        return  # dst[key] = {}: creates the nested container; the copy of the value is the other write
    fn = enclosing(node, FUNCTION_LIKE)
    while fn is not None and fn.type not in {"function_declaration", "method_definition"} and not (
            fn.parent is not None and fn.parent.type == "variable_declarator"):
        fn = enclosing(fn, FUNCTION_LIKE)
    if fn is None:
        return
    name_node = fn.child_by_field_name("name")
    if name_node is None and fn.parent is not None and fn.parent.type == "variable_declarator":
        name_node = fn.parent.child_by_field_name("name")
    body_node = fn.child_by_field_name("body")
    if name_node is None or body_node is None:
        return
    fname = node_text(name_node, ctx.src)
    params = {node_text(p, ctx.src) for p in ctx.taint._params(fn) if p.type == "identifier"}
    if node_text(target, ctx.src) not in params:
        return
    body = node_text(body_node, ctx.src)
    if not re.search(rf"(?:\bthis\.|(?<![\w.$])){re.escape(fname)}\s*\(", body):
        return  # not recursive: a shallow copy cannot reach Object.prototype
    if ("__proto__" in body and "constructor" in body) or PROTO_KEY_GUARD_RE.search(body):
        return
    t, k = re.escape(node_text(target, ctx.src)), re.escape(node_text(key, ctx.src))
    if re.search(rf"{t}\.hasOwnProperty\(|hasOwn\w*\(\s*{t}\s*,|\.call\(\s*{t}\s*,\s*{k}\s*\)|"  # own-property guard on dst
                 rf"\bisSafe\w*\(|\w+\.(?:indexOf|includes|has)\(\s*{k}\s*\)|instanceof\s+Object\b", body):
        return
    if "__proto__" in body and re.search(r"\bisPlainObject\(", body):
        return
    if re.search(rf"for\s*\(\s*(?:const|let|var)?\s*{k}\s+in\s+{t}\s*\)", body):
        return  # rewriting the iterated object itself (src[key] = transform(src[key]))
    iterated = _loop_source(key, ctx)
    origin = ctx.taint.taint_at(node, iterated) if iterated is not None else None
    if origin and "HTTP request data" in origin:
        out.append(_f("PROTOTYPE_POLLUTION", node, "medium", source=origin,
                      guard="recursive merge copies every key of request data without rejecting __proto__ / constructor",
                      sink=f"object graph ({node_text(target, ctx.src)}[{node_text(key, ctx.src)}] = ...)",
                      reason=("A body containing __proto__ or constructor.prototype makes the recursive call write into "
                              "Object.prototype for the whole process. Skip __proto__, constructor and prototype keys.")))
        return
    out.append(_f("PROTOTYPE_POLLUTION", node, "low", confidence=0.6, source=f"keys of the object merged by {fname}()",
                  guard="recursive merge copies every key without rejecting __proto__ / constructor",
                  sink=f"object graph ({node_text(target, ctx.src)}[{node_text(key, ctx.src)}] = ...)",
                  reason=("If the merged object comes from JSON (request body, config), a '__proto__' key makes the "
                          "recursive call write into Object.prototype. Skip __proto__, constructor and prototype keys.")))


def rule_weak_crypto(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if not args:
        return
    algo = node_text(args[0], ctx.src).strip("'\"`").lower()
    if name in {"createHash", "createCipheriv"} and unwrap(args[0]).type not in {"string", "template_string"}:
        vals = ctx.taint.lit_values(ctx.taint.const_at(node, args[0]))  # algorithm held in a constant / config object
        if len(vals) == 1 and vals[0][0][:1] in "'\"`":
            algo = vals[0][0].strip("'\"`").lower()
    hit = None
    if name == "createHash" and algo in {"md5", "sha1", "md4"}:
        stmt = enclosing(node, {"lexical_declaration", "variable_declaration", "expression_statement", "return_statement"})
        fn = enclosing(node, FUNCTION_LIKE)
        fname = ""
        if fn is not None:
            n = fn.child_by_field_name("name")
            fname = node_text(n, ctx.src) if n is not None else ""
        context = f"{fname} {node_text(stmt, ctx.src) if stmt is not None else ''}"
        if fn is not None:  # what the digest is fed with, and what the function is given: `hash.update(secret)` / `function digest(password, salt)`
            context += " " + " ".join(node_text(c, ctx.src) for c in iter_nodes(fn) if c.type == "call_expression" and callee(c, ctx.src)[1] == "update")
        pair = enclosing(node, {"pair"})
        pkey = node_text(pair.child_by_field_name("key"), ctx.src) if pair is not None else ""
        if re.search(r"(?i)md5|gravatar|avatar|etag|checksum|fingerprint", pkey):
            return  # `emailMd5: createHash('md5')...` is an avatar / cache key, whatever else the statement mentions
        if re.search(r"(?i)\b(?:nonce|realm|ha1|ha2|cnonce)\b|digest.?auth", context):
            return  # HTTP Digest authentication (RFC 2617) mandates MD5
        if re.search(r"(?i)etag|checksum|cache|fingerprint|hashcode|content.?hash|file.?hash|gravatar|dedup|bucket|shard", context) \
                or not re.search(r"(?i)passw|pwd|secret|token|sign|auth|session|otp|api.?key|credential|salt|hmac|verif", context):
            return
        hit = f"crypto.createHash('{algo}')"
    elif name == "createCipher" and "forge" not in recv.lower():  # node-forge createCipher takes an IV later
        hit = "crypto.createCipher (no IV, MD5 key derivation; deprecated)"
    elif name == "createCipheriv" and re.match(r"^(?:des|des-|des3|rc4|rc2|bf|blowfish|.*-ecb$)", algo):
        hit = f"crypto.createCipheriv('{algo}')"
    if hit:
        out.append(_f("WEAK_CRYPTO", node, "medium", source=hit, guard="broken or misused primitive in a security context",
                      sink="cryptographic protection", reason="Collisions, brute force or ECB patterns make the protected data forgeable or recoverable. Use SHA-256+/HMAC, bcrypt/argon2 for passwords, AES-GCM."))


def rule_random(node, ctx: Ctx, out):
    if node.type != "call_expression" or node_text(node.child_by_field_name("function"), ctx.src) != "Math.random":
        return
    stmt = enclosing(node, {"lexical_declaration", "variable_declaration", "expression_statement", "return_statement", "pair"})
    fn = enclosing(node, FUNCTION_LIKE)
    fname = ""
    if fn is not None:
        n = fn.child_by_field_name("name") or (fn.parent.child_by_field_name("name") if fn.parent is not None and fn.parent.type == "variable_declarator" else None)
        fname = node_text(n, ctx.src) if n is not None else ""
    stmt_txt = node_text(stmt, ctx.src) if stmt is not None else ""
    context = f"{fname} {stmt_txt}"
    if RANDOM_BENIGN_RE.search(context) or not RANDOM_SECURITY_RE.search(context):
        return
    if not RANDOM_SECURITY_RE.search(stmt_txt) and not re.search(r"toString\(\s*(?:16|36)\s*\)|\.slice\(|substr|charAt|join\(|padStart|chars\[|alphabet", stmt_txt):
        return  # e.g. `const r = Math.random()` used for a probability inside generateSession()
    out.append(_f("INSECURE_RANDOM", node, "medium", source=f"Math.random() in '{short(fname or 'expression', 40)}'",
                  guard="non-cryptographic PRNG for a secret/token value", sink="token / secret generation",
                  reason="Math.random() is predictable; tokens, codes and passwords built from it can be guessed. Use crypto.randomBytes / randomUUID / getRandomValues."))


def _log_safe_init(ctx: Ctx, ident, init) -> bool:
    """`const x = <literal>` or `const x = [await] hash(...)` / bcrypt.hashSync(...) (whole initializer), and x is
    never reassigned before the log call."""
    decl = init.parent.parent if init.parent is not None else None
    if decl is None or decl.type != "lexical_declaration" or not node_text(decl, ctx.src).startswith("const"):
        return False
    v = unwrap(init)
    if v is not None and v.type == "await_expression" and v.named_children:
        v = unwrap(v.named_children[0])
    if v is None:
        return False
    if v.type in {"string", "number"} or (v.type == "template_string" and
                                          not any(c.type == "template_substitution" for c in v.children)):
        return True
    return v.type == "call_expression" and bool(LOG_SAFE_FN_RE.match(callee(v, ctx.src)[1] or ""))


JWT_CLAIMS_FN_RE = re.compile(r"^(?:getToken|decode|verify|jwtVerify|jwtDecode|decodeJwt|decodeToken|verifyToken)$")


def _is_jwt_claims(ctx: Ctx, ident, init) -> bool:
    """`token` holds decoded claims, not the signed string: a destructured parameter of a NextAuth callback
    (callbacks: { jwt({ token }), session({ token }) }) or the result of getToken / jwt.verify / jwt.decode."""
    if init is not None:
        v = unwrap(init)
        if v is not None and v.type == "await_expression" and v.named_children:
            v = unwrap(v.named_children[0])
        if v is not None and v.type == "call_expression" and JWT_CLAIMS_FN_RE.match(callee(v, ctx.src)[1] or ""):
            return True
    fn = enclosing(ident, FUNCTION_LIKE)
    while fn is not None:
        params = ctx.taint._params(fn)
        if params and params[0].type == "object_pattern" and "token" in ctx.taint._pattern_names(params[0]):
            owner = fn.child_by_field_name("name")
            if owner is None and fn.parent is not None and fn.parent.type in {"pair", "variable_declarator"}:
                owner = fn.parent.child_by_field_name("key") or fn.parent.child_by_field_name("name")
            return owner is not None and node_text(owner, ctx.src).strip("'\"") in {"jwt", "session", "signIn", "redirect"}
        fn = enclosing(fn, FUNCTION_LIKE)
    return False


SENSITIVE_PROP_RE = re.compile(r"(?i)\b(?:password|passwd|pwd|passphrase|client_?secret|api_?key|access_?token|refresh_?token|"
                               r"otp|card_?number|cvv|ssn)\b")
WHOLE_BODY_RE = re.compile(r"HTTP request data '(?:\w+\.)?(?:req|request|ctx\.request|ctx)\.body'")


SENSITIVE_SOURCE_RE = re.compile(
    r"(?i)'(?:[\w$]+\.)*(?:headers(?![\w.\[])|headers(?:\.|\[['\"])(?:authorization|cookie|set-cookie|x-api-key|proxy-authorization)\b|"
    r"cookies?(?![\w])|authorization\b|password\w*|passwd|pwd|client_?secret|api_?key|access_?token|refresh_?token|card_?(?:number|no|num)\b|"
    r"card\b|cvv|cvc|ssn\b|iban\b)[^']*'")


def _is_redactor(fn, ctx: Ctx) -> bool:
    """A same-file helper that masks credential fields: its body names credential keys (directly or through a list / set it reads)."""
    body = fn.child_by_field_name("body")
    if body is None:
        return False
    decls = {}
    for d in iter_nodes(ctx.root):
        if d.type == "variable_declarator" and d.child_by_field_name("name") is not None and d.child_by_field_name("value") is not None:
            decls.setdefault(node_text(d.child_by_field_name("name"), ctx.src), d.child_by_field_name("value"))
    seen: set[str] = set()
    for n in iter_nodes(body, FUNCTION_LIKE):
        scopes = [n]
        if n.type == "identifier" and node_text(n, ctx.src) in decls and node_text(n, ctx.src) not in seen:
            seen.add(node_text(n, ctx.src))
            scopes = [decls[node_text(n, ctx.src)]]
        for sc in scopes:
            for x in iter_nodes(sc):
                if x.type == "string" and SENSITIVE_NAME_RE.match(node_text(x, ctx.src).strip("'\"`")):
                    return True
    return False


def _redacted_on_the_way(origin: str, ctx: Ctx) -> bool:
    """The value travelled through a same-file helper (`-> returned by buildEntry()`) that masks credential fields itself or by
    calling a masking helper."""
    for nm in re.findall(r"returned by (\w+)\(\)", origin):
        for m in ctx.taint.functions.get(nm, []):
            if _is_redactor(m, ctx):
                return True
            body = m.child_by_field_name("body")
            for c in (iter_nodes(body, FUNCTION_LIKE) if body is not None else []):
                if c.type == "call_expression" and any(_is_redactor(x, ctx) for x in ctx.taint._local_callees(c)):
                    return True
    return False


def rule_logs(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    if name not in LOG_METHODS or not (LOG_RECEIVERS_RE.match(recv) or recv.split(".")[0] in ctx.logger_names or
                                       (recv.startswith("this.") and recv.split(".")[1] in ctx.logger_names)):
        return
    names = []
    for a in call_args(node):
        for n in iter_nodes(a):
            if n.type in {"identifier", "property_identifier", "shorthand_property_identifier"}:
                if n.parent is not None and n.parent.type == "member_expression" and \
                        n.parent.child_by_field_name("object") is not None and n.parent.child_by_field_name("object").id == n.id:
                    continue
                if n.parent is not None and n.parent.type == "pair" and n.parent.child_by_field_name("key") is not None \
                        and n.parent.child_by_field_name("key").id == n.id:
                    continue
                nm = node_text(n, ctx.src)
                if SENSITIVE_NAME_RE.match(nm) and not NOT_SENSITIVE_RE.search(nm):
                    parent_txt = node_text(n.parent, ctx.src) if n.parent is not None else ""
                    if re.search(r"(?i)mask|redact|slice\(|substring\(|length|hash", parent_txt) or \
                            (n.parent is not None and n.parent.type == "unary_expression"):
                        continue
                    if n.type in {"identifier", "shorthand_property_identifier"}:
                        init = _local_value(ctx, n)
                        if init is not None and _log_safe_init(ctx, n, init):
                            continue  # const sample_password = "123" / const stored = bcrypt.hash(password)
                        if nm == "token" and _is_jwt_claims(ctx, n, init):
                            continue  # decoded JWT claims (NextAuth jwt/session callbacks, getToken, jwt.verify)
                    names.append(nm)
    if not names:
        # request fields that are credentials by what they are (headers as a whole, authorization, cookies, card data) reach the log
        # through objects / helpers
        scope = ctx.taint.scope_of(node)
        if scope is not None:
            taint, aliases = ctx.taint.tainted(scope), ctx.taint.request_aliases(scope)
            for a in call_args(node):
                ua = unwrap(a)
                if ua is not None and ua.type == "call_expression" and any(_is_redactor(m, ctx) for m in ctx.taint._local_callees(ua)):
                    continue  # logger.info(redact(headers))
                whole, fields = ctx.taint._value(a, taint, aliases, "any")
                for o in [whole, *fields.values()]:
                    if o and SENSITIVE_SOURCE_RE.search(o) and COERCED not in o and "(allow-listed keys)" not in o and                             not _redacted_on_the_way(o, ctx):
                        out.append(_f("LOG_SENSITIVE_DATA", node, "medium", source=o,
                                      guard="request headers / credentials / card data passed to the logger without masking",
                                      sink=f"logs ({recv}.{name})",
                                      reason="Authorization headers, cookies and card numbers end up in log files and third-party log services. Log selected non-secret fields."))
                        return
    if not names:
        sens_in_file = bool(SENSITIVE_PROP_RE.search(ctx.code))  # credential-like names in the file raise the severity; they are not required
        # the whole request body (a credentials form) reaches the logger through objects, arrays and helpers
        for a in call_args(node):
            o = ctx.taint.taint_at(node, a)
            if o and WHOLE_BODY_RE.search(o) and not any(
                    SENSITIVE_NAME_RE.match(k.strip()) for m in re.finditer(r"\(without ([^)]*)\)", o) for k in m.group(1).split(",")):
                out.append(_f("LOG_SENSITIVE_DATA", node, "medium" if sens_in_file else "low", confidence=1.0 if sens_in_file else 0.5, source=o,
                              guard="request body (which carries credentials) passed to the logger without masking",
                              sink=f"logs ({recv}.{name})",
                              reason="Log pipelines copy secrets to consoles, files and third-party services. Log selected fields, or redact the credentials first."))
                return
    if names:
        out.append(_f("LOG_SENSITIVE_DATA", node, "medium", source=f"logged value(s): {', '.join(sorted(set(names)))}",
                      guard="secret value passed to the logger without masking", sink=f"logs ({recv}.{name})",
                      reason="Log pipelines copy secrets to consoles, files and third-party services. Log an id or a masked value."))


def rule_cors(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    _, name = callee(node, ctx.src)
    if name not in {"cors", "enableCors", "register"}:
        return
    args = call_args(node)
    obj = next((unwrap(a) for a in args if unwrap(a) is not None and unwrap(a).type == "object"), None)
    if obj is None:
        return
    props = object_props(obj, ctx.src)
    cred = props.get("credentials")
    origin = props.get("origin")
    if cred is None or node_text(cred, ctx.src) != "true" or origin is None:
        return
    otxt = re.sub(r"\s+", "", node_text(origin, ctx.src))
    if otxt in {"true", "'*'", '"*"'} or re.match(r"^\(?\w*,?\w*\)?=>\{?\w*\(null,true\)\}?$", otxt) or \
            re.match(r"^\(?\w+,(\w+)\)?=>\{?\1\(null,true\);?\}?$", otxt):
        out.append(_f("CORS_PERMISSIVE", node, "high", source=f"cors origin: {short(node_text(origin, ctx.src), 40)} with credentials: true",
                      guard="credentials allowed for every origin", sink="cross-origin authenticated requests",
                      reason="Any website can make credentialed requests to this API from a victim's browser and read the responses. List trusted origins."))


JWT_GUARD_MODULES = {"express-jwt", "passport", "passport-jwt", "passport-local", "passport-oauth2", "passport-google-oauth20", "express-oauth2-jwt-bearer", "jwks-rsa", "@nestjs/passport", "@nestjs/jwt",
                     "@fastify/jwt", "fastify-jwt", "koa-jwt", "hono/jwt", "next-auth", "@auth/core", "jwt-decode-verify"}
JWT_VERIFY_NAMES = {"verify", "jwtVerify", "verifyJwt", "verifyToken", "verifyAsync", "authenticate", "checkJwt", "compactVerify", "flattenedVerify"}


def _token_verified(node, tok, ctx: Ctx) -> bool:
    """The token that is decoded is also handed to a verifying call in this file, or a JWT middleware / auth library is imported."""
    ns, fns = module_bindings(ctx.root, ctx.src, JWT_GUARD_MODULES)
    if ns or fns:
        return True
    ttxt = re.sub(r"\s+", "", node_text(tok, ctx.src))
    here = ctx.taint.scope_of(node)
    for n in iter_nodes(ctx.root):
        if n.type == "call_expression" and n is not node and ctx.taint.scope_of(n) == here:
            _, nm = callee(n, ctx.src)
            if nm in JWT_VERIFY_NAMES and any(ttxt and ttxt == re.sub(r"\s+", "", node_text(a, ctx.src)) for a in call_args(n)):
                return True
    return False


def rule_jwt(node, ctx: Ctx, out):
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if name == "verify" and re.search(r"(?i)jwt|jose|jsonwebtoken", recv or "jwt"):
        for a in args[2:3] if len(args) >= 3 else []:
            txt = re.sub(r"\s+", "", node_text(a, ctx.src))
            if re.search(r"algorithms:\[[^\]]*['\"]none['\"]", txt, re.I) or "ignoreExpiration:true" in txt:
                out.append(_f("JWT_VALIDATION_DISABLED", node, "high", source=short(node_text(a, ctx.src), 60),
                              guard="'none' algorithm or expiry check disabled", sink="JWT verification",
                              reason="Unsigned or expired tokens are accepted, so anyone can mint a session for any user."))
            elif unwrap(a) is not None and unwrap(a).type != "object":
                # options built in steps / by a helper: what the object holds when it reaches verify()
                weak = ctx.taint.const_field(node, a, ("ignoreExpiration",))
                none_alg = next((o for o in (ctx.taint.const_field(node, a, (f"algorithms.{i}",)) for i in range(4))
                                 if o and re.search(r"['\"]none['\"]", o, re.I)), None)
                if (weak and any(v == "true" for v, _ in ctx.taint.lit_values(weak))) or none_alg:
                    out.append(_f("JWT_VALIDATION_DISABLED", node, "high", source=short(node_text(a, ctx.src), 60),
                                  guard="'none' algorithm or expiry check disabled in the options handed to verify()",
                                  sink="JWT verification",
                                  reason="Unsigned or expired tokens are accepted, so anyone can mint a session for any user."))
    elif name in {"decode", "decodeJwt", "jwtDecode", "jwt_decode"} and args and \
            (name != "decode" or re.search(r"(?i)^(?:jwt|jsonwebtoken|jose)$", recv)) and \
            not _token_verified(node, args[0], ctx):
        # a token read from the request is decoded and trusted: there is no signature check anywhere in this file
        origin = ctx.taint.taint_at(node, args[0])
        if origin and not origin.startswith(("error", "lit:", "user-controlled URL", "DOM text", "pasted")):
            out.append(_f("JWT_VALIDATION_DISABLED", node, "high", source=origin,
                          guard="token decoded without verifying its signature (no verify call in this file)",
                          sink=f"JWT decoding ({name})",
                          reason="decode only reads the claims: anyone can craft a token with any user id or role. Verify the signature with the issuer's key before trusting the claims."))
    elif name in {"sign", "verify"} and re.search(r"(?i)^(?:jwt|jsonwebtoken|jose)$", recv) and len(args) >= 2:
        key = unwrap(args[1])
        if key is not None and key.type not in {"string", "object"}:
            # the key is a variable / field / helper result that holds a string literal
            lit = ctx.taint.const_at(node, key)
            for txt, _ in ctx.taint.lit_values(lit):
                val = txt.strip("'\"`")
                if txt[:1] in "'\"`" and not PLACEHOLDER_RE.match(val) and len(val) >= 6 and not _in_example(node, ctx):
                    out.append(_f("HARDCODED_SECRET", key, "high", source=f"jwt.{name} key: string literal (value redacted) reaching it through '{short(node_text(key, ctx.src), 40)}'",
                                  guard="signing key embedded in source", sink="JWT signing / verification",
                                  reason="Anyone with the source can forge tokens for any user. Load the key from env / a secret store."))
                    break
        if key is not None and key.type == "string":
            val = node_text(key, ctx.src).strip("'\"`")
            if not PLACEHOLDER_RE.match(val) and len(val) >= 6:
                out.append(_f("HARDCODED_SECRET", key, "high", source=f"jwt.{name} secret literal (value redacted)",
                              guard="signing key embedded in source", sink="JWT signing / verification",
                              reason="Anyone with the source can forge tokens for any user. Load the key from env / a secret store."))
    elif (name == "jwtVerify" and len(args) >= 2) or (name == "sign" and args and "SignJWT" in recv):
        key = unwrap(args[1] if name == "jwtVerify" else args[0])  # jose: key is bytes made from a string
        for _ in range(2):
            if key is not None and key.type == "identifier":
                key = unwrap(_local_value(ctx, key))
        if key is not None and key.type == "call_expression" and callee(key, ctx.src)[1] in {"encode", "from"} and call_args(key):
            lit = unwrap(call_args(key)[0])
            if lit is not None and lit.type == "string":
                val = node_text(lit, ctx.src).strip("'\"`")
                if not PLACEHOLDER_RE.match(val) and len(val) >= 6 and not _in_example(node, ctx):
                    out.append(_f("HARDCODED_SECRET", key, "high", source=f"jose {name} key: string literal (value redacted)",
                                  guard="signing key embedded in source", sink="JWT signing / verification",
                                  reason="Anyone with the source can forge tokens for any user. Load the key from env / a secret store."))
    elif name == "createHmac" and len(args) >= 2 and (not recv or recv.split(".")[-1] in ctx.crypto_ns | {"crypto"}):
        key = unwrap(args[1])
        if key is not None and key.type == "string" and _looks_secret(node_text(key, ctx.src)[1:-1]) and \
                not _in_example(key, ctx):
            out.append(_f("HARDCODED_SECRET", key, "high", source="crypto.createHmac key literal (value redacted)",
                          guard="HMAC key embedded in source", sink="message authentication / signed tokens",
                          reason="Anyone with the source can compute valid MACs (forged coupons, signed links, "
                                 "session data). Load the key from env / a secret store and rotate it."))


def _handler_error_param(node, ctx: Ctx):
    """Name of the error parameter of Express error middleware `(err, req, res, next)` or of a Nest
    exception filter's `catch(exception, host)`; None for any other function."""
    if node.type not in {"arrow_function", "function_expression", "function", "function_declaration", "method_definition"}:
        return None
    params = node.child_by_field_name("parameters")
    if params is None:
        return None
    plist = [c for c in params.named_children if c.type not in {"comment", "decorator"}]
    if not plist:
        return None
    first = plist[0]
    if first.type == "required_parameter":
        first = first.child_by_field_name("pattern") or first
    if first.type != "identifier":
        return None
    if len(plist) == 4 and node.type != "method_definition":
        return node_text(first, ctx.src)
    if node.type == "method_definition" and len(plist) == 2:
        nm = node.child_by_field_name("name")
        cls = enclosing(node, {"class_declaration", "class"})
        if nm is not None and node_text(nm, ctx.src) == "catch" and cls is not None and                 re.search(r"@Catch\b|ExceptionFilter", node_text(cls, ctx.src)[:400]):
            return node_text(first, ctx.src)
    return None


INSTANCEOF_RE = re.compile(r"\b([\w$]+)\s+instanceof\s+([\w$.]+)")


def _domain_error_4xx(call, ename, ctx: Ctx) -> bool:
    """A specific (domain / validation) error narrowed with instanceof and answered with an explicit 4xx: its message
    is meant for the client (errdetail.py). `ename` None: any instanceof test on the way up."""
    from ...errdetail import client_error_4xx, specific_types
    if not client_error_4xx(node_text(call, ctx.src)):
        return False
    types, p = [], call.parent
    while p is not None and p.type not in FUNCTION_LIKE:
        if p.type == "if_statement":
            cond = p.child_by_field_name("condition")
            types += [t for v, t in INSTANCEOF_RE.findall(node_text(cond, ctx.src) if cond is not None else "")
                      if ename is None or v == ename]
        if p.type == "catch_clause":  # `if (!(err instanceof X)) throw err;` earlier in the catch narrows it too
            body = node_text(p.child_by_field_name("body"), ctx.src)
            types += re.findall(r"if\s*\(\s*!\s*\(\s*[\w$]+\s+instanceof\s+([\w$.]+)\s*\)\s*\)\s*\{?\s*throw\b", body)
            break
        p = p.parent
    return specific_types([t.split(".")[-1] for t in types])


def rule_exception_leak(node, ctx: Ctx, out):
    if node.type == "catch_clause":
        param = node.child_by_field_name("parameter")
        body = node.child_by_field_name("body")
        if param is None or body is None or param.type != "identifier":
            return
        ename = node_text(param, ctx.src)
    else:
        ename = _handler_error_param(node, ctx)
        body = node.child_by_field_name("body")
        if ename is None or body is None:
            return
    for n in iter_nodes(body, FUNCTION_LIKE):
        if n.type != "call_expression":
            continue
        recv, name = callee(n, ctx.src)
        if not (name in {"send", "json", "end", "write"} and re.search(r"\b(?:res|response|reply)\b|getResponse\s*\(", recv)) and \
                not (name == "json" and recv in {"Response", "NextResponse"}):
            continue
        txt = node_text(n.child_by_field_name("arguments"), ctx.src)
        e = re.escape(ename)
        full = re.search(rf"\b{e}\s*\.\s*stack\b", txt)
        msg = re.search(rf"\b{e}\s*\.\s*message\b|\bString\(\s*{e}\s*\)|\b{e}\s*\.\s*toString\(\)|^\(\s*{e}\s*[),]|:\s*{e}\s*[,}}]|\$\{{\s*{e}\s*\}}", txt)
        if full or msg:
            cond = enclosing(n, {"if_statement", "ternary_expression"})
            if cond is not None and DEV_GUARD_RE.search(node_text(cond, ctx.src)[:200]):
                continue
            if not full and _domain_error_4xx(n, ename, ctx):
                continue
            out.append(_f("EXCEPTION_DETAILS_IN_RESPONSE", n, "medium" if full else "low",
                          source=(f"error '{ename}'.stack returned to the client" if full
                                  else f"error '{ename}'.message returned to the client"),
                          guard="internal error details in HTTP response", sink="HTTP response body",
                          reason="Error text and stack traces map files, queries and library versions for an attacker. Log server-side and return a generic error id."))


RESPONSE_SENDERS = {"send", "json", "end", "write", "jsonp", "render"}


def rule_exception_flow(node, ctx: Ctx, out):
    """An error object (or its message / stack) reaches the response body through objects and helpers."""
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    hscope = scope
    while hscope is not None and hscope is not ctx.root and not ctx.taint._is_handler(hscope) and len(ctx.taint._params(hscope)) != 4:
        hscope = ctx.taint.scope_of(hscope)
    hp = ctx.taint._params(hscope) if hscope is not None and hscope is not ctx.root else []
    resp = {node_text(hp[i], ctx.src) for i in ((2,) if len(hp) == 4 else (1,)) if i < len(hp) and hp[i].type == "identifier"}
    if name not in RESPONSE_SENDERS or not (recv.split(".")[0] in resp or re.search(r"\b(?:res|response|reply|ctx)\b|getResponse\s*\(", recv)) and \
            not (name == "json" and recv in {"Response", "NextResponse"}):
        return
    taint = ctx.taint.tainted(scope, "err")
    best = None
    for a in call_args(node):
        w, f = ctx.taint._value(a, taint, set(), "err")
        for o in [w] + list(f.values()):
            # error-derived origins only: the "err" walk also returns request data (searchParams.get), which is not
            # an exception detail (r1-err)
            if o and "error" in o and (best is None or ("error stack" in o and "error stack" not in best)):
                best = o
    if best is None:
        return
    cond = enclosing(node, {"if_statement", "ternary_expression"})
    if cond is not None and DEV_GUARD_RE.search(node_text(cond, ctx.src)[:200]):
        return
    if "error stack" not in best and _domain_error_4xx(node, None, ctx):
        return
    from ...errdetail import detail_reads_guarded  # dev-only stack / 4xx-only message (r2-err)
    if detail_reads_guarded(best, hscope if hscope is not None and hscope is not ctx.root else scope, ctx.src, DEV_GUARD_RE):
        return
    out.append(_f("EXCEPTION_DETAILS_IN_RESPONSE", node, "medium" if "error stack" in best else "low",
                  source=f"{best} returned to the client", guard="internal error details in HTTP response",
                  sink="HTTP response body",
                  reason="Error text and stack traces map files, queries and library versions for an attacker. Log server-side and return a generic error id."))


def rule_random_flow(node, ctx: Ctx, out):
    """A value derived from Math.random() (through helpers, loops, string building) is stored in a security-named variable."""
    if node.type == "variable_declarator":
        name_node, value = node.child_by_field_name("name"), node.child_by_field_name("value")
    elif node.type == "assignment_expression":
        name_node, value = node.child_by_field_name("left"), node.child_by_field_name("right")
    else:
        return
    if name_node is None or value is None or name_node.type not in {"identifier", "member_expression"}:
        return
    nm = node_text(name_node, ctx.src).split(".")[-1]
    if not RANDOM_SECURITY_RE.search(nm) or RANDOM_BENIGN_RE.search(nm):
        return
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    if re.search(r"(?i)(?:events?|list|items?|count|total|length)$", nm):
        return
    origin = ctx.taint.taint_at(value, value, "rand")
    if not origin or not origin.startswith("Math.random()"):
        return
    m = re.match(r"Math\.random\(\) at line (\d+)", origin)
    line = int(m.group(1)) if m else line_of(node)
    anchor = next((n for n in iter_nodes(ctx.root) if n.type == "call_expression" and line_of(n) == line and
                   node_text(n, ctx.src).replace(" ", "").startswith("Math.random()")), node)
    out.append(_f("INSECURE_RANDOM", anchor, "medium", source=f"{origin} -> stored in '{nm}'",
                  guard="non-cryptographic PRNG for a secret/token value", sink="token / secret generation",
                  reason="Math.random() is predictable; tokens, codes and passwords built from it can be guessed. Use crypto.randomBytes / randomUUID / getRandomValues."))


MASS_WRITE_METHODS = {"update", "updateOne", "updateMany", "create", "createMany", "insert", "insertOne", "insertMany",
                      "save", "upsert", "findByIdAndUpdate", "findOneAndUpdate", "bulkCreate", "build", "merge", "patch"}
MASS_PAYLOAD_KEYS = {"data", "$set", "set", "values", "update", "doc"}
MASS_SENSITIVE_RE = re.compile(r"(?i)\b(?:role|roles|is_?admin|admin|is_?staff|is_?superuser|permissions?|privileges?|"
                               r"email_?verified|is_?verified|credit_?balance|balance|account_?type|owner_?id|tenant_?id|"
                               r"password_?hash|is_?owner)\b")
ORM_MODULES = {"@prisma/client", "prisma", "mongoose", "sequelize", "sequelize-typescript", "typeorm", "knex", "drizzle-orm", "objection",
               "@mikro-orm/core", "mongodb", "@nestjs/mongoose", "@nestjs/typeorm", "bookshelf", "waterline", "@typegoose/typegoose",
               "slonik", "kysely", "pg", "mysql", "mysql2", "sqlite3", "better-sqlite3", "mssql", "oracledb", "mariadb", "pg-promise",
               "@libsql/client", "@vercel/postgres", "@neondatabase/serverless", "postgres", "sql.js", "tedious", "@planetscale/database",
               "@databases/pg", "@databases/mysql", "@databases/sqlite", "node:sqlite", "bun:sqlite", "sqlite", "@electric-sql/pglite"}


HTTP_CLIENT_MODULES = {"undici", "node-fetch", "got", "axios", "ky", "needle", "superagent", "request", "cross-fetch", "isomorphic-fetch",
                       "ofetch", "wretch", "phin", "bent", "node:http", "node:https", "http", "https", "make-fetch-happen", "follow-redirects",
                       "request-promise", "request-promise-native", "undici-types", "@sindresorhus/fetch"}
LOGGER_FACTORIES = {"pino", "createLogger", "getLogger", "bunyan", "log4js", "consola", "signale", "Logger", "createConsola"}
LOGGER_MODULES = {"pino", "winston", "bunyan", "log4js", "consola", "signale", "loglevel", "electron-log", "pino-http", "debug", "roarr"}


def _logger_variables(root, src: bytes) -> set[str]:
    """Names bound to a logger object: `const x = pino(...)`, `winston.createLogger(...)`, `new Logger(...)`, or a default import of a
    logging library."""
    names: set[str] = set()
    ns, fns = module_bindings(root, src, LOGGER_MODULES)
    names |= ns
    for n in iter_nodes(root):
        if n.type == "variable_declarator":
            nm, v = n.child_by_field_name("name"), unwrap(n.child_by_field_name("value"))
            if nm is not None and nm.type == "identifier" and v is not None and v.type in {"call_expression", "new_expression"}:
                recv, fname = callee(v, src)
                if fname in LOGGER_FACTORIES or fname in fns or recv.split(".")[0] in ns or fname == "child" and recv.split(".")[0] in names:
                    names.add(node_text(nm, src))
    return names


DATA_TYPE_RE = re.compile(r"(?:Repository|Model|PrismaService|PrismaClient|EntityManager|Collection|DataSource|Knex|Sequelize|Connection|Database|Db)\b")


def _orm_variables(ctx: Ctx) -> set[str]:
    """Names bound (transitively) to an ORM / query-builder object or model in this file, plus names whose declared type is a data-access type."""
    cached = ctx.__dict__.get("_orm_vars")
    if cached is not None:
        return cached
    names = set(ctx.orm_ns) | set(ctx.orm_fns)
    decls = [n for n in iter_nodes(ctx.root) if n.type == "variable_declarator" and n.child_by_field_name("value") is not None
             and n.child_by_field_name("name") is not None and n.child_by_field_name("name").type == "identifier"]
    for _ in range(3):
        for d in decls:
            nm = node_text(d.child_by_field_name("name"), ctx.src)
            if nm in names:
                continue
            if any(i.type == "identifier" and node_text(i, ctx.src) in names for i in iter_nodes(d.child_by_field_name("value"))):
                names.add(nm)
    for n in iter_nodes(ctx.root):  # constructor(private readonly users: Repository<User>) / users: Model<User> = ...
        if n.type in {"required_parameter", "optional_parameter", "public_field_definition"}:
            tn = n.child_by_field_name("type")
            nm = n.child_by_field_name("pattern") or n.child_by_field_name("name")
            if tn is not None and nm is not None and DATA_TYPE_RE.search(node_text(tn, ctx.src)):
                names.add(node_text(nm, ctx.src))
    ctx.__dict__["_orm_vars"] = names
    return names


def _writes_to_record(node, ctx: Ctx, recv: str, name: str) -> bool:
    """The write goes to a data-access object: the receiver is (derived from) an ORM / query-builder import, a model class imported from a
    sibling module, or a member typed as a repository / model. A service or cache object does not qualify."""
    if name == "assign" and recv == "Object":
        return True  # Object.assign(target, request.body): the target is whatever record the handler is updating
    parts = recv.split(".")
    root = parts[1] if parts[0] == "this" and len(parts) > 1 else parts[0]
    if root in _orm_variables(ctx):
        return True
    if name in {"create", "update", "upsert", "createMany", "updateMany"} and len(parts) >= 2 and call_args(node):
        a0 = unwrap(call_args(node)[0])  # Prisma shape: <client>.<model>.update({ where, data }), reached through a context object
        if a0 is not None and a0.type == "object" and "data" in object_props(a0, ctx.src) and re.search(r"(?i)(?:^|\.)(?:\w*prisma\w*|db|orm|database|models?|\w+db)(?:\.|$)", recv):
            return True
    if root[:1].isupper() and re.search(r"(?:import\s+(?:[^;]*[\s,{])?" + re.escape(root) + r"[\s,}][^;]*from\s*['\"]\.{1,2}/|"
                                        r"(?:const|let|var)\s+" + re.escape(root) + r"\s*=\s*require\(\s*['\"]\.{1,2}/)", ctx.code):
        return True
    return False


WHOLE_REQUEST_RE = re.compile(r"'(?:\w+\.)*(?:body|payload)'|request parameter '\w+' \(@(?:Body|Query)|Server Action argument|"
                              r"GraphQL resolver argument|tRPC procedure input|'(?:\w+\.)*(?:formData|json)\(\)'")


def rule_mass_assignment(node, ctx: Ctx, out):
    """The whole request body (not a copy of allow-listed fields) is written to a record whose schema has privileged columns."""
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if not args or not (name in MASS_WRITE_METHODS and recv and recv.split(".")[-1] not in {"res", "response", "console", "Object"}
                        or (name == "assign" and recv == "Object" and len(args) >= 2)):
        return
    fn_here = enclosing(node, FUNCTION_LIKE)
    reg = fn_here.parent if fn_here is not None else None
    admin_only = reg is not None and reg.type == "arguments" and reg.parent is not None and reg.parent.type == "call_expression" and (
        re.search(r"(?i)admin", node_text(reg.parent.child_by_field_name("function"), ctx.src)) is not None)
    privileged = bool(MASS_SENSITIVE_RE.search(ctx.code)) and not admin_only  # administrators write privileged columns on purpose: low
    if not _writes_to_record(node, ctx, recv, name):
        return  # only a write straight into a model / repository counts, not a call into another layer
    scope = ctx.taint.scope_of(node)
    if scope is None:
        return
    taint, aliases = ctx.taint.tainted(scope), ctx.taint.request_aliases(scope)
    cands = []
    for a in (args[1:] if name == "assign" else args):
        u = unwrap(a)
        if u is not None and u.type == "object":
            props = object_props(u, ctx.src)
            cands += [props[k] for k in MASS_PAYLOAD_KEYS if k in props]
            cands += [c.named_children[0] for c in u.children if c.type == "spread_element" and c.named_children]
        elif u is not None:
            cands.append(u)
    for c in cands:
        if c.type == "member_expression" and not re.search(r"(?:body|payload)$", node_text(c, ctx.src)):
            continue  # one field of the body, not the whole of it
        o = ctx.taint._value(c, taint, aliases, "any")[0]
        dropped = [k.strip() for m in re.finditer(r"\(without ([^)]*)\)", o or "") for k in m.group(1).split(",")]
        if o and WHOLE_REQUEST_RE.search(o) and COERCED not in o and not any(MASS_SENSITIVE_RE.search(k) for k in dropped) and "(allow-listed keys)" not in o:
            out.append(_f("MASS_ASSIGNMENT_ROLE", node, "medium" if privileged else "low", confidence=1.0 if privileged else 0.5, source=o,
                          guard="the whole request body is written to the record (no allow-list of fields)",
                          sink=f"record write ({name})",
                          reason=("A caller can send role / admin / balance / verification fields along with the allowed "
                                  "ones and set them. Copy an explicit list of fields instead of spreading the body.")))
            return


def rule_secrets(node, ctx: Ctx, out):
    """String literals: provider tokens, credentialed connection URIs, secret-named properties/variables."""
    if node.type not in STRING_NODES:
        return
    if node.type == "template_string" and any(c.type == "template_substitution" for c in node.children):
        return
    val = node_text(node, ctx.src)[1:-1]
    for kind, pat in PROVIDER_PATTERNS:
        if pat.search(val):
            out.append(_secret(node, kind, ctx))
            return
    mb = re.fullmatch(r"Basic\s+[A-Za-z0-9_.-]{3,}:([A-Za-z0-9_.!@#%^&*-]{6,})", val)
    if mb and not PLACEHOLDER_RE.match(mb.group(1)) and len(set(mb.group(1))) > 3 and not _in_example(node, ctx) and not ctx.is_i18n:
        out.append(_f("HARDCODED_SECRET", node, "low", confidence=0.5,
                      source="Basic authorization header with a literal user:password (value redacted)",
                      guard="credential written in source instead of read from the environment / a secret store",
                      sink="HTTP Authorization header", reason="Anyone with the code gets the login. Read it from an env var or a secret manager."))
        return
    m = CONN_URI_RE.search(val)
    if m and not PLACEHOLDER_RE.match(m.group("pw")) and not m.group("pw").startswith("${"):
        out.append(_secret(node, "connection URI with password", ctx))
        return
    key = None
    p = node.parent
    if p is not None and p.type == "pair" and p.child_by_field_name("value") is not None and p.child_by_field_name("value").id == node.id:
        key = node_text(p.child_by_field_name("key"), ctx.src).strip("'\"")
    elif p is not None and p.type == "variable_declarator":
        key = node_text(p.child_by_field_name("name"), ctx.src)
    elif p is not None and p.type == "assignment_expression":
        key = node_text(p.child_by_field_name("left"), ctx.src).split(".")[-1]
    if key and (SECRET_KEY_RE.match(key) or SECRET_SUFFIX_RE.match(key)) and _looks_secret(val) and not _in_example(node, ctx) and not ctx.is_i18n:
        out.append(_secret(node, f"literal assigned to '{key}'", ctx))
        return
    # low: a literal credential handed to a client / auth call (pg.Client({ password: 'x' }), request.auth('u', 'p'),
    # AWS.config.update({ secretAccessKey })): the value may be a dev default, so it never blocks
    if ctx.is_i18n or _in_example(node, ctx) or PLACEHOLDER_RE.match(val) or val.startswith("${") or not val.strip():
        return
    if key and p.type == "variable_declarator" and re.fullmatch(r"(?i)user(?:name)?|pass(?:word)?", key) and len(val) >= 3 and \
            _literal_pair_in_scope(node, ctx):
        # `const USER = "x"; const PASS = "y"` in one function: the two literals are a working login
        out.append(_f("HARDCODED_SECRET", node, "low", confidence=0.4,
                      source=f"string literal for '{key}' next to a literal login/password (value redacted)",
                      guard="login name or password written in source together with its counterpart",
                      sink="credential pair", reason="The pair is a working login for anyone with the code. Read both from env vars or a secret manager."))
    elif key and CRED_CONFIG_KEY_RE.match(key) and p.type == "pair" and _in_call_args(p):
        out.append(_f("HARDCODED_SECRET", node, "low", confidence=0.5,
                      source=f"string literal for '{key}' in a client/auth configuration (value redacted)",
                      guard="credential written in source instead of read from the environment / a secret store",
                      sink="credential passed to a client or auth API",
                      reason="Anyone with the code (repo, package, bundle) gets the credential. Read it from an env var or a secret manager."))
    elif p is not None and p.type == "arguments" and p.parent is not None and p.parent.type == "call_expression":
        recv, fname = callee(p.parent, ctx.src)
        args = [a for a in p.named_children]
        idx = next((i for i, a in enumerate(args) if a.id == node.id), -1)
        if (fname == "auth" and idx in {1, 3}) or (re.match(r"(?i)^(?:basicAuth|loginWith\w*Password|loginWith\w*Secret)$", fname)
                                                     and idx == 1):
            out.append(_f("HARDCODED_SECRET", node, "low", confidence=0.5,
                          source=f"string literal passed as the password/token of {fname}() (value redacted)",
                          guard="credential written in source instead of read from the environment / a secret store",
                          sink=f"auth call ({fname})",
                          reason="Anyone with the code gets the credential. Read it from an env var or a secret manager."))


def _literal_pair_in_scope(node, ctx: Ctx) -> bool:
    """The function around `node` declares both a user-name and a password variable from string literals."""
    fn = enclosing(node, FUNCTION_LIKE)
    text = node_text(fn, ctx.src) if fn is not None else ctx.code
    return bool(re.search(r"(?i)\b(?:const|let|var)\s+user(?:name)?\s*=\s*['\"][^'\"]{3,}['\"]", text)) and \
        bool(re.search(r"(?i)\b(?:const|let|var)\s+pass(?:word)?\s*=\s*['\"][^'\"\s]{6,}['\"]", text))


CRED_CONFIG_KEY_RE = re.compile(r"^(?:password|passwd|pass|pwd|secret|clientSecret|client_secret|secretAccessKey|"
                                r"storageAccessKey|apiKey|api_key|token|bearer|accessToken|access_token)$")


def _in_call_args(pair) -> bool:
    """The pair sits in an object literal that is (possibly nested in) an argument of a call / new expression."""
    n = pair.parent
    while n is not None and n.type in {"object", "pair"}:
        n = n.parent
    return n is not None and n.type == "arguments"


def _looks_secret(val: str) -> bool:
    if len(val) < 8 or PLACEHOLDER_RE.match(val) or re.search(r"\s", val) or len(set(val)) <= 4 or \
            CSS_SELECTOR_RE.fullmatch(val):
        return False
    if re.match(r"(?i)^(?:https?://|/|\.)", val) or re.search(r"(?i)placeholder|example|dummy|redacted|changeme", val):
        return False
    if re.fullmatch(r"[a-z]+(?:[_.-][a-z]+)*", val) or re.fullmatch(r"[A-Z]+(?:_[A-Z]+)*", val):
        return False  # column / field / constant names: access_token, client_secret, TOKEN_PLACEHOLDER
    if re.search(r"(?i)(?:^|[_.-])(?:test|demo|fake|mock|sample|local)(?:[_.-]|$)", val) or re.search(r"[_.-]$", val):
        return False  # test credentials and key prefixes ('n8n_api_')
    parts = re.split(r"[_.-]", val)
    if len(parts) >= 2 and all(re.fullmatch(r"[A-Za-z]+\d?[A-Za-z]*", x) and len(x) <= 12 for x in parts):
        return False  # readable identifier / env var name ('N8N_LICENSE_ACTIVATION_KEY'), not random material
    if not val.isascii() or not re.search(r"\d", val):
        return False  # UI labels and translations ('Contraseña', 'API-Schlüssel') have no digits
    return True


def _in_example(node, ctx) -> bool:
    p = node.parent
    while p is not None:
        if p.type == "pair" and node_text(p.child_by_field_name("key"), ctx.src).strip("'\"") in {"example", "examples", "sample"}:
            return True
        if p.type == "decorator":
            return True
        p = p.parent
    return False


def _secret(node, kind, ctx):
    return _f("HARDCODED_SECRET", node, "high", source=f"string literal ({kind}, value redacted)",
              guard="credential embedded in source instead of environment / secret store",
              sink="source code, bundles and git history",
              reason="Anyone with repository, bundle or artifact access gets the credential; it stays in git history. Load it from process.env / a secret manager and rotate it.")


def _opt_in_expression(node, ctx) -> bool:
    """`flag === true && { rejectUnauthorized: false }` / `flag ? { rejectUnauthorized: false } : {}`."""
    p = node.parent
    for _ in range(4):
        if p is None:
            return False
        if p.type == "binary_expression":
            left = p.child_by_field_name("left")
            if left is not None and TLS_OPT_OUT_RE.search(node_text(left, ctx.src)):
                return True
        elif p.type == "ternary_expression":
            head = p.child_by_field_name("condition")
            if head is not None and TLS_OPT_OUT_RE.search(node_text(head, ctx.src)):
                return True
        p = p.parent
    return False


def _server_checks_client_cert(node, ctx) -> bool:
    """A TLS *server* with `requestCert: true` and rejectUnauthorized: false checks the client certificate itself."""
    obj = node.parent
    return obj is not None and obj.type == "object" and bool(
        re.search(r"\brequestCert\s*:\s*true\b", node_text(obj, ctx.src)))


def _consumed_hardened(node, ctx: Ctx, field: str) -> bool:
    """The literal at `node` is part of an options object that is handed on (variable / helper result) to calls in this file,
    and at every such call the value that actually arrives for `field` is NOT this literal (it was overwritten on the way)."""
    obj = node.parent
    if obj is None or (obj.parent is not None and obj.parent.type == "arguments"):
        return False  # an inline literal argument: nothing can change it
    here = line_of(node)
    seen = False
    for n in iter_nodes(ctx.root):
        if n.type not in {"call_expression", "new_expression"} or ctx.taint._local_callees(n):
            continue  # same-file helpers only pass the options along; the consumer is the library call
        for a in call_args(n):
            ua = unwrap(a)
            if ua is None or ua.type not in {"identifier", "call_expression", "member_expression"}:
                continue
            origin = ctx.taint.const_field(n, a, (field,))
            if not origin:
                continue
            seen = True
            if any(ln == here and v == "false" for v, ln in ctx.taint.lit_values(origin)):
                return False
    return seen


SESSION_COOKIE_RE = re.compile(r"(?i)sess|sid\b|^sid|token|auth|jwt|login|remember|refresh|connect\.sid")


def rule_cookie_flow(node, ctx: Ctx, out):
    """`reply.setCookie('sid', v, opts)` / `res.cookie('session', v, opts)` where `opts` is built in this file (literal, variable,
    helpers) and, once all its steps are applied, has no httpOnly or has httpOnly:false."""
    if node.type != "call_expression":
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if len(args) < 3 or not (name == "setCookie" or (name == "cookie" and re.search(r"(?i)\b(?:res|response|reply)\b", recv))):
        return
    if unwrap(args[2]) is not None and unwrap(args[2]).type == "object":
        return  # options written inline at the call are judged by the cookie-attribute rules; this rule follows options built elsewhere
    cname = ctx.taint.const_at(node, args[0])
    names = [v.strip("'\"`") for v, _ in ctx.taint.lit_values(cname)]
    if not names or not all(SESSION_COOKIE_RE.search(n) for n in names):
        return
    fields = ctx.taint.const_fields(node, args[2])
    if fields is None:
        return
    http_only = {v for v, _ in ctx.taint.lit_values(fields.get("httpOnly"))} if "httpOnly" in fields else set()
    if "httpOnly" in fields and http_only - {"false", "0"}:
        return  # set to true, or to a value computed at run time
    out.append(_f("INSECURE_COOKIE", node, "medium", source=f"cookie '{names[0]}' options: httpOnly " +
                  ("false" if http_only else "not set"), guard="session cookie readable from JavaScript",
                  sink="browser cookie", reason="Without httpOnly any XSS can read the session cookie; secure keeps it off plain HTTP."))


CONNECT_APIS = {"knex", "createConnection", "createPool", "createPoolCluster", "Pool", "Client", "Sequelize", "DataSource", "createClient",
                "Redis", "IORedis", "connect", "MongoClient", "Connection", "createDataSource", "Cluster"}


def rule_hardcoded_conn(node, ctx: Ctx, out):
    """A client / pool / ORM is created with connection settings that were assembled elsewhere in the file (constants,
    spreads, helpers) and, at the call, carry a string literal as the password."""
    if node.type not in {"call_expression", "new_expression"}:
        return
    recv, name = callee(node, ctx.src)
    args = call_args(node)
    if name not in CONNECT_APIS or not args or unwrap(args[0]) is None or unwrap(args[0]).type == "string":
        return
    fields = ctx.taint.const_fields(node, args[0], allow_unknown=True)  # a literal default ships with the code even if a caller may override it
    if not fields:
        return
    span = (node.start_byte, node.end_byte)
    for key, origin in sorted(fields.items()):
        if key.split(".")[-1].lower() not in {"password", "passwd", "pwd"}:
            continue
        for lit, ln in ctx.taint.lit_values(origin):
            if lit[:1] in "'\"`" and len(lit.strip("'\"`")) >= 1 and not re.search(r"\$\{|\{\{", lit) and                     not (node.start_point[0] + 1 <= ln <= node.end_point[0] + 1 and lit in {node_text(x, ctx.src) for x in iter_nodes(node) if x.type == "string"}):
                fallback = _is_fallback_literal(ctx, lit, ln)  # `opts.password || env.PW || 'root'`: still shipped with the code
                out.append(_f("HARDCODED_SECRET", node, "high",
                              source=f"{name}(...): '{key}' is a string literal defined at line {ln} (value redacted)" +
                              (" and used as the default when no configuration is given" if fallback else ""),
                              guard="database / service password embedded in source", sink="connection settings",
                              reason="The password ships with the code and every clone of the repository. Read it from the environment or a secret store."))
                return


def _is_fallback_literal(ctx: Ctx, lit: str, line: int) -> bool:
    """The string literal at `line` is the right-hand side of `||` / `??` (a default used when nothing is configured)."""
    for n in iter_nodes(ctx.root):
        if n.type == "string" and n.start_point[0] + 1 == line and node_text(n, ctx.src) == lit:
            par = n.parent
            if par is not None and par.type == "binary_expression" and par.child_by_field_name("right") == n and                     node_text(par.child_by_field_name("operator"), ctx.src) in {"||", "??"}:
                return True
    return False


def _hardened_before_use(node, ctx: Ctx, field: str) -> bool:
    """The object literal holding `field: <insecure>` is bound to a variable, and a later unconditional statement in the same
    function overwrites `<variable>.<field>` with something other than the insecure literal (so what reaches the client /
    agent is the hardened value)."""
    obj = node.parent
    holder = obj.parent if obj is not None else None
    while holder is not None and holder.type in {"parenthesized_expression", "as_expression", "satisfies_expression"}:
        holder = holder.parent
    var = None
    if holder is not None and holder.type == "variable_declarator":
        var = node_text(holder.child_by_field_name("name"), ctx.src)
    elif holder is not None and holder.type == "assignment_expression":
        var = node_text(holder.child_by_field_name("left"), ctx.src)
    if not var or not re.fullmatch(r"[\w.$]+", var):
        return False
    scope = ctx.taint.scope_of(node)
    body = scope.child_by_field_name("body") or scope if scope is not None else None
    if body is None:
        return False
    target = f"{var}.{field}"
    for n in iter_nodes(body, FUNCTION_LIKE):
        if n.type == "assignment_expression" and n.start_byte > holder.end_byte and                 re.sub(r"\s+", "", node_text(n.child_by_field_name("left"), ctx.src)) == target and                 not ctx.taint._conditional(n):
            right = ctx.taint.const_at(n, n.child_by_field_name("right"))
            if "false" not in {v for v, _ in ctx.taint.lit_values(right)} or not right:
                return True
    return False


def _assigned_later(node, ctx: Ctx, target: str) -> bool:
    """A later unconditional statement of the same function assigns `target` something other than false."""
    scope = ctx.taint.scope_of(node)
    body = (scope.child_by_field_name("body") or scope) if scope is not None else None
    for n in iter_nodes(body, FUNCTION_LIKE) if body is not None else []:
        if n.type == "assignment_expression" and n.start_byte > node.end_byte and                 re.sub(r"\s+", "", node_text(n.child_by_field_name("left"), ctx.src)) == target and not ctx.taint._conditional(n)                 and node_text(n.child_by_field_name("right"), ctx.src).strip() != "false":
            return True
    return False


def _preference_cookie_call(obj, ctx: Ctx) -> bool:
    """`obj` is the inline options of `res.cookie('theme', v, {...})` / `setCookie` / `cookies.set` whose name is a string literal
    that names no session / auth cookie (UI preference): its flags do not protect a credential."""
    if obj is None or obj.type != "object" or obj.parent is None or obj.parent.type != "arguments":
        return False
    call = obj.parent.parent
    if call is None or call.type != "call_expression":
        return False
    recv, name = callee(call, ctx.src)
    if not (name in {"cookie", "setCookie"} or (name == "set" and recv.split(".")[-1] == "cookies")):
        return False
    args = call_args(call)
    first = unwrap(args[0]) if args else None
    if first is None or first.type != "string" or not any(a.id == obj.id for a in args[1:]):
        return False
    cname = node_text(first, ctx.src).strip("'\"`")
    return bool(cname) and not SESSION_COOKIE_RE.search(cname) and not re.search(r"(?i)csrf|xsrf|user|id$|key|secret|pass|cred", cname)


def rule_props(node, ctx: Ctx, out):
    """Object-literal security settings: rejectUnauthorized:false, insecure cookies."""
    if node.type == "pair":
        key = node_text(node.child_by_field_name("key"), ctx.src).strip("'\"")
        val = node_text(node.child_by_field_name("value"), ctx.src).strip()
        if key == "rejectUnauthorized" and val != "false" and node.child_by_field_name("value").type in {"identifier", "member_expression", "call_expression", "unary_expression", "ternary_expression"}:
            lit = ctx.taint.const_at(node, node.child_by_field_name("value"))  # rejectUnauthorized: allowSelfSigned (const false)
            vals = {v for v, _ in ctx.taint.lit_values(lit)}
            if vals == {"false"} and not _hardened_before_use(node, ctx, key):
                out.append(_f("CERT_VALIDATION_DISABLED", node, "high", source=f"rejectUnauthorized: {short(val, 30)} (always false)",
                              guard="TLS certificate not validated", sink="outbound TLS connection",
                              reason="Anyone on the network path can impersonate the server and read or change the traffic, including credentials."))
            return
        if key == "rejectUnauthorized" and val == "false" and (_hardened_before_use(node, ctx, key) or _consumed_hardened(node, ctx, key)):
            return
        if key == "rejectUnauthorized" and val == "false":
            cond = enclosing(node, {"if_statement", "ternary_expression"})
            head = cond.child_by_field_name("condition") if cond is not None else None
            low = cond is not None and (DEV_GUARD_RE.search(node_text(cond, ctx.src)[:200])
                                        or (head is not None and TLS_OPT_OUT_RE.search(node_text(head, ctx.src))))
            low = low or _opt_in_expression(node, ctx) or _server_checks_client_cert(node, ctx)
            out.append(_f("CERT_VALIDATION_DISABLED", node, "low" if low else "high", source="rejectUnauthorized: false",
                          guard="TLS certificate not validated", sink="outbound TLS connection",
                          reason="Anyone on the network path can impersonate the server and read or change the traffic, including credentials."))
        elif key in {"secure", "httpOnly"} and val == "false":
            obj = node.parent
            ctxt = node_text(enclosing(node, {"call_expression", "pair", "variable_declarator"}) or obj, ctx.src)[:400]
            if not re.search(r"(?i)cookie|session", ctxt):
                return
            if key == "httpOnly" and not re.search(r"(?i)session|token|auth|jwt|sid|refresh", ctxt):
                return
            pref = _preference_cookie_call(obj, ctx)  # named UI-preference cookie: kept as a low note, the name may still hide a credential
            out.append(_f("INSECURE_COOKIE", node, "low" if pref else "medium", source=f"cookie option {key}: false",
                          guard=("cookie sent over plain HTTP" if key == "secure" else "auth/session cookie readable from JavaScript"),
                          sink="browser cookie", reason="secure:false leaks the session over HTTP; httpOnly:false on a session cookie lets any XSS steal it."))
    elif node.type == "assignment_expression":
        left = node_text(node.child_by_field_name("left"), ctx.src).replace(" ", "")
        right = node_text(node.child_by_field_name("right"), ctx.src).strip("'\"` ")
        if left.endswith(".rejectUnauthorized") and right == "false" and not ctx.taint._conditional(node) and                 not _assigned_later(node, ctx, left):
            out.append(_f("CERT_VALIDATION_DISABLED", node, "high", source=f"{left} = false", guard="TLS certificate not validated",
                          sink="outbound TLS connection",
                          reason="Anyone on the network path can impersonate the server and read or change the traffic, including credentials."))
        if left.endswith("NODE_TLS_REJECT_UNAUTHORIZED") and right == "0":
            out.append(_f("CERT_VALIDATION_DISABLED", node, "high", source="NODE_TLS_REJECT_UNAUTHORIZED = '0'",
                          guard="TLS validation disabled for the whole process", sink="every outbound TLS connection",
                          reason="Every HTTPS call in the process accepts forged certificates."))


def analyze(root, src: bytes, i18n: bool = False, **_) -> list[dict]:
    ctx = Ctx(root, src)
    ctx.is_i18n = i18n
    out: list[dict] = []
    code = ctx.code
    has = {
        "cmd": bool(ctx.cp_ns or ctx.cp_fns),
        "cmd2": bool(ctx.cp_promised_fns or ctx.cp_promised_ns or ctx.xlib_ns or ctx.xlib_fns or "require(" in code),
        "sql": bool(SQL_KEYWORD_RE.search(code)) or bool(set(re.findall(r"(\w+)\s*\(", code)) & SQL_METHODS) or "literal(" in code,
        "sqlc": "graphql" in code.lower() or "aws-sdk" in code,
        "mongo": any(f".{m}(" in code for m in MONGO_METHODS),
        "fs": bool(ctx.fs_ns or ctx.fs_fns or ctx.dirlib_ns or ctx.dirlib_fns or ctx.pathlib_ns or ctx.cp_ns or ctx.cp_fns) or "sendFile" in code or "download(" in code or "Bun." in code or "Deno." in code
              or "require(" in code or ".pdf(" in code or ".screenshot(" in code,
        "http": any(k in code for k in ("WebSocket", "new ws(", "EventSource", "fetch(", "axios", "got(", "got.", "http.", "https.", "needle", "superagent", "ky(", "ky.", "request(",
                                        "fromURL(", ".goto(", ".navigate(")),
        "redirect": "redirect" in code or "location" in code or "Redirect" in code,
        "html": any(k in code for k in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "dangerouslySetInnerHTML", ".send(", ".write(", ".end(", "bypassSecurityTrust",
                                        ".html(", "$(", "jQuery(", ".append(", ".replaceWith(",
                                        "createContextualFragment", "trustAs", "text/html", "JSDOM", "setAttribute", "importScripts",
                                        "Worker(", ".attr(", "history", "router")),
        "merge": bool(ctx.lodash_ns or ctx.lodash_fns) or "merge" in code or "extend(" in code,
    }
    if os.environ.get("VETGATE_NO_PREFILTER"):  # test hook: every rule runs on every node (findings must not change)
        has = {k: True for k in has}
    xfile_rule = None
    if ctx.taint.xf is not None:  # imports project files: a call may hand request data to a sink in another file
        from .xfile import rule_xfile as xfile_rule
    for n in iter_nodes(root):
        t = n.type
        if t in {"call_expression", "new_expression"}:
            if xfile_rule is not None:
                xfile_rule(n, ctx, out)
            if has["cmd"]:
                rule_cmd(n, ctx, out)
            if has["cmd2"]:
                rule_cmd_libs(n, ctx, out)
            rule_code_injection(n, ctx, out)
            if has["sql"]:
                rule_sql(n, ctx, out)
            if has["sqlc"]:
                rule_sql_clients(n, ctx, out)
            if has["mongo"]:
                rule_nosql(n, ctx, out)
            if has["fs"]:
                rule_path(n, ctx, out)
            if has["http"]:
                rule_ssrf(n, ctx, out)
            if has["redirect"]:
                rule_redirect(n, ctx, out)
            if has["html"]:
                rule_xss_response(n, ctx, out)
                rule_dom_xss(n, ctx, out)
                if t == "new_expression":
                    rule_xss_extra(n, ctx, out)
            if has["merge"]:
                rule_proto_pollution(n, ctx, out)
            rule_weak_crypto(n, ctx, out)
            rule_random(n, ctx, out)
            rule_logs(n, ctx, out)
            rule_exception_flow(n, ctx, out)
            rule_cookie_flow(n, ctx, out)
            rule_hardcoded_conn(n, ctx, out)
            rule_mass_assignment(n, ctx, out)
            rule_cors(n, ctx, out)
            rule_jwt(n, ctx, out)
        elif t == "assignment_expression":
            if has["html"] or has["redirect"]:
                rule_dom_xss(n, ctx, out)
            rule_proto_pollution(n, ctx, out)
            rule_props(n, ctx, out)
            if "Math.random" in code:
                rule_random_flow(n, ctx, out)
        elif t == "return_statement":
            rule_xss_return(n, ctx, out)
            if has["redirect"]:
                rule_redirect_return(n, ctx, out)
        elif t == "variable_declarator":
            if "Math.random" in code:
                rule_random_flow(n, ctx, out)
        elif t == "jsx_attribute":
            rule_dom_xss(n, ctx, out)
        elif t == "catch_clause" or t in {"arrow_function", "function_expression", "function", "function_declaration",
                                          "method_definition"}:
            rule_exception_leak(n, ctx, out)
        elif t in STRING_NODES:
            rule_secrets(n, ctx, out)
        elif t == "pair":
            rule_props(n, ctx, out)
            if has["sqlc"]:
                rule_sql_clients(n, ctx, out)
            if has["html"] or "dangerouslySetInnerHTML" in code:
                rule_xss_extra(n, ctx, out)
    return out


# ---- sink-specific sanitizers: each rule declares which kind of sink it reports; a value cleaned for another kind stays tainted
RULE_SINK_KINDS = {"rule_cmd": "cmd", "rule_cmd_libs": "cmd", "rule_code_injection": "code", "rule_sql": "sql", "rule_sql_clients": "sql",
                   "rule_nosql": "nosql", "rule_path": "path", "rule_ssrf": "ssrf", "rule_redirect": "redirect", "rule_redirect_return": "redirect",
                   "rule_xss_response": "xss", "rule_xss_return": "xss", "rule_dom_xss": "xss", "rule_xss_extra": "xss"}


def _with_sink_kind(fn, kind):
    def wrapper(node, ctx, out):
        saved, saved_active = ctx.taint.sink_kind, ACTIVE_SINK["kind"]
        ctx.taint.sink_kind = ACTIVE_SINK["kind"] = kind
        try:
            return fn(node, ctx, out)
        finally:
            ctx.taint.sink_kind, ACTIVE_SINK["kind"] = saved, saved_active
    wrapper.__name__ = fn.__name__
    return wrapper


for _name, _kind in RULE_SINK_KINDS.items():
    if _name in globals():
        globals()[_name] = _with_sink_kind(globals()[_name], _kind)
