"""PHP security rules (baseline set). Taint comes from common.TaintAnalyzer (single file, per function)."""
import re

from ...core import make_finding, short
from ..nodejs.security import (CONN_URI_RE, CSS_SELECTOR_RE, NOT_SENSITIVE_RE, PLACEHOLDER_RE, PROVIDER_PATTERNS,
                               RANDOM_BENIGN_RE, RANDOM_SECURITY_RE, SECRET_KEY_RE, SECRET_SUFFIX_RE, SENSITIVE_NAME_RE,
                               SQL_KEYWORD_RE, _looks_secret)
from .common import (CALL_TYPES, CAST_KILL_RE, FUNCTION_LIKE, TaintAnalyzer, call_args, call_name, concat_parts,
                     enclosing, iter_nodes, line_of, node_text, scope_nodes, string_value, var_name)
from .optflow import OptFlow, allowed_classes_value, tls_value
from .taint import ParamFlow

MODULE = "php-security"

DB_RECV_RE = re.compile(r"(?i)db|pdo|conn|mysql|sql|wpdb|database|link|dbh|stmt|connection|^DB$")
SQL_FUNCS = {"mysqli_query": -1, "mysql_query": 0, "mysqli_multi_query": -1, "mysqli_real_query": -1,
             "pg_query": -1, "pg_send_query": -1, "sqlite_query": -1, "mssql_query": 0, "odbc_exec": -1,
             "db2_exec": -1, "oci_parse": -1, "mysqli_prepare": -1}
SQL_METHODS = {"query", "exec", "prepare", "multi_query", "real_query", "get_results", "get_var", "get_row",
               "get_col", "unprepared", "statement", "select", "insert", "update", "delete", "raw", "whereRaw",
               "selectRaw", "orderByRaw", "havingRaw", "groupByRaw", "fromRaw", "executeQuery", "executeStatement",
               "fetchAll", "fetchAssociative", "fetchOne", "fetchAllAssociative", "createQuery", "createNativeQuery"}
LARAVEL_RAW = {"raw", "whereRaw", "selectRaw", "orderByRaw", "havingRaw", "groupByRaw", "fromRaw", "unprepared",
               "statement", "select", "insert", "update", "delete"}
CMD_FUNCS = {"exec", "system", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"}
FILE_FUNCS = {"file_get_contents", "fopen", "readfile", "unlink", "file", "file_put_contents", "copy", "rename",
              "opendir", "scandir", "rmdir", "mkdir", "parse_ini_file", "highlight_file", "show_source",
              "fpassthru", "move_uploaded_file", "touch", "glob", "simplexml_load_file", "gzopen", "readgzfile",
              "imagecreatefromjpeg", "imagecreatefrompng", "imagecreatefromgif", "imagecreatefromwebp",
              "getimagesize", "exif_read_data", "md5_file", "sha1_file", "hash_file", "symlink", "link",
              "chmod", "tempnam"}
FS_FACADES = {"Storage", "File"}
FS_FACADE_METHODS = {"download", "get", "delete", "put", "readStream", "file", "response", "path", "exists", "copy",
                     "move", "append", "prepend", "lines", "makeDirectory", "deleteDirectory", "putFile", "putFileAs",
                     "writeStream", "size", "mimeType", "lastModified", "files", "allFiles", "directories"}
FS_OBJ_METHODS = {"read", "readStream", "write", "writeStream", "delete", "copy", "move", "mimeType", "fileSize",
                  "listContents", "deleteDirectory", "createDirectory"}
FS_OBJ_RECV_RE = re.compile(r"(?i)filesystem|flysystem|\bdisk\b|storage")
URLISH_RE = re.compile(r"(?i)url|uri|link|endpoint|href|feed|remote|webhook|callback|website|domain|proxy")
STORAGE_METHODS = {"download", "get", "delete", "put", "readStream", "file"}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "request", "send", "requestAsync", "getAsync",
                "postAsync"}
HTTP_RECV_RE = re.compile(r"(?i)client|guzzle|http")
OUTPUT_SAFE = {"htmlspecialchars", "htmlentities", "e", "esc_html", "esc_attr", "esc_url", "json_encode",
               "intval", "wp_kses", "wp_kses_post", "strip_tags", "number_format"}
LOG_FUNCS = {"error_log", "syslog", "logger", "info", "debug", "warning", "error", "notice", "critical", "alert",
             "emergency", "log"}
LOG_RECV_RE = re.compile(r"(?i)^(?:Log|\\?Illuminate\\Support\\Facades\\Log|\$(?:this->)?(?:logger|log)|logger\(\)|"
                         r"\$(?:this->)?container->get\(['\"]logger['\"]\))$")
WEAK_HASH = {"md5", "sha1"}
PASSWORD_RE = re.compile(r"(?i)passw|\bpwd\b|\$pwd|pass\b|\$pass\b")
RANDOM_FUNCS = {"rand", "mt_rand", "uniqid", "lcg_value", "str_shuffle", "array_rand", "shuffle"}
TRACE_METHODS = {"getTraceAsString", "getTrace"}
CONFIG_GUARD_RE = re.compile(r"(?i)verify|insecure|ssl|tls|cert|option|config|setting")
I18N_PATH_RE = re.compile(r"(?i)/(?:lang|langs|languages|locales?|translations?|i18n)/")
DEV_GUARD_RE = re.compile(r"(?i)APP_DEBUG|app\.debug|WP_DEBUG|isDebug|debug\s*\)|environment\(|isLocal|ENV")


def _f(rule, node, sev, **kw):
    if ("checked by guard helper" in str(kw.get("source", "")) or "queue job argument" in str(kw.get("source", ""))) \
            and sev in {"high", "medium"}:
        sev = "low"  # an unrecognised same-file validator ran between the source and this sink
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


class Ctx:
    def __init__(self, root, src: bytes, i18n: bool = False, receiver_state: bool = False):
        self.root, self.src, self.i18n = root, src, i18n
        self.t = TaintAnalyzer(root, src, receiver_state=receiver_state)
        self.code = src.decode("utf-8", errors="ignore")
        self._param = None

    def param_flow(self, node, kind=None) -> str | None:
        """Description when the value comes from a parameter of the enclosing function (no request data needed)."""
        if self._param is None:
            self._param = ParamFlow(self.root, self.src)
        f = self._param.fact_of(node, kind)  # a bare pass-through (leading) is a wrapper, not an injection
        return f[0] if f and not f[1] else None

    def text(self, n) -> str:
        return node_text(n, self.src)


def _is_sqlish(ctx, arg) -> bool:
    for p in concat_parts(arg):
        if p.type in {"string_content", "string"} and SQL_KEYWORD_RE.search(ctx.text(p) + " "):
            return True
    return False


def _sql(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression" and name in SQL_FUNCS and args:
        target = args[SQL_FUNCS[name]] if SQL_FUNCS[name] < len(args) else args[-1]
    elif n.type != "function_call_expression" and name in SQL_METHODS and args:
        static_db = n.type == "scoped_call_expression" and recv == "DB"
        if name in LARAVEL_RAW and not (static_db or name.endswith("Raw") or name == "raw"):
            if not (DB_RECV_RE.search(recv) and _is_sqlish(ctx, args[0])):
                return
        elif not (static_db or name.endswith("Raw") or DB_RECV_RE.search(recv) or _is_sqlish(ctx, args[0])):
            return
        target = args[0]
    if target is None or target.type in {"string"}:
        return
    src = ctx.t.taint_of(target, "sql")
    if src:
        out.append(_f("SQL_INJ", n, "high", source=src, guard="no prepared statement / bound parameter",
                      sink=f"{recv + '->' if recv else ''}{name}()",
                      reason="Request data concatenated or interpolated into SQL text lets an attacker change the "
                             "query. Use prepared statements with bound parameters (PDO ?/:name, $wpdb->prepare, "
                             "query builder bindings)."))


def _cmd(ctx, n, recv, name, args, out):
    src = None
    sink = f"{name}()"
    if n.type == "function_call_expression" and name in CMD_FUNCS and args:
        # proc_open() / popen() with an argument array do not go through a shell
        src = ctx.t.whole_taint_of(args[0], "cmd") if name == "proc_open" else ctx.t.taint_of(args[0], "cmd")
    elif n.type == "scoped_call_expression" and recv.lstrip("\\").rsplit("\\", 1)[-1] == "Process" and \
            name in {"fromShellCommandline", "run", "command"} and args:
        src = ctx.t.whole_taint_of(args[0])
        sink = f"Process::{name}()"
    elif n.type == "object_creation_expression" and args and ctx.text(n.named_children[0]).lstrip("\\").rsplit(
            "\\", 1)[-1] == "Process" and args[0].type != "array_creation_expression":
        src = ctx.t.whole_taint_of(args[0])  # an array command line is executed without a shell
        sink = "new Process()"
    if src:
        out.append(_f("CMD_INJ", n, "high", source=src, guard="no escapeshellarg()", sink=sink,
                      reason="Request data in a shell command allows command injection. Avoid the shell "
                             "(proc_open with an argument array) or wrap each argument in escapeshellarg()."))


def _code(ctx, n, name, args, out):
    if n.type != "function_call_expression" or not args:
        return
    if name in {"eval", "assert", "create_function"}:
        src = next((s for s in (ctx.t.taint_of(a, "code") for a in args) if s), None)
        if src or name == "create_function":
            out.append(_f("CODE_INJECTION", n, "high" if src else "medium", source=src or "create_function()",
                          guard="code built from a string at runtime", sink=f"{name}()",
                          reason="Evaluating strings as PHP code runs whatever the input contains. Use a lookup "
                                 "table or closures instead."))
    elif name in {"preg_replace", "preg_filter"}:
        pat = string_value(args[0], ctx.src)
        closing = {"(": ")", "[": "]", "{": "}", "<": ">"}
        end = pat.rfind(closing.get(pat[0], pat[0])) if pat and not pat[0].isalnum() else 0
        flags = pat[end + 1:] if end > 0 else ""
        if re.fullmatch(r"[a-zA-Z]*", flags) and "e" in flags:
            out.append(_f("CODE_INJECTION", n, "medium", source=f"pattern {short(pat, 40)}",
                          guard="/e modifier evaluates the replacement as PHP", sink=f"{name}()",
                          reason="The /e modifier evals the replacement; use preg_replace_callback()."))


def _path(ctx, n, recv, name, args, out):
    target = None
    short_recv = recv.replace(" ", "")
    if n.type == "function_call_expression" and name in FILE_FUNCS and args:
        target = args[-1] if name == "move_uploaded_file" else args[0]
        if name == "file_get_contents" and (string_value(args[0], ctx.src) or "").startswith("php://"):
            return
    elif n.type == "scoped_call_expression" and recv.lstrip("\\").rsplit("\\", 1)[-1] in FS_FACADES and \
            name in FS_FACADE_METHODS and args:
        target = args[0]
    elif n.type == "member_call_expression" and name in {"download", "file"} and \
            re.match(r"(?:\\?response\(\)|\$this->response|\$response)$", short_recv) and args:
        target = args[0]
    elif n.type == "member_call_expression" and name in {"file", "download"} and short_recv == "$this" and args:
        target = args[0]  # Symfony AbstractController::file()
    elif n.type == "member_call_expression" and name in FS_OBJ_METHODS and args and \
            (FS_OBJ_RECV_RE.search(short_recv) or re.search(r"::disk\(", short_recv)):
        target = args[0]
    elif n.type == "member_call_expression" and re.match(r"Storage::disk\(", short_recv) and \
            name in FS_FACADE_METHODS and args:
        target = args[0]
    elif n.type == "object_creation_expression" and args:
        cls = ctx.text(n.named_children[0]).lstrip("\\").rsplit("\\", 1)[-1] if n.named_children else ""
        if cls in {"BinaryFileResponse", "SplFileObject", "SplFileInfo"}:
            target = args[0]
    if target is None:
        return
    lead = concat_parts(target)
    if lead and lead[0].type in {"string_content", "string"} and             re.match(r"(?i)['\"]?https?://", ctx.text(lead[0])):
        return  # URL: SSRF rule
    src = ctx.t.whole_taint_of(target, "path") if name in {"download", "file"} else ctx.t.taint_of(target, "path")
    if src:
        sev = "low" if _files_name_only(ctx, target, src) else "high"
        out.append(_f("PATH_TRAVERSAL", n, sev, source=src, guard="no basename() / realpath() prefix check",
                      sink=f"{name}()" if n.type != "object_creation_expression" else f"new {cls}()",
                      reason="Request data in a file path lets ../ sequences reach files outside the intended "
                             "folder. Use basename() or resolve with realpath() and check the base directory."))


def _files_name_only(ctx, target, src) -> bool:
    """The only request data in the path is the `name` of an uploaded file: PHP strips directory parts from it, so
    it cannot traverse on its own (`type`, `full_path` and the other superglobals are fully client-controlled)."""
    if not str(src).startswith("$_FILES"):
        return False
    keys = []
    for x in iter_nodes(target):
        if x.type == "variable_name" and ctx.text(x) in {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE"}:
            return False
        if x.type == "subscript_expression" and len(x.named_children) > 1 and                 ctx.text(x.named_children[0]).startswith("$_FILES["):
            keys.append(string_value(x.named_children[1], ctx.src))
    if not keys:  # `$f = $_FILES['up']; ... $f['name']`
        keys = [string_value(x.named_children[1], ctx.src) for x in iter_nodes(target)
                if x.type == "subscript_expression" and len(x.named_children) > 1]
    return bool(keys) and all(k == "name" for k in keys)


def _include(ctx, n, out):
    kids = n.named_children
    if not kids:
        return
    src = ctx.t.taint_of(kids[0], "path")
    if src:
        kw = ctx.text(n).split("(")[0].split()[0]
        out.append(_f("PATH_TRAVERSAL", n, "high", source=src, guard="included path built from request data",
                      sink=kw, reason="Including a request-controlled path is local/remote file inclusion and runs "
                                      "arbitrary PHP. Map the input to a fixed list of files."))


def _ssrf(ctx, n, recv, name, args, out):
    target = None
    src = None
    if n.type == "function_call_expression":
        if name == "curl_init" and args:
            target = args[0]
        elif name == "curl_setopt" and len(args) >= 3 and ctx.text(args[1]) == "CURLOPT_URL":
            target = args[2]
        elif name == "curl_setopt_array" and len(args) >= 2:
            f = ctx.t.key_taint_of(args[1], "CURLOPT_URL", "ssrf")
            src = f[0] if f and f[1] else None
            target = args[1]
        elif name in {"file_get_contents", "fopen", "get_headers", "simplexml_load_file", "getimagesize", "copy"} \
                and args:
            lead = concat_parts(args[0])
            if lead and lead[0].type in {"string_content", "string"} and re.match(r"(?i)['\"]?https?://", ctx.text(lead[0])):
                target = args[0]
            elif name != "copy" and URLISH_RE.search(ctx.text(args[0]) + " " + (ctx.t.taint_of(args[0], "path") or "")):
                target = args[0]  # a url-named request value read straight from the network
        elif name in {"wp_remote_get", "wp_remote_post", "wp_remote_request", "wp_remote_head", "download_url"} and args:
            target = args[0]
    elif n.type == "object_creation_expression" and args:
        cls = ctx.text(n.named_children[0]).lstrip("\\").rsplit("\\", 1)[-1] if n.named_children else ""
        if cls == "SoapClient":
            target = args[0]
        elif cls == "Request" and len(args) >= 2 and re.fullmatch(
                r"(?i)['\"](?:get|post|put|patch|delete|head|options)['\"]", ctx.text(args[0]).strip()):
            target = args[1]  # PSR-7 / Guzzle request object
    elif name in HTTP_METHODS and args and (HTTP_RECV_RE.search(recv) or recv == "Http"):
        target = args[1] if name in {"request", "requestAsync"} and len(args) > 1 else args[0]
    if target is None:
        return
    src = src or ctx.t.leading_of(target, "ssrf")
    if src:
        out.append(_f("SSRF", n, "high", source=src, guard="request data controls the URL scheme/host",
                      sink=f"{name}()",
                      reason="The server fetches a URL the caller chooses: internal services and cloud metadata "
                             "(169.254.169.254) become reachable. Allow-list hosts."))


def _redirect(ctx, n, recv, name, args, out):
    target = None
    if n.type == "function_call_expression" and name == "header" and args:
        parts = concat_parts(args[0])
        if parts and parts[0].type in {"string_content", "string"} and \
                re.fullmatch(r"(?i)['\"]?\s*location:\s*['\"]?", ctx.text(parts[0])) and len(parts) > 1:
            src = ctx.t.leading_of(parts[1], "redirect")
            if src:
                out.append(_redir_f(n, src, "header('Location: ...')"))
        return
    if n.type == "function_call_expression" and name in {"redirect", "wp_redirect"} and args:
        target = args[0]
    elif name in {"to", "away"} and (recv.replace(" ", "") == "redirect()" or recv == "Redirect") and args:
        target = args[0]
    elif n.type == "member_call_expression" and name == "redirect" and args and \
            re.match(r"(?:\$this|\$response|\$this->response|\$this->redirector|\$redirector)$", recv.replace(" ", "")):
        target = args[0]  # Symfony / Yii / CodeIgniter / Laminas controller helpers
    elif n.type == "member_call_expression" and name in {"withHeader", "header", "setHeader", "addHeader"} and \
            len(args) >= 2 and (string_value(args[0], ctx.src) or "").lower() == "location":
        target = args[1]  # PSR-7 / Laravel response header
    elif n.type == "object_creation_expression":
        target = args[0] if args else None
    if target is not None:
        src = ctx.t.leading_of(target, "redirect")
        if src:
            out.append(_redir_f(n, src, f"{name}()"))


def _redir_f(n, src, sink):
    return _f("OPEN_REDIRECT", n, "medium", source=src, guard="redirect target not checked against an allow-list",
              sink=sink, reason="An attacker-controlled redirect sends users to a phishing site under your domain. "
                                "Redirect only to relative paths or allow-listed hosts.")


def _xss_expr(ctx, n, sink, out):
    src = ctx.t.taint_of(n, "xss")
    if src:
        out.append(_f("XSS_RAW_HTML", n, "high", source=src, guard="no htmlspecialchars()/e()", sink=sink,
                      reason="Request data echoed into HTML runs attacker script in the victim's browser. Escape "
                             "with htmlspecialchars($v, ENT_QUOTES) or a template engine that auto-escapes."))


def _xss_calls(ctx, n, recv, name, args, out):
    """HTML bodies built by framework response helpers (medium: the content type is not known)."""
    target = sink = None
    short_recv = recv.replace(" ", "")
    if n.type == "member_call_expression" and name == "write" and args and short_recv.endswith("getBody()"):
        target, sink = args[0], "response body write()"
    elif n.type == "member_call_expression" and name in {"setContent", "html"} and args and \
            re.match(r"(?:\$this->response|\$response|\$this)$", short_recv):
        target, sink = args[0], f"{name}()"
    elif n.type == "function_call_expression" and name in {"response", "wp_die"} and args:
        target, sink = args[0], f"{name}()"
    elif n.type == "object_creation_expression" and args and n.named_children:
        cls = ctx.text(n.named_children[0]).lstrip("\\").rsplit("\\", 1)[-1]
        if cls in {"Response", "HtmlResponse"}:
            target, sink = args[0], f"new {cls}()"
    if target is None:
        return
    src = ctx.t.whole_taint_of(target, "xss")
    if src:
        out.append(_f("XSS_RAW_HTML", n, "medium", source=src, guard="no htmlspecialchars()/e()", sink=sink,
                      reason="Request data written into an HTML response runs attacker script in the victim's "
                             "browser. Escape with htmlspecialchars($v, ENT_QUOTES) or return JSON."))


def _ldap(ctx, n, name, args, out):
    """ldap_search / ldap_list / ldap_read with a filter built from request data or from a parameter."""
    if n.type != "function_call_expression" or name not in {"ldap_search", "ldap_list", "ldap_read"} or len(args) < 3:
        return
    filt = args[2]
    if filt.type == "string":
        return
    src = ctx.t.taint_of(filt, "ldap")
    sev, conf = "high", 1.0
    if not src:
        src = ctx.param_flow(filt, "ldap")
        sev, conf = "medium", 0.7
    if src:
        out.append(_f("LDAP_INJ", n, sev, confidence=conf, source=src, guard="no ldap_escape() on the filter value",
                      sink=f"{name}()",
                      reason="A value concatenated into an LDAP filter can add clauses ((uid=*)(|(uid=*) and read or "
                             "authenticate as other entries. Escape each value with ldap_escape($v, '', "
                             "LDAP_ESCAPE_FILTER)."))


NUMERIC_FUNCS = {"intval", "floatval", "doubleval", "boolval", "is_numeric", "is_int", "is_float", "ctype_digit"}
ARITH_OPS = {"+", "-", "*", "/", "%", "**"}
ARITH_ASSIGN_OPS = {"+=", "-=", "*=", "/=", "%=", "**="}
NUMERIC_SETTYPE = {"int", "integer", "float", "double", "bool", "boolean"}


def _numeric_cast(node, src) -> bool:
    return node.type == "cast_expression" and bool(CAST_KILL_RE.match(node_text(node, src)))


def _numeric_only(ctx, call) -> bool:
    """The unserialize() result is reduced to int / float / bool before anything reads it: `(int) unserialize(..)`,
    `$v = unserialize(..); $v = (int) $v;`, intval / floatval / settype($v, 'int'). Such a value cannot carry an
    injection payload into any sink (SQL, HTML, shell...), unlike one that was merely escaped for a single context.
    The object-injection risk of unserialize() itself remains, which is why the rule stays on at low."""
    src = ctx.src
    p = call.parent
    if p is not None and _numeric_cast(p, src):
        return True
    if p is None or p.type != "assignment_expression" or p.child_by_field_name("right") is None or             p.child_by_field_name("right").id != call.id:
        return False
    var = var_name(p.child_by_field_name("left"), src)
    stmt = p.parent
    sc = enclosing(call, FUNCTION_LIKE - {"arrow_function"})
    if var is None or stmt is None or stmt.type != "expression_statement":
        return False
    seen = False
    for v in scope_nodes(sc if sc is not None else ctx.root):
        if v.type != "variable_name" or v.start_byte < stmt.end_byte or node_text(v, src) != var:
            continue
        verdict = _numeric_read(v, var, src)
        if verdict is None:
            return False
        seen = True
        if verdict == "stop":
            return True
    return seen


def _numeric_read(v, var, src) -> str | None:
    """'stop' (the variable now holds a number / is overwritten), 'ok' (read as a number only), None (any other use)."""
    p = v.parent
    if p is not None and p.type == "parenthesized_expression":
        p = p.parent
    if p is None:
        return None
    if _numeric_cast(p, src):
        a = p.parent
        return "stop" if a is not None and a.type == "assignment_expression" and             var_name(a.child_by_field_name("left"), src) == var else "ok"
    if p.type == "augmented_assignment_expression" and p.child_by_field_name("left") is not None and             p.child_by_field_name("left").id == v.id:
        op = p.child_by_field_name("operator")
        return "stop" if op is not None and op.type in ARITH_ASSIGN_OPS else None  # `$v += 0` coerces to a number
    if p.type == "binary_expression":  # `$v + 0`, `$v * 1`: arithmetic always yields a number
        op = p.child_by_field_name("operator")
        if op is not None and op.type in ARITH_OPS:
            a = p.parent
            return "stop" if a is not None and a.type == "assignment_expression" and                 var_name(a.child_by_field_name("left"), src) == var else "ok"
        return None
    if p.type == "argument":
        call = p.parent.parent if p.parent is not None else None
        if call is not None and call.type == "function_call_expression":
            name = call_name(call, src)[1].lower()
            args = call_args(call)
            if name in NUMERIC_FUNCS:
                a = call.parent
                return "stop" if a is not None and a.type == "assignment_expression" and                     var_name(a.child_by_field_name("left"), src) == var else "ok"
            if name == "settype" and len(args) > 1 and args[0].id == v.id and                     (string_value(args[1], src) or "").lower() in NUMERIC_SETTYPE:
                return "stop"
        return None
    if p.type == "assignment_expression" and p.child_by_field_name("left") is not None and             p.child_by_field_name("left").id == v.id:
        right = p.child_by_field_name("right")
        return "ok" if right is not None and var in node_text(right, src) else None  # overwritten: not provably numeric
    return None


def _deser(ctx, n, name, args, out):
    if n.type == "function_call_expression" and name in {"unserialize", "maybe_unserialize"} and args:
        if len(args) > 1 and OptFlow(ctx.src, "allowed_classes", allowed_classes_value).argument_is_safe(args[1]):
            return  # the options value that reaches the call sets allowed_classes (checked on the AST)
        src = ctx.t.taint_of(args[0], "deser")
        if src:
            numeric = _numeric_only(ctx, n)
            out.append(_f("INSECURE_DESERIALIZATION", n, "low" if numeric else "high", source=src,
                          guard=("result is cast to a number before any use (objects are still instantiated)"
                                 if numeric else "no ['allowed_classes' => false]"), sink="unserialize()",
                          reason="unserialize() of request data instantiates arbitrary classes (POP gadget chains "
                                 "reach code execution). Use json_decode() or pass ['allowed_classes' => false]."))


def _cert(ctx, n, name, args, out):
    if name == "curl_setopt" and len(args) >= 3:
        opt, val = ctx.text(args[1]), ctx.text(args[2]).lower()
        if opt in {"CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST"} and val in {"false", "0"}:
            if not _conditional_opt_out(ctx, n):
                out.append(_cert_f(n, f"{opt} = {val}"))


def _cert_laravel(ctx, n, recv, name, args, out):
    """Laravel HTTP client: `Http::withoutVerifying()` and `withOptions(['verify' => false])` (the latter is caught
    by the array-pair check) turn certificate validation off for every request of the chain."""
    if name == "withoutVerifying" and not args and (recv.rsplit("\\", 1)[-1] in {"Http", "Http::"} or
                                                     n.type == "member_call_expression"):
        if not _conditional_opt_out(ctx, n):
            out.append(_cert_f(n, "Http::withoutVerifying()"))


def _conditional_opt_out(ctx, n) -> bool:
    """Inside `if ($options['verify'] === false)` / a debug or env check: a caller-chosen switch, not a hardcode."""
    p = n.parent
    while p is not None and p.type not in FUNCTION_LIKE:
        if p.type in {"if_statement", "else_if_clause", "conditional_expression"}:
            cond = p.child_by_field_name("condition") or (p.named_children[0] if p.named_children else None)
            if cond is not None and (CONFIG_GUARD_RE.search(ctx.text(cond)) or DEV_GUARD_RE.search(ctx.text(cond))):
                return True
        p = p.parent
    return False


def _cert_f(n, what):
    return _f("CERT_VALIDATION_DISABLED", n, "high", source=what, guard="TLS certificate validation turned off",
              sink="HTTPS connection", reason="Without certificate checks any network attacker can read and alter "
                                              "the traffic (MITM). Fix the CA bundle instead.")


def _array_pairs(ctx, n, out):
    key = n.named_children[0] if len(n.named_children) == 2 else None
    if key is None:
        return
    k, v = ctx.text(key).strip("'\""), n.named_children[1]
    vt = ctx.text(v).lower()
    if k in {"CURLOPT_SSL_VERIFYPEER", "CURLOPT_SSL_VERIFYHOST", "verify_peer", "verify_peer_name", "verify", "sslverify"} \
            and vt in {"false", "0"} and key.type in {"name", "string", "qualified_name"}:
        if k in {"verify", "sslverify"} and not _http_client_options(ctx, n):
            return
        if n.parent is not None and n.parent.type == "array_creation_expression" and                 OptFlow(ctx.src, k, tls_value).literal_is_hardened_later(n.parent):
            return  # the same options variable is later overridden with the safe value (checked on the AST)
        out.append(_cert_f(n, f"{k} => {vt}"))
        return
    _secret(ctx, n, k, v, out)


HTTP_NAME_RE = re.compile(r"(?i)(?:^|\\)(?:GuzzleHttp(?:\\|$)|Symfony\\(?:Component|Contracts)\\HttpClient|"
                          r"Illuminate\\(?:Support\\Facades|Http\\Client)\\(?:Http|PendingRequest)$|Psr\\Http\\Client|"
                          r"WpOrg\\Requests|Requests$|HttpClient$|CurlHttpClient$|NativeHttpClient$|Http$|PendingRequest$)")
HTTP_CALLEES = {"request", "get", "post", "put", "patch", "delete", "head", "send", "requestasync", "getasync",
                "postasync", "create", "client", "withoptions", "sendasync", "setoptions", "setdefaultoptions"}
HTTP_CLASSES = {"Client", "HttpClient", "CurlHttpClient", "NativeHttpClient", "Http", "PendingRequest"}


def _use_names(use_decl, text) -> list[str]:
    """Imported class names of one `use` declaration (aliases dropped, grouped `A\\{B, C}` expanded)."""
    body = re.sub(r"^\s*use\s+(?:function\s+|const\s+)?", "", text.strip().rstrip(";").strip())
    names = []
    if "{" in body:
        prefix, _, rest = body.partition("{")
        for m in rest.rstrip("}").split(","):
            names.append(prefix.strip() + re.sub(r"\s+as\s+\w+$", "", m.strip()))
    else:
        for m in body.split(","):
            names.append(re.sub(r"\s+as\s+\w+$", "", m.strip()))
    return [n.lstrip("\\") for n in names if n]


def _is_http_callee(ctx, call) -> bool:
    if call.type == "object_creation_expression":
        cn = next((c for c in call.named_children if c.type in {"name", "qualified_name"}), None)
        if cn is None:
            return False
        full = ctx.text(cn).lstrip("\\")
        return full.rsplit("\\", 1)[-1] in HTTP_CLASSES or bool(HTTP_NAME_RE.search(full))
    if call.type in CALL_TYPES:
        recv, name = call_name(call, ctx.src)
        low = name.lower()
        if low.startswith("wp_remote_") or low in {"curl_setopt_array", "stream_context_create"}:
            return True
        if call.type == "scoped_call_expression" and HTTP_NAME_RE.search(recv.lstrip("\\")):
            return True
        return low in HTTP_CALLEES
    return False


def _http_client_options(ctx, pair) -> bool:
    """A `verify` / `sslverify` option is an HTTP-client option when the array (or the array it is nested in, or the
    variable / property it is assigned to and later passed on) reaches an HTTP client call or constructor, or the file
    imports or names an HTTP client class. Judged on the AST: use declarations, calls and class names, not file text."""
    top = pair.parent
    while top is not None and top.parent is not None and top.parent.type in {"array_element_initializer",
                                                                            "array_creation_expression"}:
        top = top.parent
    if top is None:
        return False
    holder = top.parent
    if holder is not None and holder.type == "argument" and holder.parent is not None and \
            holder.parent.parent is not None and _is_http_callee(ctx, holder.parent.parent):
        return True
    if holder is not None and holder.type == "assignment_expression":
        left = holder.child_by_field_name("left")
        if left is not None:
            target = ctx.text(left)
            scope = enclosing(holder, {"class_declaration", "trait_declaration"}) \
                if target.startswith("$this->") else enclosing(holder, FUNCTION_LIKE)
            for c in iter_nodes(scope if scope is not None else ctx.root):
                if (c.type in CALL_TYPES or c.type == "object_creation_expression") and _is_http_callee(ctx, c):
                    if any(ctx.text(a) == target for a in call_args(c)):
                        return True
    for u in iter_nodes(ctx.root):
        if u.type == "namespace_use_declaration" and any(HTTP_NAME_RE.search(nm) for nm in _use_names(u, ctx.text(u))):
            return True
        if u.type == "object_creation_expression" or u.type == "scoped_call_expression":
            cn = next((c for c in u.named_children if c.type in {"name", "qualified_name"}), None)
            if cn is not None and HTTP_NAME_RE.search(ctx.text(cn).lstrip("\\")) and "\\" in ctx.text(cn):
                return True  # fully-qualified class name without a use statement
    return False


def _secret(ctx, n, name, value, out):
    val = string_value(value, ctx.src)
    if val is None:
        return
    for label, rx in PROVIDER_PATTERNS:
        if rx.search(val):
            out.append(_secret_f(n, label))
            return
    m = CONN_URI_RE.search(val)
    if m and not PLACEHOLDER_RE.match(m.group("pw")):
        out.append(_secret_f(n, "connection string with password"))
        return
    if ctx.i18n or not val.isascii() or re.fullmatch(r"[A-Z][A-Z0-9_]+", val) or \
            not re.search(r"[A-Za-z0-9]{6,}", val) or CSS_SELECTOR_RE.fullmatch(val):
        return  # translation string, constant name, masked placeholder or a page-object CSS selector
    bare = name.lstrip("$").split("->")[-1]
    exact = SECRET_KEY_RE.match(bare)
    if (exact or (SECRET_SUFFIX_RE.match(bare) and _looks_secret(val))) and len(val) >= 8 and " " not in val and \
            not PLACEHOLDER_RE.match(val) and not re.match(r"(?i)^(?:env|getenv|\$|%|\{)", val):
        out.append(_secret_f(n, f"{bare} literal"))


def _secret_f(n, what):
    return _f("HARDCODED_SECRET", n, "high", source=what, guard="secret committed in source",
              sink="source control", reason="Secrets in code leak through the repo and builds. Load them from env "
                                            "(getenv / env()) or a secret store and rotate this one.")


def _weak(ctx, n, name, args, out):
    if name in WEAK_HASH and args:
        arg = ctx.text(args[0])
        assign = enclosing(n, {"assignment_expression"})
        tgt = ctx.text(assign.child_by_field_name("left")) if assign is not None else ""
        verifying = enclosing(n, {"for_statement", "while_statement", "do_statement", "binary_expression"}) is not None \
            or (n.parent is not None and n.parent.type == "argument" and n.parent.parent.parent is not None and
                call_name(n.parent.parent.parent, ctx.src)[1] == "hash_equals")
        if (PASSWORD_RE.search(arg) or PASSWORD_RE.search(tgt)) and not verifying:
            out.append(_f("WEAK_CRYPTO", n, "medium", source=f"{name}({short(arg, 40)})",
                          guard="fast unsalted hash for a password", sink="password storage",
                          reason="md5/sha1 password hashes are cracked in seconds. Use password_hash() / "
                                 "password_verify()."))


def _random(ctx, n, name, out):
    if name not in RANDOM_FUNCS:
        return
    ctxt = ""
    assign = enclosing(n, {"assignment_expression"})
    if assign is not None:
        ctxt = ctx.text(assign.child_by_field_name("left"))
    shuffled_material = False
    if name == "shuffle":
        # shuffle() reorders its argument in place: judge by what is shuffled. Shuffling display candidates inside
        # scan_token() makes no secret; shuffling a character pool inside reset_link() builds one.
        args = call_args(n)
        ctxt = ctx.text(args[0]) if args else ""
        shuffled_material = bool(re.search(r"(?i)char|alphabet|pool|letter|digit|symbol|alnum", ctxt))
    elif name == "array_rand":
        # array_rand() returns an existing array key: `$randomKey = array_rand($rows)` is an index, not a key.
        ctxt = re.sub(r"(?i)key$", "", ctxt.strip())
    fn = enclosing(n, FUNCTION_LIKE)
    piece = ctxt.strip().endswith("[]")  # `$parts[] = mt_rand()`: a piece of a value named by the function
    if (shuffled_material or piece or (not ctxt and name != "shuffle")) and fn is not None and \
            fn.child_by_field_name("name") is not None:
        ctxt += " " + ctx.text(fn.child_by_field_name("name"))
    if RANDOM_SECURITY_RE.search(ctxt) and not RANDOM_BENIGN_RE.search(ctxt):
        out.append(_f("INSECURE_RANDOM", n, "medium", source=f"{name}() for {short(ctxt.strip(), 40)}",
                      guard="non-cryptographic PRNG", sink="security token",
                      reason="rand/mt_rand/uniqid are predictable; use random_bytes() / random_int() for tokens."))


def _trace(ctx, n, name, out):
    if name not in TRACE_METHODS:
        return
    p = n.parent
    while p is not None and p.type not in FUNCTION_LIKE and p.type not in {"expression_statement", "return_statement"}:
        if p.type in {"echo_statement", "print_intrinsic", "exit_statement"}:
            break
        p = p.parent
    stmt = p
    is_resp = stmt is not None and stmt.type in {"echo_statement", "print_intrinsic", "exit_statement"}
    if not is_resp and stmt is not None and re.search(r"\bresponse\(\)|->json\(|new\s+JsonResponse|new\s+Response",
                                                       ctx.text(stmt)):
        is_resp = True
    if not is_resp and stmt is not None and stmt.type == "expression_statement" and \
            re.match(r"\s*(?:print_r|var_dump|var_export)\s*\(", ctx.text(stmt)) and \
            not re.search(r"\btrue\s*\)\s*;?\s*$", ctx.text(stmt)):
        is_resp = True  # dumped straight to the output
    if not is_resp and stmt is not None and stmt.type == "return_statement":
        fn = enclosing(n, FUNCTION_LIKE)
        owner = enclosing(n, {"class_declaration"})
        head = ctx.text(fn)[:120] if fn is not None else ""
        if re.search(r"(?i)\b(?:render|respond|toResponse|handle|report)\w*\s*\(", head) and \
                (owner is None or re.search(r"(?i)handler|exception|error", ctx.text(owner)[:150])):
            is_resp = True  # exception handler returning the trace to the framework renderer
    fn_all = enclosing(n, FUNCTION_LIKE)
    if is_resp and fn_all is not None and re.search(r"(?i)errors?[./]debug|debug\w*(?:page|view|render)", ctx.text(fn_all)):
        is_resp = False  # a debug page (`view('errors.debug')`) is shown only when debugging is on
    if is_resp and not DEV_GUARD_RE.search(ctx.text(enclosing(n, {"if_statement"}) or n)):
        out.append(_f("EXCEPTION_DETAILS_IN_RESPONSE", n, "medium", source=f"$e->{name}()",
                      guard="stack trace sent to the client", sink="HTTP response",
                      reason="Stack traces reveal paths, libraries and queries. Log them and return a generic error."))


def analyze(root, src: bytes, path=None, flow_only: bool = False, facts: dict | None = None) -> list[dict]:
    """flow_only: only the rules where request data reaches a sink (the cross-file run, xfile.py, asks for no more)."""
    ctx = Ctx(root, src, i18n=bool(path is not None and I18N_PATH_RE.search(path.as_posix())), receiver_state=flow_only)
    if facts is not None:
        facts["ctx"], facts["root"], facts["src"] = ctx, root, src  # the cross-file pre-check asks for call taints lazily
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if t in CALL_TYPES:
            recv, name = call_name(n, src)
            args = call_args(n)
            _sql(ctx, n, recv, name, args, out)
            _cmd(ctx, n, recv, name, args, out)
            _code(ctx, n, name, args, out)
            _path(ctx, n, recv, name, args, out)
            _ssrf(ctx, n, recv, name, args, out)
            _redirect(ctx, n, recv, name, args, out)
            _xss_calls(ctx, n, recv, name, args, out)
            _ldap(ctx, n, name, args, out)
            _deser(ctx, n, name, args, out)
            if not flow_only:
                _cert(ctx, n, name, args, out)
                _cert_laravel(ctx, n, recv, name, args, out)
                _weak(ctx, n, name, args, out)
                _random(ctx, n, name, out)
                _trace(ctx, n, name, out)
            _shortcode(ctx, n, name, args, out)
            _mass(ctx, n, recv, name, args, out)
            if not flow_only:
                _jwt_manual(ctx, n, recv, name, args, out)
            if flow_only:
                pass
            elif name == "libxml_disable_entity_loader" and args and ctx.text(args[0]).lower() == "false":
                out.append(_xxe(n, "libxml_disable_entity_loader(false)"))
            elif t == "function_call_expression" and name == "define" and len(args) == 2:
                _secret(ctx, n, (string_value(args[0], src) or ""), args[1], out)
            if name in {"printf", "vprintf"} and args:
                for a in args[1:]:
                    _xss_expr(ctx, a, f"{name}()", out)
        elif flow_only and t in {"name", "assignment_expression", "property_element", "const_element"}:
            continue
        elif t == "name" and ctx.text(n) == "LIBXML_NOENT" and enclosing(n, {"arguments"}) is not None:
            out.append(_xxe(n, "LIBXML_NOENT"))
        elif t == "include_expression" or t in {"include_once_expression", "require_expression",
                                               "require_once_expression"}:
            _include(ctx, n, out)
        elif t == "shell_command_expression":
            s = ctx.t.taint_of(n, "cmd")
            if s:
                out.append(_f("CMD_INJ", n, "high", source=s, guard="no escapeshellarg()", sink="backtick operator",
                              reason="Request data inside backticks runs in a shell; use escapeshellarg()."))
        elif t == "echo_statement":
            for c in n.named_children:
                if c.type == "sequence_expression":
                    for cc in c.named_children:
                        _xss_expr(ctx, cc, "echo", out)
                else:
                    _xss_expr(ctx, c, "echo", out)
        elif t == "print_intrinsic" and n.named_children:
            _xss_expr(ctx, n.named_children[0], "print", out)
        elif t == "exit_statement" and n.named_children:
            _xss_expr(ctx, n.named_children[0], "exit()/die()", out)
        elif t == "expression_statement" and n.prev_sibling is not None and ctx.text(n.prev_sibling) == "<?=":
            _xss_expr(ctx, n.named_children[0], "<?= ?>", out)
        elif t == "expression_statement" and n.prev_sibling is not None and n.prev_sibling.type == "text_interpolation" \
                and ctx.text(n.prev_sibling).rstrip().endswith("<?="):
            _xss_expr(ctx, n.named_children[0], "<?= ?>", out)
        elif t == "object_creation_expression":
            cls = n.named_children[0] if n.named_children else None
            args = call_args(n)
            if cls is not None and ctx.text(cls).lstrip("\\").endswith("RedirectResponse"):
                _redirect(ctx, n, "", "RedirectResponse", args, out)
            _cmd(ctx, n, "", "", args, out)
            _path(ctx, n, "", "", args, out)
            _ssrf(ctx, n, "", "", args, out)
            _xss_calls(ctx, n, "", "", args, out)
        elif t == "array_element_initializer":
            _array_pairs(ctx, n, out)
        elif t in {"assignment_expression"}:
            left = n.child_by_field_name("left")
            if left is not None and left.type in {"variable_name", "member_access_expression"}:
                nm = ctx.text(left.child_by_field_name("name") if left.type == "member_access_expression" else left)
                _secret(ctx, n, nm, n.child_by_field_name("right"), out)
        elif t in {"property_element", "const_element"}:
            kids = n.named_children
            if len(kids) >= 2:
                _secret(ctx, n, ctx.text(kids[0]), kids[-1], out)
    from .extra import analyze_security
    out += analyze_security(root, src, ctx.t, path)
    if flow_only:
        return out
    from .valueflow import analyze_values
    from .leakflow import analyze_leaks
    out = _merge_findings(out, _drop_flow_duplicates(out, analyze_values(root, src, ctx.code), root))
    out = _merge_findings(out, analyze_leaks(root, src, ctx.code))
    return out


def call_taints(facts: dict, want: set | None = None) -> list[tuple[str, set, bool, str]]:
    """(callee name, positions of the arguments that carry request data, receiver carries request data in a property)
    of every call of the analysed file, from the single-file taint run itself."""
    done = facts.get("calls")
    if done is not None:
        return done
    ctx, root, src = facts["ctx"], facts["root"], facts["src"]
    t = ctx.t
    out = []
    for n in iter_nodes(root):
        if n.type in CALL_TYPES:
            _recv, name = call_name(n, src)
        elif n.type == "object_creation_expression":
            kid = next((c for c in n.named_children if c.type in {"name", "qualified_name"}), None)
            name = node_text(kid, src).rsplit("\\", 1)[-1] if kid is not None else ""
        else:
            continue
        if not name or (want is not None and name.lower() not in want):
            continue
        pos = {i for i, a in enumerate(call_args(n)) if t.taint_of(a) or t._is_reqobj(a)}
        state = False
        cls = ""
        if n.type in {"member_call_expression", "nullsafe_member_call_expression"}:
            ro = n.child_by_field_name("object")
            cls = t.type_name_of(ro) if ro is not None else ""
        elif n.type == "scoped_call_expression":
            sc = node_text(n.child_by_field_name("scope"), src).lstrip("\\").rsplit("\\", 1)[-1].lower()
            cls = {"self": "", "static": "", "parent": ""}.get(sc, sc)
        elif n.type == "object_creation_expression":
            cls = name.lower()
        if n.type in {"member_call_expression", "nullsafe_member_call_expression"}:
            ro = n.child_by_field_name("object")
            rp = t.path_of(ro) if ro is not None else None
            if rp:
                pre = rp + "."
                state = any(f is not None and k.startswith(pre) for k, f in t.env_at(n).items())
        if pos or state:
            out.append((name.lower(), pos, state, cls))
    facts["calls"] = out
    return out


MASS_METHODS = {"fill", "forcefill", "update", "create", "forcecreate", "firstorcreate", "updateorcreate",
                "firstornew"}
PRIVILEGED_FIELD_RE = re.compile(r"(?i)^(?:is_?admin|admin|is_?super\w*|role|roles|role_?id|permissions?|is_?staff|"
                                 r"user_?type|account_?type|credit\w*|balance|verified\w*|email_verified_at|"
                                 r"password|owner_?id|tenant_?id)$")
SAFE_FILL_RE = re.compile(r"->(?:only|validated|safe)\(")


def _model_unguarded(ctx, cls) -> str | None:
    """Evidence in this file that the model accepts any attribute: `$guarded = []`, `$fillable` with privileged
    fields, or a global `Model::unguard()`."""
    if cls is not None:
        for c in ctx.t._chain(cls):
            for el in iter_nodes(c):
                if el.type != "property_element" or len(el.named_children) < 2:
                    continue
                nm = ctx.text(el.named_children[0]).lstrip("$")
                val = el.named_children[-1]
                if nm == "guarded" and val.type == "array_creation_expression" and not val.named_children:
                    return "$guarded = []"
                if nm == "fillable" and val.type == "array_creation_expression":
                    for x in iter_nodes(val):
                        if x.type in {"string", "encapsed_string"}:
                            v = string_value(x, ctx.src)
                            if v is not None and PRIVILEGED_FIELD_RE.match(v):
                                return f"$fillable includes '{v}'"
    for x in iter_nodes(ctx.root):
        if x.type == "scoped_call_expression" and call_name(x, ctx.src)[1] == "unguard":
            return "Model::unguard()"
    return None


def _mass(ctx, n, recv, name, args, out):
    """Whole request array handed to an Eloquent fill / create / update on a model that is not guarded."""
    if name.lower() not in MASS_METHODS or n.type == "function_call_expression" or not args:
        return
    comp = ctx.t.comp_of(args[0])
    whole = [f for rel, f in comp.items() if rel in {"", ".*"}]
    if not whole or SAFE_FILL_RE.search(whole[0][0]):
        return
    cls = None
    if n.type == "scoped_call_expression":
        cls = ctx.t._class_by_name(recv.lstrip("\\").rsplit("\\", 1)[-1])
    elif n.type in {"member_call_expression", "nullsafe_member_call_expression"}:
        obj = n.child_by_field_name("object")
        cls = ctx.t._class_of_expr(obj) if obj is not None else None
    evidence = _model_unguarded(ctx, cls)
    if evidence is None:
        return
    out.append(_f("MASS_ASSIGNMENT_ROLE", n, "medium", source=whole[0][0], guard=f"model accepts any attribute ({evidence})",
                  sink=f"{name}()", reason="The whole request array is written to a model that does not restrict its "
                                           "attributes, so a caller can set privileged fields (is_admin, role, credit). "
                                           "Use $request->validated() / only([...]) and a $fillable allow-list."))


JWT_VERIFY_NAMES = {"hash_hmac", "hash_equals", "openssl_verify", "sodium_crypto_sign_open", "verify", "validate",
                    "sodium_crypto_sign_verify_detached", "decode", "parse", "isvalid", "checksignature", "assertvalid",
                    "verifysignature", "validatetoken", "decodetoken", "verifytoken", "getclaims", "constraints"}


def _jwt_manual(ctx, n, recv, name, args, out):
    """A token split on '.' whose payload segment is decoded by hand while nothing in the file verifies a signature."""
    if name.lower() not in {"jsondecode", "json_decode"} or not args:
        return
    inner = [x for x in iter_nodes(args[0]) if x.type in CALL_TYPES]
    if not any(call_name(x, ctx.src)[1].lower() in {"urlsafeb64decode", "base64_decode", "base64urldecode", "b64decode"}
               for x in inner):
        return
    fn = enclosing(n, FUNCTION_LIKE)
    scope = fn if fn is not None else ctx.root
    if not any(x.type == "function_call_expression" and call_name(x, ctx.src)[1] == "explode" and
               call_args(x) and string_value(call_args(x)[0], ctx.src) == "." for x in iter_nodes(scope)):
        return
    owner = enclosing(n, {"class_declaration", "trait_declaration"}) or ctx.root
    if any(x.type in CALL_TYPES and call_name(x, ctx.src)[1].lower() in JWT_VERIFY_NAMES for x in iter_nodes(owner)):
        return  # something in the same class checks a signature
    # (a) the token comes from the request in this file, (b) its claims decide who the caller is
    split = next(x for x in iter_nodes(scope) if x.type == "function_call_expression" and
                 call_name(x, ctx.src)[1] == "explode" and call_args(x) and
                 string_value(call_args(x)[0], ctx.src) == ".")
    sargs = call_args(split)
    from_request = len(sargs) > 1 and bool(ctx.t.taint_of(sargs[1]))
    identity = _reads_identity_claims(ctx, scope) or (fn is not None and _callers_read_identity(ctx, fn))
    sev = "high" if from_request and identity else "low"
    source = "token payload decoded without checking the signature"
    if sev == "low":
        source += " (token origin or identity use not shown in this file)"
    out.append(_f("JWT_VALIDATION_DISABLED", n, sev, source=source,
                  guard="no signature verification in this file", sink="JWT claims",
                  reason="Splitting a bearer token and decoding its payload by hand trusts claims anyone can forge. "
                         "Verify the signature (JWT::decode with a key and pinned algorithm) before reading claims."))


JWT_IDENTITY_KEYS = {"sub", "user_id", "userid", "uid", "role", "roles", "scope", "scopes", "exp", "nbf", "admin",
                     "is_admin", "isadmin", "permissions", "perms", "email", "username", "user", "groups", "tenant"}


def _callers_read_identity(ctx, fn) -> bool:
    """A same-file caller of the decoding helper reads identity / authorisation claims from what it returns."""
    for c in iter_nodes(ctx.root):
        if c.type in CALL_TYPES or c.type == "object_creation_expression":
            res = ctx.t._resolve(c)
            if res is not None and res[0].id == fn.id:
                caller = enclosing(c, FUNCTION_LIKE)
                if caller is not None and caller.id != fn.id and _reads_identity_claims(ctx, caller):
                    return True
    return False


def _reads_identity_claims(ctx, scope) -> bool:
    """The function reads a claim that decides identity / authorisation (sub, user id, role, scope, exp ...)."""
    for x in iter_nodes(scope):
        if x.type == "subscript_expression" and len(x.named_children) > 1:
            k = string_value(x.named_children[1], ctx.src)
            if k and k.lower() in JWT_IDENTITY_KEYS:
                return True
        elif x.type in {"member_access_expression", "nullsafe_member_access_expression"}:
            nm = x.child_by_field_name("name")
            if nm is not None and ctx.text(nm).lower() in JWT_IDENTITY_KEYS:
                return True
    return False


def _shortcode(ctx, n, name, args, out):
    """WordPress shortcode / content filter callbacks return HTML that is inserted into the page as is."""
    if name == "add_shortcode" and len(args) >= 2:
        cb = args[1]
    elif name == "add_filter" and len(args) >= 2 and (string_value(args[0], ctx.src) or "") == "the_content":
        cb = args[1]
    else:
        return
    fns = []
    if cb.type in {"anonymous_function", "arrow_function"}:
        fns = [cb]
    else:
        mname = None
        if cb.type == "array_creation_expression":
            els = [e for e in cb.named_children if e.type == "array_element_initializer"]
            if len(els) == 2 and els[1].named_children:
                mname = string_value(els[1].named_children[-1], ctx.src)
        else:
            mname = string_value(cb, ctx.src)
        if mname:
            fns = [f for f in iter_nodes(ctx.root) if f.type in {"method_declaration", "function_definition"} and
                   ctx.text(f.child_by_field_name("name")) == mname]
    for f in fns:
        body = f.child_by_field_name("body")
        if body is None:
            continue
        for r in iter_nodes(body):
            if r.type == "return_statement" and r.named_children and enclosing(r, FUNCTION_LIKE).id == f.id:
                srcd = ctx.t.taint_of(r.named_children[0], "xss")
                if srcd:
                    out.append(_f("XSS_RAW_HTML", r, "medium", source=srcd, guard="no htmlspecialchars()/esc_html()",
                                  sink=f"{name}() callback return value",
                                  reason="The HTML returned by a shortcode / content filter is inserted into the page "
                                         "unescaped, so request data in it runs attacker script. Escape with "
                                         "esc_html() / esc_attr()."))


SEV_RANK = {"low": 0, "medium": 1, "high": 2}


def _drop_flow_duplicates(out: list, extra: list, root) -> list:
    """A flow finding in a function that already has a literal finding of the same rule adds nothing new."""
    spans = []
    for f in out:
        if f["rule"] in {"CERT_VALIDATION_DISABLED", "INSECURE_COOKIE"}:
            fn = None
            for n in iter_nodes(root):
                if n.type in FUNCTION_LIKE and n.start_point[0] + 1 <= f["line"] <= n.end_point[0] + 1:
                    if fn is None or n.start_byte >= fn.start_byte:
                        fn = n
            if fn is not None:
                spans.append((f["rule"], fn.start_point[0] + 1, fn.end_point[0] + 1))
    return [f for f in extra if not any(f["rule"] == r and a <= f["line"] <= b for r, a, b in spans)]


def _merge_findings(out: list, extra: list) -> list:
    """Add flow findings; on the same rule and line keep the more severe one."""
    index = {(f["rule"], f["line"]): i for i, f in enumerate(out)}
    for f in extra:
        key = (f["rule"], f["line"])
        if key not in index:
            index[key] = len(out)
            out.append(f)
        elif SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(out[index[key]]["severity"], 0):
            out[index[key]] = f
    return out


def _xxe(n, what):
    return _f("XXE", n, "medium", source=what, guard="external entities enabled", sink="XML parser",
              reason="Entity substitution lets a crafted XML document read local files or reach internal hosts. "
                     "Drop LIBXML_NOENT and keep the entity loader disabled.")


BLADE_RAW_RE = re.compile(r"\{!!(.*?)!!\}", re.S)
BLADE_SOURCE_RE = re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE)|\brequest\(|\$request->|Request::|old\(")


def analyze_blade(text: str) -> list[dict]:
    out = []
    for m in BLADE_RAW_RE.finditer(text):
        expr = m.group(1).strip()
        if BLADE_SOURCE_RE.search(expr) and not re.search(r"\be\(|htmlspecialchars|clean|purify|sanitiz", expr):
            line = text.count("\n", 0, m.start()) + 1
            f = make_finding("XSS_RAW_HTML", line, severity="high", source=short(expr, 60),
                             guard="{!! !!} skips Blade escaping", sink="HTML output",
                             reason="Unescaped request data in a Blade template runs attacker script; use {{ }}.")
            f["module"] = MODULE
            out.append(f)
    return out
