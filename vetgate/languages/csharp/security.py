"""csharp-security: high-signal, intra-file security rules (medium/high).

Every finding carries source / guard / sink / reason so a developer or reviewing agent can act on it.
"""
import re

from . import recall, security_extra, security_web
from .common import (
    FUNCTION_LIKE, HTTP_ATTR_NAMES, REQUEST_SOURCE_RE, SAFE_TYPE_RE, STRING_NODES, XF_STATE, TaintAnalyzer, call_arguments, collect_const_names,
    dynamic_parts, enclosing, enclosing_member_name, extract_attribute_names, invocation_name,
    is_string_building, iter_nodes, line_of, make_finding, node_text, resolve_values, short, type_core,
)

MODULE = "csharp-security"

RULE_SEVERITY = {
    "SQL_INJ": "high",
    "CMD_INJ": "high",
    "ENDPOINT_NO_AUTH": "low",
    "HARDCODED_SECRET": "high",
    "INSECURE_DESERIALIZATION": "high",
    "PATH_TRAVERSAL": "high",
    "WEAK_CRYPTO": "medium",
}
RULE_SEVERITY.update(security_web.RULE_SEVERITY)
RULE_SEVERITY.update(security_extra.RULE_SEVERITY)

AUTH_ATTR_NAMES = {"Authorize", "AuthorizeAttribute", "AllowAnonymous", "AllowAnonymousAttribute"}

# ------------------------------------------------------------------ HARDCODED_SECRET
SECRET_PATTERNS = [
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("GitHub personal access token", re.compile(r"ghp_[0-9A-Za-z]{36}")),
    ("OpenAI-style secret key", re.compile(r"(?<![0-9A-Za-z_\-])sk-(?:(?:proj|svcacct|admin|ant-api\d+)-)?(?=[0-9A-Za-z_\-]*[0-9])[0-9A-Za-z_\-]{20,}")),
    ("PEM private key", re.compile(r"-----BEGIN (?![A-Z ]*(?:FAKE|EXAMPLE|DUMMY|TEST))[A-Z ]*PRIVATE KEY-----(?:\\n|\\r|\s)*[A-Za-z0-9+/=]{40,}")),
    ("connection string password", re.compile(
        r"(?:^|;)\s*(?:Password|Pwd)\s*=\s*(?!field\b|parameter\b|missing\b|required\b|empty\b)[^;\"'\s]{6,}",
        re.IGNORECASE)),
]

# ------------------------------------------------------------------ SQL_INJ
SQL_SINKS = {
    "fromsqlraw", "fromsqlrawinterpolated", "executesqlraw", "executesqlrawasync",
    "sqlcommand", "executereader", "executereaderasync", "executenonquery", "executenonqueryasync",
}
DAPPER_METHODS = (
    "Query", "QueryAsync", "QueryFirst", "QueryFirstAsync",
    "QueryFirstOrDefault", "QueryFirstOrDefaultAsync",
    "QuerySingle", "QuerySingleAsync",
    "QuerySingleOrDefault", "QuerySingleOrDefaultAsync",
    "Execute", "ExecuteAsync",
)
SINK_HINTS = (
    "fromsqlraw", "fromsqlrawinterpolated", "executesqlraw", "executesqlrawasync",
    "sqlcommand", "createquery", "executereader", "executereaderasync", "executenonquery", "executenonqueryasync", "fromsql(",
    "dataadapter", "command(", "createsqlquery", "executesqlcommand", "sqlquery", "commanddefinition",
    "begintextimport", "begintextexport", "beginbinaryimport", "beginbinaryexport", "beginrawbinarycopy",
    "batchcommand", "createbatch", "executescalar", "createcommand",
)
DAPPER_HINTS = tuple(m.lower() + sep for m in DAPPER_METHODS for sep in ("(", "<"))
SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH|MERGE|EXEC(?:UTE)?|ORDER\s+BY)\b",
    re.IGNORECASE,
)
# PostgreSQL statements that do not carry one of the DML keywords above. They count as SQL text only when a string piece
# STARTS with them (`"COPY " + t`, `$"SET LOCAL search_path TO {x}"`, `"; DROP ..."`), so prose containing "set" does not.
PG_STMT_RE = re.compile(
    r"(?:^|[\"'$@;(])\s*(?:COPY|SET|CALL|DO|CREATE|DROP|ALTER|TRUNCATE|LOCK|LISTEN|UNLISTEN|NOTIFY|GRANT|REVOKE|VACUUM|"
    r"ANALYZE|REFRESH|REINDEX|COMMENT|DECLARE|FETCH|SAVEPOINT|EXPLAIN|SHOW|TABLE|VALUES|PREPARE|DISCARD|RESET)\s",
    re.IGNORECASE)


def sql_like(text: str) -> bool:
    """Text that reads as SQL: a DML keyword anywhere, or a PostgreSQL statement keyword starting a string piece."""
    return bool(SQL_KEYWORD_RE.search(text) or PG_STMT_RE.search(text))


GUID_OR_SCALAR_EXPR_RE = re.compile(
    r"^\s*\{?\s*[a-zA-Z0-9_.]*(?:id|tenantid|organizationid|orgid|runid|machineid|userid|count|limit|offset)\s*(?:\.tostring\(\))?\s*\}?\s*$",
    re.IGNORECASE,
)
SQL_EXEC_CALL_RE = re.compile(
    r"\b(?:FromSqlRaw|FromSqlRawInterpolated|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteScalar(?:Async)?|ExecuteReader(?:Async)?|ExecuteNonQuery(?:Async)?)\s*\(",
    re.IGNORECASE,
)
DAPPER_DYNAMIC_CALL_RE = re.compile(
    r"\.\s*(?:" + "|".join(DAPPER_METHODS) + r")\s*(?:<[^>]+>)?\s*\(\s*(\$[\"'][^;\n]+|[^,\)\n]+\+[^;\n]+)",
    re.IGNORECASE,
)
RAW_SQL_METHODS = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw", "FromSql",
                   "ExecuteSqlCommand", "ExecuteSqlCommandAsync", "SqlQuery", "CreateSQLQuery", "CreateSqlQuery", "CreateQuery"}
DAPPER_SQL_METHODS = set(DAPPER_METHODS) | {"ExecuteScalar", "ExecuteScalarAsync", "ExecuteReader",
                                            "ExecuteReaderAsync", "QueryMultiple", "QueryMultipleAsync"}
# ADO.NET command / adapter constructors take the SQL text first: new MySqlDataAdapter(sql, conn).
ADO_SQL_CTOR_RE = re.compile(r"(?:Sql|MySql|Npgsql|Sqlite|SQLite|OleDb|Odbc|Oracle)(?:Command|DataAdapter|BatchCommand)")
# Npgsql: DbDataSource / connection `CreateCommand(sql)` takes the SQL text; the COPY entry points take the COPY statement.
SQL_TEXT_FIRST_ARG_METHODS = {"CreateCommand", "BeginTextImport", "BeginTextImportAsync", "BeginTextExport", "BeginTextExportAsync",
                              "BeginBinaryImport", "BeginBinaryImportAsync", "BeginBinaryExport", "BeginBinaryExportAsync",
                              "BeginRawBinaryCopy", "BeginRawBinaryCopyAsync"}
# EF Core <= 2.x FromSql(string) runs the text raw; EF Core 7+ FromSql takes a FormattableString (parameterized).
CONCAT_DYNAMIC_RE = re.compile(r'\+\s*(?!\s*@?"|\s*\$"|\s*\')')
SQL_REASON = ("Attacker-influenced text is spliced into the SQL string itself, so quotes or keywords in the value "
              "change the query structure (read/modify/delete other rows). Use parameters "
              "(@p / SqlParameter / FromSqlInterpolated) instead.")

# ------------------------------------------------------------------ CMD_INJ
CMD_REASON_TAINTED = ("Request-controlled text becomes part of the executable or its command line; shell "
                      "metacharacters or extra switches let an attacker run arbitrary commands on the host.")
CMD_REASON_DYNAMIC = ("The command line is assembled by string building from non-constant values; if any part is "
                      "attacker-influenced it can inject extra arguments or commands. Prefer a fixed executable "
                      "with ProcessStartInfo.ArgumentList.Add(...) per argument.")

# ------------------------------------------------------------------ INSECURE_DESERIALIZATION
DANGEROUS_FORMATTERS = {
    "BinaryFormatter", "SoapFormatter", "NetDataContractSerializer", "LosFormatter", "ObjectStateFormatter",
}
UNSAFE_TYPENAME_RE = re.compile(r"\bTypeNameHandling\s*\.\s*(All|Objects|Arrays|Auto)\b")
TYPED_SERIALIZERS = {"DataContractJsonSerializer", "DataContractSerializer", "XmlSerializer"}
# Type.GetType("My.App.Dto") with a literal name: the payload does not choose the type
LITERAL_GETTYPE_RE = re.compile(r'\s*(?:System\.)?Type\.GetType\(\s*@?"[^"]*"\s*(?:,[^()]*)?\)\s*!?\s*')
DESER_REASON = ("This deserializer instantiates types named inside the payload; a crafted payload can trigger "
                "gadget chains that execute code during deserialization (remote code execution).")

# ------------------------------------------------------------------ PATH_TRAVERSAL
FILE_SINK_CLASSES = {"File", "Directory"}
FILE_CTOR_SINKS = {"FileStream", "FileInfo", "DirectoryInfo", "StreamReader", "StreamWriter", "PhysicalFileResult"}
PATH_RESULT_METHODS = {"PhysicalFile", "SendFileAsync"}
TWO_PATH_FILE_METHODS = {"Copy", "Move", "Replace"}
STREAM_ARG_RE = re.compile(r"(?i)stream\b|stream$|\bbody\b|\.Body\b|Open\w*Stream\(|\bms\b|\bfs\b")
PATH_GUARD_PATTERNS = [
    re.compile(r'Contains\(\s*"\.\."'),
    re.compile(r"IndexOfAny\(\s*Path\.GetInvalid"),
    re.compile(r"Regex\.IsMatch|\.IsMatch\("),
    # StartsWith(base) after GetFullPath is a guard; StartsWith("../") / ("/") on the raw text is not
    re.compile(r"StartsWith\((?!\s*@?\"(?:\.|/|\\\\|~))"),
    re.compile(r"\b[A-Za-z_]*(?:Allowed|Allow|Whitelist|Allowlist|Valid)[A-Za-z_]*\s*\.\s*Contains\("),
    re.compile(r"IsPathRooted|IsValid[A-Za-z]*\("),
]
PATH_REASON = ("A request-controlled segment reaches a filesystem API without being reduced to a file name or "
               "checked against the base directory; '../' or an absolute path lets an attacker read/write files "
               "outside the intended folder. Use Path.GetFileName or GetFullPath + StartsWith(base).")

# ------------------------------------------------------------------ WEAK_CRYPTO
WEAK_HASH_RE = re.compile(r"^(?:MD5|SHA1|MD5CryptoServiceProvider|SHA1Managed|SHA1CryptoServiceProvider|HMACMD5)$")
WEAK_CIPHER_RE = re.compile(r"^(?:DES|TripleDES|RC2|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)$")
SECURITY_CONTEXT_RE = re.compile(
    r"passw|pwd|secret|token|credential|apikey|api_key|signature|signing|\bsign|auth|session|otp|nonce|salt|"
    r"encrypt|decrypt|cipher|hmac|login|verif",
    re.IGNORECASE,
)
NON_CRYPTO_CONTEXT_RE = re.compile(
    r"checksum|etag|fingerprint|cache|dedup|hashcode|contenthash|filehash|thumbprint|gravatar|bucket|shard|"
    r"partition|stable|deterministic|idempot",
    re.IGNORECASE,
)


# ====================================================================================
# Deterministic rules
# ====================================================================================

AUTH_LIKE_RE = re.compile(r"Authoriz|Authenticat|Permission|RequireRole|RequireScope|RequirePolicy|AllowAnonymous|"
                          r"ApiKey|RequireHttps.*Auth|Admin(?:Only|Area)?$|Scope$")
FRAMEWORK_BASES = {"Controller", "ControllerBase", "ApiController", "Microsoft.AspNetCore.Mvc.Controller",
                   "Microsoft.AspNetCore.Mvc.ControllerBase"}


def _has_auth_attr(node, src: bytes) -> bool:
    attrs = extract_attribute_names(node, src)
    return bool(attrs & AUTH_ATTR_NAMES) or any(AUTH_LIKE_RE.search(a) for a in attrs)


def _base_types(cls, src: bytes) -> list[str]:
    bl = next((c for c in cls.children if c.type == "base_list"), None)
    if bl is None:
        return []
    return [node_text(c, src).split("<")[0].strip() for c in bl.children if c.is_named]


def has_class_auth(method_node, source_bytes: bytes) -> bool:
    curr = method_node.parent
    while curr is not None:
        if curr.type == "class_declaration" and _has_auth_attr(curr, source_bytes):
            return True
        curr = curr.parent
    return False


def inherits_unknown_base(method_node, src: bytes) -> bool:
    """True if the controller derives from a project base class (its policy lives in another file)."""
    cls = enclosing(method_node, {"class_declaration"})
    if cls is None:
        return False
    bases = [b for b in _base_types(cls, src) if not (b.startswith("I") and b[1:2].isupper())]  # skip interfaces
    return any(b not in FRAMEWORK_BASES for b in bases)


def _declared_name_for_literal(node, src: bytes) -> str | None:
    decl = enclosing(node, {"variable_declarator", "assignment_expression", "property_declaration"})
    if decl is None:
        return None
    if decl.type == "assignment_expression":
        left = decl.child_by_field_name("left")
        return node_text(left, src) if left is not None else None
    name = decl.child_by_field_name("name")
    return node_text(name, src) if name is not None else None


def policy_decided_elsewhere(path, code: str | None = None) -> bool:
    """The controller's access policy is set outside this file in a way we can see or cannot see at all:
    a completed project walk found a global policy (FallbackPolicy, MapControllers().RequireAuthorization(),
    global AuthorizeFilter), or found neither the composition root (Program.cs / Startup.cs) nor any sign that the
    app authenticates (the scan holds a slice of the app; its policy is unknowable). Hook / --diff: False."""
    from ...projectfacts import proves_absent, proves_fact
    return proves_fact(path, "cs_global_authz") or proves_absent(path, ("cs_app_root", "cs_auth_used"), code)


def _route_template(node, src: bytes) -> str:
    """Route / HttpVerb template strings of a method or class ([Route("api/admin")], [HttpPost("login")])."""
    parts = []
    for child in node.children:
        if child.type == "attribute_list":
            for attr in child.children:
                if attr.type == "attribute":
                    parts += re.findall(r'"([^"]*)"', node_text(attr, src))
    return " ".join(parts)


WRITE_VERBS = {"HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpPostAttribute", "HttpPutAttribute",
               "HttpDeleteAttribute", "HttpPatchAttribute"}
ROLE_AUTHORIZE_RE = re.compile(r"\[\s*(?:[\w.]*\.)?Authorize(?:Attribute)?\s*\([^)\]]*\b(?:Roles|Policy)\s*=")


def _anonymous_override(node, src: bytes, method_attrs: set, out: list):
    """[AllowAnonymous] on a write action of a controller restricted to a role / policy: the action drops the class's
    access check entirely (AllowAnonymous wins over every [Authorize]). Sign-in style actions are anonymous on purpose."""
    if not method_attrs & WRITE_VERBS:
        return
    cls = enclosing(node, {"class_declaration"})
    if cls is None:
        return
    cls_attrs = "".join(node_text(c, src) for c in cls.children if c.type == "attribute_list")
    if not ROLE_AUTHORIZE_RE.search(cls_attrs):
        return
    from ...authscope import is_anonymous_endpoint
    name = node.child_by_field_name("name")
    if is_anonymous_endpoint(node_text(name, src) if name else "", _route_template(node, src)):
        return
    out.append(make_finding(
        "ENDPOINT_NO_AUTH", line_of(node),
        source=f"[AllowAnonymous] on write action '{node_text(name, src) if name else '?'}'",
        guard="class requires a role / policy; [AllowAnonymous] on the action switches every check off",
        sink="state-changing endpoint of a restricted controller",
        reason=("[AllowAnonymous] overrides [Authorize(Roles/Policy)] on the class, so anyone can call this write "
                "action. Remove it, or move the public action to a controller of its own."),
    ))


def rule_endpoint_no_auth(node, src: bytes, out: list, path: str = ""):
    method_attrs = extract_attribute_names(node, src)
    params = node.child_by_field_name("parameters")
    method_sig = node_text(params, src) if params is not None else ""
    is_http_endpoint = bool(method_attrs & HTTP_ATTR_NAMES) and (
        "HttpTrigger" in method_sig or not ("Function" in method_attrs or "FunctionAttribute" in method_attrs)
    )
    if not is_http_endpoint:
        return
    if method_attrs & {"AllowAnonymous", "AllowAnonymousAttribute"}:
        _anonymous_override(node, src, method_attrs, out)
        return
    if _has_auth_attr(node, src) or has_class_auth(node, src):
        return
    if inherits_unknown_base(node, src):
        return  # intra-file scope: a custom base controller may declare the policy elsewhere
    is_function = "Function" in method_attrs or "FunctionAttribute" in method_attrs  # its AuthorizationLevel is local
    if not is_function and path and policy_decided_elsewhere(path, src.decode("utf-8", errors="ignore")):
        from ...sec_r3 import cs_admin_write_in_slice
        if not cs_admin_write_in_slice(node, src, path, method_attrs):
            return
    name = node.child_by_field_name("name")
    cls = enclosing(node, {"class_declaration"})
    cls_name = cls.child_by_field_name("name") if cls is not None else None
    scope = [node_text(name, src) if name else "", _route_template(node, src),
             node_text(cls_name, src) if cls_name is not None else "", _route_template(cls, src) if cls is not None else ""]
    from ...authscope import app_without_auth, is_admin_scope, is_anonymous_endpoint
    destructive = bool(method_attrs & {"HttpDelete", "HttpPut", "HttpPatch", "HttpDeleteAttribute", "HttpPutAttribute",
                                       "HttpPatchAttribute"})
    if is_anonymous_endpoint(*scope[:2]) or (not destructive and is_anonymous_endpoint(*scope[2:])):
        return  # login / sign-up / reset / health: anonymous by necessity (the controller's name only for reads / posts)
    if not is_function and path and not is_admin_scope(*scope) and \
            app_without_auth(path, "cs_auth_any", src.decode("utf-8", errors="ignore")):
        return  # nothing in the app authenticates: no auth scheme this endpoint could be outside of
    verbs = sorted(method_attrs & HTTP_ATTR_NAMES)
    out.append(make_finding(
        "ENDPOINT_NO_AUTH", line_of(node),
        source=f"HTTP endpoint '{node_text(name, src) if name else '?'}' ([{verbs[0]}])",
        guard="missing [Authorize] / [AllowAnonymous] on method and class",
        sink="HTTP endpoint",
        reason=("The endpoint's access policy is not declared, so it is reachable by whatever the global default "
                "is (often anonymous). Declare [Authorize] (or an explicit [AllowAnonymous] if public by design)."),
    ))


def rule_hardcoded_secret(node, src: bytes, out: list):
    lit = node_text(node, src)
    for kind, pat in SECRET_PATTERNS:
        if pat.search(lit):
            name = _declared_name_for_literal(node, src)
            out.append(make_finding(
                "HARDCODED_SECRET", line_of(node),
                source=f"string literal{f' assigned to {name!r}' if name else ''} ({kind}, value redacted)",
                guard="secret embedded in source instead of configuration / secret store",
                sink="source code / build artifacts",
                reason=("Anyone with read access to the repository, a build artifact or a decompiled binary obtains "
                        "this credential; it cannot be rotated without a code change. Load it from Key Vault / "
                        "user-secrets / environment configuration."),
            ))
            return


CRED_NAME_RE = re.compile(r"(?i)^_?(?:\w*pass(?:word|wd|phrase)?|\w*secret|\w*api_?key|pwd)$")
PASSWORD_SETTER_RE = re.compile(r"^(?:Change|Set|Reset|Update)Password(?:Async)?$")
CONN_PASSWORD_LIT_RE = re.compile(r"(?i)\b(?:password|pwd)\s*=\s*[^;\s'\"{]")
CRED_CTOR_PASSWORD_ARG = {"X509Certificate2": 1, "X509Certificate": 1, "NetworkCredential": 1}


def _plain_literal(n, src: bytes) -> bool:
    """A non-empty string literal (not interpolated, not a placeholder-ish single char)."""
    from .credentials import _placeholder
    return n is not None and n.type in STRING_NODES and n.type != "interpolated_string_expression" and \
        len(node_text(n, src).strip('@"')) >= 3 and not _placeholder(node_text(n, src).strip('@"'))


def _numeric_array(n, src: bytes) -> bool:
    """new byte[] { 0x01, 2, ... } / { 1, 2 }: every element a numeric literal (at least 8 of them)."""
    if n is None or n.type not in {"array_creation_expression", "implicit_array_creation_expression",
                                   "initializer_expression"}:
        return False
    init = n if n.type == "initializer_expression" else next(
        (c for c in n.children if c.type == "initializer_expression"), None)
    if init is None:
        return False
    elems = [c for c in init.children if c.is_named]
    return len(elems) >= 8 and all(c.type == "integer_literal" for c in elems)


TEST_ATTRS = {"TestClass", "TestFixture", "TestMethod", "Test", "Fact", "Theory", "TestCase", "SetUp", "OneTimeSetUp",
              "TestInitialize", "ClassInitialize", "AssemblyInitialize"}


def _in_test_code(node, src: bytes) -> bool:
    """Inside a unit-test method or a [TestClass] / [TestFixture] class (setup data, not a deployed credential)."""
    m = enclosing(node, {"method_declaration", "constructor_declaration"})
    if m is not None and extract_attribute_names(m, src) & TEST_ATTRS:
        return True
    c = enclosing(node, {"class_declaration"})
    return c is not None and bool(extract_attribute_names(c, src) & TEST_ATTRS)


def _mock_target(creation, src: bytes) -> bool:
    """`MembershipUser mockUser = new MembershipUser(...)`: a fake user built for a test double."""
    d = creation.parent
    if d is not None and d.type == "equals_value_clause":
        d = d.parent
    name = d.child_by_field_name("name") if d is not None and d.type == "variable_declarator" else None
    return name is not None and re.search(r"(?i)mock|fake|stub|dummy", node_text(name, src)) is not None


def _named_literal_arg(creation, name: str, src: bytes) -> bool:
    """`new T(..., name: "literal", ...)`: the argument called `name:` is a plain string literal."""
    arglist = next((c for c in creation.children if c.type == "argument_list"), None)
    for a in (arglist.children if arglist is not None else []):
        if a.type != "argument" or len(a.children) < 3:
            continue
        label = a.children[0]  # `name: value` parses as identifier ":" value (older grammars: name_colon)
        if a.children[1].type == ":" or label.type == "name_colon":
            if node_text(label, src).rstrip(": ").strip() == name and _plain_literal(a.children[-1], src):
                return True
    return False


def rule_literal_credentials(node, src: bytes, out: list):
    """Low: a credential written as a literal at its point of use (key bytes, password compare / setter,
    connection-string password, certificate / NetworkCredential password)."""
    what = None
    if node.type == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is not None and node_text(left, src).split(".")[-1] == "Key" and _numeric_array(right, src):
            what = "symmetric key bytes written in the code"
    elif node.type == "binary_expression":
        op = node.child_by_field_name("operator")
        if op is not None and node_text(op, src) in {"==", "!="}:
            l, r = node.child_by_field_name("left"), node.child_by_field_name("right")
            for a, b in ((l, r), (r, l)):
                if a is not None and a.type in {"identifier", "member_access_expression"} and \
                        CRED_NAME_RE.match(node_text(a, src).split(".")[-1]) and _plain_literal(b, src):
                    what = f"'{node_text(a, src).split('.')[-1]}' compared with a literal"
                    break
    elif node.type == "invocation_expression":
        _, name = invocation_name(node, src)
        if PASSWORD_SETTER_RE.match(name or "") and any(_plain_literal(a, src) for a in call_arguments(node)):
            what = f"literal password passed to {name}()"
        elif name in {"CreateUser", "CreateUserAsync"} and len(call_arguments(node)) >= 2 and \
                _plain_literal(call_arguments(node)[1], src) and not _in_test_code(node, src):
            what = f"literal password passed to {name}()"  # Membership.CreateUser(user, password, ...)
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        args = call_arguments(node)
        if tname.endswith("Connection") and args and args[0].type in STRING_NODES and \
                args[0].type != "interpolated_string_expression" and CONN_PASSWORD_LIT_RE.search(node_text(args[0], src)):
            what = f"connection string with a literal password (new {tname})"
        elif False and tname in CRED_CTOR_PASSWORD_ARG and len(args) > CRED_CTOR_PASSWORD_ARG[tname] and \
                _plain_literal(args[CRED_CTOR_PASSWORD_ARG[tname]], src):
            what = f"literal password passed to new {tname}"
        elif tname == "MembershipUser" and _named_literal_arg(node, "name", src) and not _mock_target(node, src):
            what = "literal user name passed to new MembershipUser"
    if what:
        out.append(make_finding(
            "HARDCODED_SECRET", line_of(node), severity="low", confidence=0.6,
            source=f"{what} (value redacted)",
            guard="credential embedded in source instead of configuration / secret store",
            sink="source code / build artifacts",
            reason=("Anyone with read access to the repository or a decompiled binary obtains this credential; it "
                    "cannot be rotated without a code change. Load it from Key Vault / user-secrets / environment "
                    "configuration.")))


SHELL_FILENAME_RE = re.compile(
    r'(?i)(?:\bFileName\s*=\s*|new\s+(?:System\.Diagnostics\.)?ProcessStartInfo\s*\(\s*)@?"(?:[^"]*[\\/])?(?:sh|bash|zsh|dash|ksh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)"')


def _runs_shell(node, src: bytes) -> bool:
    """The enclosing method starts a shell (`FileName = "/bin/sh"`, `cmd.exe`, `powershell`), so an argument added
    to its ArgumentList after `-c` / `/c` is a script the shell parses."""
    scope = enclosing(node, {"method_declaration", "local_function_statement", "lambda_expression",
                             "constructor_declaration", "accessor_declaration"})
    return scope is not None and SHELL_FILENAME_RE.search(node_text(scope, src)) is not None


def _is_start_info(taint, recv, at) -> bool:
    """`recv` is a ProcessStartInfo: declared as one (local, field, parameter, factory result) or `process.StartInfo`."""
    if recv is None:
        return False
    txt = node_text(recv, taint.src)
    if txt.endswith(".StartInfo") or txt == "StartInfo":
        return True
    try:
        tp = taint.expr_type(recv, at)
    except Exception:
        tp = None
    if tp:
        return type_core(tp) == "ProcessStartInfo"
    low = txt.lower()  # type unknown (member of another file's class): the usual names
    return "psi" in low or "startinfo" in low or "processinfo" in low


def rule_cmd_injection(node, src: bytes, ctx: dict, out: list):
    """Process.Start(...), new ProcessStartInfo(...), and FileName/Arguments assignments."""
    taint: TaintAnalyzer = ctx["taint"]
    consts = ctx["consts"]
    candidates = []  # (expr, role)
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        if name == "Start" and recv.split(".")[-1] == "Process":
            args = call_arguments(node)
            for i, a in enumerate(args[:2]):
                candidates.append((a, "executable" if i == 0 else "arguments"))
        elif name in {"Add", "Insert"} and recv.endswith("ArgumentList") and _runs_shell(node, src):
            # `psi.ArgumentList.Add(x)` is not shell-parsed, unless the program is a shell (`sh -c <script>`).
            args = call_arguments(node)
            if args:
                candidates.append((args[-1], "shell script argument"))
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        if ctype is not None and node_text(ctype, src).split(".")[-1] == "ProcessStartInfo":
            args = call_arguments(node)
            for i, a in enumerate(args[:2]):
                candidates.append((a, "executable" if i == 0 else "arguments"))
            init = node.child_by_field_name("initializer")
            if init is not None:
                for asg in init.children:
                    if asg.type == "assignment_expression":
                        left = asg.child_by_field_name("left")
                        lname = node_text(left, src) if left is not None else ""
                        if lname in {"FileName", "Arguments"}:
                            candidates.append((asg.child_by_field_name("right"), "executable" if lname == "FileName" else "arguments"))
    elif node.type == "assignment_expression" and ctx["has_psi"]:
        left = node.child_by_field_name("left")
        if left is not None and left.type == "member_access_expression":
            lname = node_text(left.child_by_field_name("name"), src)
            recv = node_text(left.child_by_field_name("expression"), src).lower()
            if lname in {"FileName", "Arguments"} and _is_start_info(taint, left.child_by_field_name("expression"), node):
                right = node.child_by_field_name("right")
                if right is not None:
                    op = node.child_by_field_name("operator")
                    candidates.append((right, "executable" if lname == "FileName" else "arguments"))

    for expr, role in candidates:
        if expr is None or expr.type in STRING_NODES:
            continue
        # Process.Start(psi) with a ProcessStartInfo variable: the psi construction is analyzed instead.
        if node.type == "invocation_expression" and role == "executable" and expr.type in {"identifier", "member_access_expression", "invocation_expression", "await_expression"} and (
                _is_start_info(taint, expr, node) or expr.type == "member_access_expression" and node_text(expr, src).endswith(".StartInfo")):
            continue
        scope = taint.scope_of(node)
        origin = taint.expr_taint(expr, taint.tainted(scope))
        sink = f"process execution ({role}: {short(node_text(expr, src), 80)})"
        if origin:
            out.append(make_finding(
                "CMD_INJ", line_of(expr), severity="high",
                source=origin, guard="no allowlist / argument escaping before process start",
                sink=sink, reason=CMD_REASON_TAINTED))
        elif is_string_building(expr, consts, src):
            safe = taint.typed_safe_names(scope) if scope is not None else set()
            parts = [x for x in dynamic_parts(expr, consts, src)
                     if re.sub(r"\.ToString\(\)$", "", x.strip()) not in safe]
            if not parts:
                continue
            out.append(make_finding(
                "CMD_INJ", line_of(expr), severity="low", confidence=0.6,
                source=", ".join(short(p, 40) for p in parts[:4]),
                guard="command line built by interpolation/concatenation instead of ArgumentList",
                sink=sink, reason=CMD_REASON_DYNAMIC))


def _serialize_only(node, src: bytes) -> bool:
    """`new BinaryFormatter()` used only to write: `(new BinaryFormatter()).Serialize(ms, v)` or a local formatter in
    a method that never calls Deserialize. Writing a payload instantiates no attacker-chosen types; a formatter
    stored in a field or returned is still reported (its use is elsewhere)."""
    p = node.parent
    while p is not None and p.type == "parenthesized_expression":
        p = p.parent
    if p is not None and p.type == "member_access_expression":
        member = p.child_by_field_name("name")
        return member is not None and node_text(member, src) == "Serialize"
    method = enclosing(node, {"method_declaration", "local_function_statement", "constructor_declaration",
                              "lambda_expression"})
    if method is None or "Deserialize" in node_text(method, src):
        return False
    decl = p.parent if p is not None and p.type == "equals_value_clause" else p
    if decl is None or decl.type != "variable_declarator":
        return False
    name_node = decl.child_by_field_name("name") or next((c for c in decl.children if c.type == "identifier"), None)
    if name_node is None:
        return False
    var = node_text(name_node, src)
    body = node_text(method, src)
    return re.search(rf"\b{re.escape(var)}\s*\.\s*Serialize\s*\(", body) is not None and \
        re.search(rf"\breturn\s+{re.escape(var)}\b|=\s*{re.escape(var)}\s*;", body) is None


BINDER_DYNAMIC_RE = re.compile(r"\bType\s*\.\s*GetType\s*\(|\bAssembly\b|\bActivator\b|\.GetType\s*\(\s*[A-Za-z_]|\bLoadFrom\b|\bGetTypes\s*\(")
BINDER_LOOKUP_RE = re.compile(r"\bTryGetValue\b|\bContainsKey\b|\bswitch\b|\bContains\s*\(|\bFirst(?:OrDefault)?\s*\(|\bSingle(?:OrDefault)?\s*\(|\]")


def _restrictive_binder_set(node, src: bytes, ctx: dict) -> bool:
    """Positive proof for TypeNameHandling: a `SerializationBinder = new B()` in the same class, where B is declared in
    this file and its BindToType maps only names it knows (a lookup, no Type.GetType / Assembly / Activator)."""
    ta = ctx.get("taint")
    cls = enclosing(node, {"class_declaration", "struct_declaration", "record_declaration"})
    if ta is None or cls is None:
        return False
    # the settings object the flag belongs to: the variable / field it is assigned to, or the creation it sits in
    holder = None
    asg = enclosing(node, {"assignment_expression"})
    if asg is not None and asg.parent is not None and asg.parent.type == "initializer_expression":
        creation = asg.parent.parent
        owner = creation.parent if creation is not None else None
        if owner is not None and owner.type == "variable_declarator":
            nm = owner.child_by_field_name("name") or next((c for c in owner.children if c.type == "identifier"), None)
            holder = node_text(nm, src) if nm is not None else None
        elif owner is not None and owner.type == "assignment_expression":
            holder = node_text(owner.child_by_field_name("left"), src).removeprefix("this.")
        elif owner is not None and owner.type == "equals_value_clause" and owner.parent is not None:
            nm = owner.parent.child_by_field_name("name") or next((c for c in owner.parent.children if c.type == "identifier"), None)
            holder = node_text(nm, src) if nm is not None else None
    elif asg is not None:
        left0 = asg.child_by_field_name("left")
        if left0 is not None and left0.type == "member_access_expression":
            holder = node_text(left0.child_by_field_name("expression"), src).removeprefix("this.")
    if not holder:
        return False
    for a in iter_nodes(cls):
        if a.type != "assignment_expression":
            continue
        left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
        if left is None or right is None or node_text(left, src).split(".")[-1] != "SerializationBinder":
            continue
        if left.type == "member_access_expression":
            if node_text(left.child_by_field_name("expression"), src).removeprefix("this.") != holder:
                continue
        elif a.parent is None or a.parent.type != "initializer_expression" or a.parent is not (asg.parent if asg is not None else None):
            continue
        cand = [right]
        if right.type == "identifier":
            cand = [v for v in resolve_values(right, src) if v is not right] or cand
        for v in cand:
            if v.type != "object_creation_expression":
                continue
            ct = v.child_by_field_name("type")
            for c in ta.classes_for_type(type_core(node_text(ct, src))) if ct is not None else []:
                for m in iter_nodes(c):
                    if m.type == "method_declaration" and node_text(m.child_by_field_name("name"), src) == "BindToType":
                        body = node_text(m, src)
                        if not BINDER_DYNAMIC_RE.search(body) and BINDER_LOOKUP_RE.search(body):
                            return True
    return False


def rule_insecure_deserialization(node, src: bytes, ctx: dict, out: list):
    if node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1].split("<")[0] if ctype is not None else ""
        if tname in DANGEROUS_FORMATTERS and not _serialize_only(node, src):
            out.append(make_finding(
                "INSECURE_DESERIALIZATION", line_of(node),
                source=f"'{tname}' instance (payload origin not locally bounded)",
                guard=f"{tname} is unsafe for any data that is not fully trusted; no SerializationBinder can fix it",
                sink="type-instantiating deserializer", reason=DESER_REASON))
        elif tname == "JavaScriptSerializer":
            args_txt = node_text(node, src)
            if "TypeResolver" in args_txt:
                out.append(make_finding(
                    "INSECURE_DESERIALIZATION", line_of(node),
                    source="JavaScriptSerializer with a type resolver",
                    guard="type resolver lets the payload choose the CLR type (__type)",
                    sink="type-instantiating deserializer", reason=DESER_REASON))
        elif tname in TYPED_SERIALIZERS:
            args = call_arguments(node)
            if args and re.search(r"\bType\.GetType\(|Activator\.|Assembly\.", node_text(args[0], src)) and not \
                    LITERAL_GETTYPE_RE.fullmatch(node_text(args[0], src)):
                out.append(make_finding(
                    "INSECURE_DESERIALIZATION", line_of(node),
                    source=f"runtime-resolved type passed to {tname}: {short(node_text(args[0], src), 60)}",
                    guard="target type is not a fixed compile-time type",
                    sink="type-instantiating deserializer", reason=DESER_REASON))
    elif node.type == "member_access_expression":
        m = UNSAFE_TYPENAME_RE.fullmatch(node_text(node, src).replace(" ", ""))
        if m and _restrictive_binder_set(node, src, ctx):
            return  # a serialization binder that only maps known names to types is set next to it
        if m:
            out.append(make_finding(
                "INSECURE_DESERIALIZATION", line_of(node),
                source=f"Newtonsoft.Json setting TypeNameHandling.{m.group(1)}",
                guard="TypeNameHandling != None (no restrictive SerializationBinder verified locally)",
                sink="JsonConvert / JsonSerializer deserialization", reason=DESER_REASON))


def _path_sink_args(node, src: bytes):
    """Return (sink_label, [path argument exprs]) or None."""
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        cls = recv.split(".")[-1]
        args = call_arguments(node)
        if cls in FILE_SINK_CLASSES and args and name not in {"GetCurrentDirectory"}:
            n = 2 if (cls == "File" and name in TWO_PATH_FILE_METHODS) or (cls == "Directory" and name == "Move") else 1
            return f"{cls}.{name}", args[:n]
        if name in PATH_RESULT_METHODS and args:
            return name, args[:1]
        if cls == "Results" and name == "File" and args and args[0].type not in {"identifier"} | STRING_NODES:
            return "Results.File", args[:1]
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        args = call_arguments(node)
        if tname in FILE_CTOR_SINKS and args:
            if tname in {"StreamReader", "StreamWriter"} and STREAM_ARG_RE.search(node_text(args[0], src)):
                return None  # reader/writer over an existing Stream (request body, upload), not a file path
            return f"new {tname}", args[:1]
    return None


def rule_path_traversal(node, src: bytes, ctx: dict, out: list):
    hit = _path_sink_args(node, src)
    if hit is None:
        return
    sink_label, args = hit
    taint: TaintAnalyzer = ctx["taint"]
    scope = taint.scope_of(node)
    if scope is None:
        return
    tainted = taint.tainted(scope)
    if not tainted and not getattr(tainted, "gone", None) and "Request" not in node_text(node, src) and not taint._is_request_source(node_text(node, src)):
        return
    for a in args:
        origin = taint.expr_taint(a, tainted)
        if origin:
            out.append(make_finding(
                "PATH_TRAVERSAL", line_of(node),
                source=origin,
                guard="no Path.GetFileName / GetFullPath+StartsWith(base) / allowlist check on the path segment",
                sink=f"filesystem access ({sink_label})", reason=PATH_REASON))
            return


def rule_weak_crypto(node, src: bytes, ctx: dict, out: list):
    tname = None
    if node.type == "invocation_expression":
        recv, name = invocation_name(node, src)
        cls = recv.split(".")[-1]
        if name in {"Create", "HashData", "HashDataAsync", "ComputeHash"} and (WEAK_HASH_RE.match(cls) or WEAK_CIPHER_RE.match(cls)):
            tname = cls
    elif node.type == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        t = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        if WEAK_HASH_RE.match(t) or WEAK_CIPHER_RE.match(t):
            tname = t
    if not tname:
        return
    is_cipher = bool(WEAK_CIPHER_RE.match(tname))
    stmt = enclosing(node, {"local_declaration_statement", "expression_statement", "return_statement",
                            "field_declaration", "arrow_expression_clause"})
    context = " ".join(filter(None, [
        enclosing_member_name(node, src),
        _enclosing_class_name(node, src),
        node_text(stmt, src) if stmt is not None else "",
    ]))
    context = re.sub(r"(?i)cancellation_?token|\bct\b", "", context)
    if _pragma_disabled(node, src, ("CA5350", "CA5351")):
        return  # the author already acknowledged this weak-crypto use for the analyzer
    if not is_cipher:
        if NON_CRYPTO_CONTEXT_RE.search(context) or not SECURITY_CONTEXT_RE.search(context):
            return
    out.append(make_finding(
        "WEAK_CRYPTO", line_of(node), severity="medium",
        source=f"{tname} used in '{short(enclosing_member_name(node, src) or 'member', 40)}'",
        guard=("broken cipher (use AES-GCM)" if is_cipher
               else "collision-prone hash in a security context (use SHA-256+, HMAC-SHA256, or PBKDF2/Argon2 for passwords)"),
        sink="cryptographic protection of credentials / tokens / signatures",
        reason=("MD5/SHA-1 collisions and fast brute force make hashes forgeable or reversible; DES/RC2/3DES keys "
                "are brute-forceable. Data 'protected' this way can be forged or recovered."),
    ))


def _pragma_disabled(node, src: bytes, codes: tuple[str, ...]) -> bool:
    """True if `#pragma warning disable <code>` is active at node's line (simple textual scan of the file)."""
    lines = src.decode("utf-8", errors="ignore").splitlines()[: node.start_point[0]]
    active = False
    for line in lines:
        t = line.strip()
        if t.startswith("#pragma warning") and any(c in t for c in codes):
            active = " disable " in f" {t} "
    return active


def _enclosing_class_name(node, src: bytes) -> str:
    c = enclosing(node, {"class_declaration", "record_declaration", "struct_declaration"})
    if c is None:
        return ""
    name = c.child_by_field_name("name")
    return node_text(name, src) if name is not None else ""


def run_deterministic_rules(root, src: bytes, path: str = "") -> list[dict]:
    findings: list[dict] = []
    code_txt = src.decode("utf-8", errors="ignore")
    ctx = {
        "taint": TaintAnalyzer(root, src),
        "consts": collect_const_names(root, src),
        "has_psi": "ProcessStartInfo" in code_txt or ".StartInfo" in code_txt,
        "flurl": "Flurl" in code_txt,
        "path": path,
    }
    check_cmd = "Process" in code_txt
    check_deser = any(k in code_txt for k in ("Formatter", "Serializer", "TypeNameHandling"))
    check_path = any(k in code_txt for k in ("File", "Directory", "Stream"))
    check_crypto = any(k in code_txt for k in ("MD5", "SHA1", "DES", "RC2"))
    web_hints = security_web.hints_for(code_txt)
    extra_hints = security_extra.hints_for(code_txt)
    recall_hints = recall.hints_for(code_txt)

    for node in iter_nodes(root):
        t = node.type
        if t == "method_declaration":
            rule_endpoint_no_auth(node, src, findings, path)
        elif t in STRING_NODES or t == "interpolated_string_expression":
            rule_hardcoded_secret(node, src, findings)
        if t in {"assignment_expression", "binary_expression", "invocation_expression", "object_creation_expression"}:
            rule_literal_credentials(node, src, findings)
            if t in {"invocation_expression", "object_creation_expression", "assignment_expression"}:
                from .credentials import rule_credential_flow
                rule_credential_flow(node, src, ctx, findings, _in_test_code)
        if t in {"invocation_expression", "object_creation_expression", "assignment_expression"}:
            if check_cmd:
                rule_cmd_injection(node, src, ctx, findings)
        if t == "invocation_expression" and ctx["taint"].xf is not None:
            from . import xfile
            xfile.rule_xfile(node, ctx, findings)  # a call that hands request data to a sink in another project file
        if t in {"invocation_expression", "object_creation_expression"}:
            if check_path:
                ctx["taint"].sink_kind = "path"
                rule_path_traversal(node, src, ctx, findings)
                ctx["taint"].sink_kind = None
            if check_crypto:
                rule_weak_crypto(node, src, ctx, findings)
        if check_deser and t in {"object_creation_expression", "member_access_expression"}:
            rule_insecure_deserialization(node, src, ctx, findings)
        security_web.run(node, src, ctx, findings, web_hints)
        security_extra.run(node, src, ctx, findings, extra_hints)
        recall.run(node, src, ctx, findings, recall_hints)
    return findings


# ====================================================================================
# SQL_INJ
# ====================================================================================

_SQL_SAFE_PARAM_RE = SAFE_TYPE_RE


def _marker_mode() -> bool:
    xf = XF_STATE["active"]
    return xf is not None and bool(getattr(xf, "marker", False))


def _is_safe_guid_set_sql(sql_text: str) -> bool:
    statements = [s.strip() for s in sql_text.strip().split(";") if s.strip()]
    if not statements:
        return False
    has_interp_stmt = False
    for stmt in statements:
        if re.match(r"^\s*SET\s+[a-zA-Z0-9_.]+\s*=\s*['\"]?(?:\{[^}]+\}|true|false|\d+)['\"]?\s*$", stmt, re.IGNORECASE):
            exprs = re.findall(r"\{([^{}]+)\}", stmt)
            if exprs:
                has_interp_stmt = True
                if not all(GUID_OR_SCALAR_EXPR_RE.match(e) for e in exprs):
                    return False
        else:
            return False
    return has_interp_stmt


def _interp_names(text: str) -> list[str]:
    return [e.strip() for e in re.findall(r"\{([^{}:]+)(?::[^{}]*)?\}", text)]


def _concat_names(text: str) -> list[str]:
    return [m for m in re.findall(r"\+\s*([A-Za-z_][A-Za-z0-9_.]*(?:\(\))?)", text) if not m.endswith("Sql")]


SAFE_SQL_PART_RE = re.compile(
    r"(?i)^_?\w*(?:config|options|settings)\w*\.\w*(?:schema|table)\w*$|quoted|escaped|sanitized|bracketed")


def _all_parts_safe(parts: list[str]) -> bool:
    real = [p for p in parts if p and not p.startswith("(via")]
    return bool(real) and all(SAFE_SQL_PART_RE.search(p.strip()) for p in real)


def _formattable_value(expr, root, src) -> bool:
    """`OpenPortQuery(id, targets)` whose declared return type is FormattableString, or a local declared
    `FormattableString q = $"..."`: EF Core binds its holes as parameters."""
    def is_fs(t):
        return t is not None and node_text(t, src).split(".")[-1].rstrip("?") == "FormattableString"
    if expr.type == "invocation_expression":
        _, name = invocation_name(expr, src)
        return bool(name) and any(n.type == "method_declaration" and is_fs(n.child_by_field_name("returns") or n.child_by_field_name("type"))
                                  and node_text(n.child_by_field_name("name"), src) == name for n in iter_nodes(root))
    if expr.type == "identifier":
        want = node_text(expr, src)
        for n in iter_nodes(root):
            if n.type == "variable_declaration" and is_fs(n.child_by_field_name("type")):
                for d in n.named_children:
                    if d.type == "variable_declarator" and d.child_by_field_name("name") is not None \
                            and node_text(d.child_by_field_name("name"), src) == want:
                        return True
    return False


def _sql_detail(source: list[str], guard: str) -> dict:
    uniq = list(dict.fromkeys(s for s in source if s))
    return {"source": ", ".join(uniq[:5]) or None, "guard": guard, "_parts": uniq, "_all": uniq}


class _SqlFlowTracer:
    """Follows SQL text through same-file helpers: params (via call sites), locals and helper return values."""

    MAX_DEPTH = 4

    def __init__(self, root, src: bytes, consts: set[str]):
        self.src, self.consts = src, consts
        self.ta = TaintAnalyzer(root, src)
        self.callers: dict[int, list] = {}
        self.calls: list = []  # (helper method, call) hops the last successful resolve() went through
        for n in iter_nodes(root):
            if n.type == "invocation_expression":
                for m in self.ta._local_callees(n):
                    self.callers.setdefault(m.id, []).append(n)

    def _dynamic(self, expr):
        """Parts list if expr builds SQL text from non-constant values."""
        txt = node_text(expr, self.src)
        if not sql_like(txt):
            return None
        if expr.type == "interpolated_string_expression":
            body = txt.lstrip("$@").strip('"')
            if _is_safe_guid_set_sql(body):
                return None
        if is_string_building(expr, self.consts, self.src):
            parts = [x for x in dynamic_parts(expr, self.consts, self.src) if not re.search(r"Sql$", x.strip())]
            if parts and not _all_parts_safe(parts):
                return parts
        return None

    def is_text_param(self, expr) -> bool:
        """`expr` names a parameter (not a local) of an enclosing method / lambda, typed as something other than a number,
        Guid, date or enum."""
        ident = node_text(expr, self.src)
        for method in self._scopes_of(expr):
            if method is self.ta.root:
                continue
            for prm in self.ta._params(method):
                pn, pt = prm.child_by_field_name("name"), prm.child_by_field_name("type")
                if pn is not None and node_text(pn, self.src) == ident:
                    ptxt = re.sub(r"\b(?:System\.)?String\b", "string", node_text(pt, self.src).replace(" ", "")) if pt is not None else ""
                    return not _SQL_SAFE_PARAM_RE.match(ptxt.rstrip("?"))
        return False

    def _method_of(self, node):
        m = enclosing(node, {"method_declaration", "local_function_statement", "lambda_expression", "anonymous_method_expression",
                             "constructor_declaration", "accessor_declaration"})
        if m is None and any(a.type == "global_statement" for a in self._ancestors(node)):
            return self.ta.root  # top-level statements: the compilation unit is the scope
        return m

    @staticmethod
    def _ancestors(node):
        while node is not None:
            yield node
            node = node.parent

    def _scopes_of(self, node):
        """Innermost-first scopes whose locals and parameters `node` can see (lambda -> enclosing method -> ...)."""
        out = []
        for a in self._ancestors(node):
            if a.type in {"method_declaration", "local_function_statement", "lambda_expression", "anonymous_method_expression",
                          "constructor_declaration", "accessor_declaration"}:
                out.append(a)
        if any(a.type == "global_statement" for a in self._ancestors(node)):
            out.append(self.ta.root)
        return out

    def _part_is_safe(self, part: str, at) -> bool:
        """A dynamic piece of SQL text that cannot carry an injection payload: a number / Guid / enum local, a value a
        dominating check restricted to a literal set (or parsed into a number or enum), or a local whose every possible
        value is a literal (a switch or ternary over constants)."""
        name = re.sub(r"\.ToString\(\)$", "", part.strip())
        if not re.fullmatch(r"[A-Za-z_]\w*", name):
            return False
        scope = enclosing(at, FUNCTION_LIKE)
        if scope is not None and name in self.ta.typed_safe_names(scope):
            return True
        tp = self.ta._decl_type(name, at)
        if tp and (tp in self.ta.enum_names or SAFE_TYPE_RE.match(tp)):
            return True
        if any(k == name and "general" in ks for k, (_, ks) in self.ta.validated_at(at).items()):
            return True
        if scope is not None:
            for d in iter_nodes(scope):
                if d.type == "variable_declarator" and (d.child_by_field_name("name") or d).type == "identifier" and                         node_text(d.child_by_field_name("name"), self.src) == name:
                    vals = [c for c in d.children if c.is_named and c.id != d.child_by_field_name("name").id]
                    if vals and self._all_literal(vals[-1], 3) and self._only_literal_writes(scope, name):
                        return True
        return False

    def _only_literal_writes(self, scope, name: str) -> bool:
        """Every other write to the local `name` in the scope stores a literal-only value (no `+=`, `out`, `ref`)."""
        for n in iter_nodes(scope):
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, self.src) == name:
                    op = n.child_by_field_name("operator")
                    if (op is not None and node_text(op, self.src) != "=") or not self._all_literal(n.child_by_field_name("right"), 3):
                        return False
            elif n.type == "argument" and re.match(r"\s*(?:ref|out)\s", node_text(n, self.src)) and re.search(
                    r"\b" + re.escape(name) + r"\b", node_text(n, self.src)):
                return False
        return True

    def _all_literal(self, v, depth: int) -> bool:
        if v is None or depth < 0:
            return False
        if v.type in STRING_NODES and v.type != "interpolated_string_expression":
            return True
        if v.type == "conditional_expression":
            return all(self._all_literal(v.child_by_field_name(k), depth - 1) for k in ("consequence", "alternative"))
        if v.type == "switch_expression":
            arms = [a for a in v.children if a.type == "switch_expression_arm"]
            return bool(arms) and all(self._all_literal([c for c in a.children if c.is_named][-1], depth - 1) for a in arms)
        if v.type in {"parenthesized_expression", "await_expression"}:
            inner = [c for c in v.children if c.is_named]
            return bool(inner) and self._all_literal(inner[0], depth - 1)
        return False

    SB_APPENDERS = {"Append", "AppendLine", "AppendFormat", "Insert"}

    def _builder_parts(self, method, ident: str, ctor, before: int):
        """Dynamic fragments appended to the StringBuilder local `ident` (constructor argument and chained or
        separate Append/AppendLine/AppendFormat/Insert calls before `before`); None unless it assembles SQL text."""
        args = list(call_arguments(ctor))
        for inv in iter_nodes(method):
            if inv.type != "invocation_expression" or inv.start_byte >= before:
                continue
            fn, recv = inv.child_by_field_name("function"), None
            if fn is not None and fn.type == "member_access_expression" and \
                    node_text(fn.child_by_field_name("name"), self.src) in self.SB_APPENDERS:
                recv = fn.child_by_field_name("expression")
            while recv is not None and recv.type == "invocation_expression":  # sb.Append(a).Append(b)
                rfn = recv.child_by_field_name("function")
                recv = rfn.child_by_field_name("expression") if rfn is not None and rfn.type == "member_access_expression" else None
            if recv is not None and recv.type == "identifier" and node_text(recv, self.src) == ident:
                args.extend(call_arguments(inv))
        if not any(sql_like(node_text(a, self.src)) for a in args):
            return None
        parts = [p for a in args for p in dynamic_parts(a, self.consts, self.src) if not re.search(r"Sql$", p.strip())]
        return parts if parts and not _all_parts_safe(parts) else None

    def resolve(self, expr, depth: int):
        if expr is None or depth > self.MAX_DEPTH:
            return None
        parts = self._dynamic(expr)
        if parts:
            m = self._method_of(expr)
            name = m.child_by_field_name("name") if m is not None else None
            return parts, f"{node_text(name, self.src) if name is not None else '?'}() line {line_of(expr)}"
        if expr.type == "parenthesized_expression":
            inner = [c for c in expr.children if c.is_named]
            return self.resolve(inner[0], depth) if inner else None
        if expr.type == "identifier":
            ident = node_text(expr, self.src)
            for method in self._scopes_of(expr):
                hit = self._resolve_in_scope(expr, ident, method, depth)
                if hit:
                    return hit
            method = self._method_of(expr)
            if method is None:
                return None
            return self._resolve_member(expr, ident, depth)
        if expr.type == "invocation_expression":
            fn = expr.child_by_field_name("function")
            if fn is not None and fn.type == "member_access_expression" and                     node_text(fn.child_by_field_name("name"), self.src) == "ToString" and not call_arguments(expr):
                return self.resolve(fn.child_by_field_name("expression"), depth + 1)  # sb.ToString()
            for m in self.ta._local_callees(expr):
                body = m.child_by_field_name("body") or next(
                    (c for c in m.children if c.type == "arrow_expression_clause"), None)
                if body is None:
                    continue
                rets = [body] if body.type == "arrow_expression_clause" else [
                    r for r in iter_nodes(body) if r.type == "return_statement"]
                for r in rets:
                    vals = [c for c in r.children if c.is_named]
                    hit = self.resolve(vals[-1], depth + 1) if vals else None
                    if hit:
                        self.calls.append((m, expr))  # this call feeds the sink: its arguments bind the helper's parameters
                        return hit
        return None

    def _resolve_in_scope(self, expr, ident, method, depth):
        for d in iter_nodes(method):  # local declared in this scope
            if d.type == "variable_declarator":
                dn = d.child_by_field_name("name")
                if dn is not None and node_text(dn, self.src) == ident and d.start_byte < expr.start_byte:
                    vals = [c for c in d.children if c.is_named and c.id != dn.id]
                    if vals and vals[-1].type == "object_creation_expression" and                                 node_text(vals[-1].child_by_field_name("type"), self.src).split(".")[-1] == "StringBuilder":
                        parts = self._builder_parts(method, ident, vals[-1], expr.start_byte)
                        mn = method.child_by_field_name("name")
                        return (parts, f"{node_text(mn, self.src) if mn is not None else 'handler'}() line {line_of(d)}") if parts else None
                    if vals:
                        hit = self.resolve(vals[-1], depth + 1)
                        if hit:
                            return hit
                        break
        hit = self._appended_fragments(method, ident, expr)
        if hit:
            return hit
        for i, prm in enumerate(self.ta._params(method)):  # parameter fed by same-file callers
            pn = prm.child_by_field_name("name")
            if pn is not None and node_text(pn, self.src) == ident:
                for call in self.callers.get(method.id, []):
                    args = call_arguments(call)
                    if i < len(args):
                        hit = self.resolve(args[i], depth + 1)
                        if hit:
                            return hit
        return None

    def _appended_fragments(self, method, ident: str, at):
        """`sql += $" AND name = '{name}'"` / `sql = sql + ...` on the local `ident` before `at`: the text grows by a dynamic
        fragment. The fragment alone needs no SQL keyword (the local is what reaches the SQL API)."""
        for a in iter_nodes(method):
            if a.type != "assignment_expression" or a.start_byte >= at.start_byte:
                continue
            left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
            op = a.child_by_field_name("operator")
            if left is None or right is None or left.type != "identifier" or node_text(left, self.src) != ident:
                continue
            if op is not None and node_text(op, self.src) not in {"+=", "="}:
                continue
            if right.type == "interpolated_string_expression" or is_string_building(right, self.consts, self.src):
                parts = [x for x in dynamic_parts(right, self.consts, self.src) if not re.search(r"Sql$", x.strip())]
                if parts and not _all_parts_safe(parts):
                    m = self._method_of(right)
                    mn = m.child_by_field_name("name") if m is not None else None
                    return parts, f"{node_text(mn, self.src) if mn is not None else 'handler'}() line {line_of(a)}"
        return None

    def _resolve_member(self, expr, ident, depth):
        # a field / property of the class: every place that stores SQL text into it (declaration or assignment)
        cls = enclosing(expr, {"class_declaration", "struct_declaration", "record_declaration"})
        if cls is not None:
            key = ident.removeprefix("this.")
            for d in iter_nodes(cls):
                rhs = None
                if d.type == "assignment_expression":
                    left = d.child_by_field_name("left")
                    if left is not None and node_text(left, self.src).removeprefix("this.") == key:
                        rhs = d.child_by_field_name("right")
                elif d.type == "variable_declarator" and d.parent is not None and d.parent.parent is not None and                             d.parent.parent.type == "field_declaration":
                    dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                    if dn is not None and node_text(dn, self.src) == key:
                        rhs = next((c for c in d.children if c.is_named and c.id != dn.id), None)
                if rhs is not None and rhs is not expr:
                    hit = self.resolve(rhs, depth + 1)
                    if hit:
                        return hit

        return None


def _literal_return_helpers(root, src: bytes) -> set[str]:
    """Names of same-file methods whose every return value is a string literal (e.g. a switch over an enum that
    returns fixed SQL fragments). Overloads must all qualify."""
    good: dict[str, bool] = {}
    for m in iter_nodes(root):
        if m.type not in {"method_declaration", "local_function_statement"}:
            continue
        name_node = m.child_by_field_name("name")
        body = m.child_by_field_name("body")
        if name_node is None:
            continue
        name = node_text(name_node, src)
        ok = False
        if body is not None:
            rets = [r for r in iter_nodes(body) if r.type == "return_statement"]
            vals = [next((c for c in r.children if c.is_named), None) for r in rets]
            ok = bool(vals) and all(v is not None and v.type in STRING_NODES and v.type != "interpolated_string_expression"
                                    for v in vals)
        good[name] = good.get(name, True) and ok
    return {n for n, ok in good.items() if ok}


def _declared_type_of_new(n):
    """Type node of `NpgsqlCommand cmd = new(...)` / `using NpgsqlCommand cmd = new(...)` / field initializer: the
    declaration a target-typed `new(...)` takes its type from (None when it is not a plain declaration)."""
    vd = n.parent
    if vd is not None and vd.type == "equals_value_clause":
        vd = vd.parent
    decl = vd.parent if vd is not None and vd.type == "variable_declarator" else None
    return decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None


def _unused_local(creation, src: bytes) -> bool:
    """`var x = new T(...)` whose local `x` is never mentioned again in the enclosing method: the object is built and
    dropped, so nothing executes it."""
    decl = creation.parent
    if decl is not None and decl.type == "equals_value_clause":
        decl = decl.parent
    if decl is None or decl.type != "variable_declarator":
        return False
    name = decl.child_by_field_name("name") or next((c for c in decl.children if c.type == "identifier"), None)
    scope = enclosing(creation, {"method_declaration", "local_function_statement", "constructor_declaration",
                                 "lambda_expression", "accessor_declaration"})
    body = scope.child_by_field_name("body") if scope is not None else None
    if name is None or body is None:
        return False
    uses = [n for n in iter_nodes(body) if n.type == "identifier" and node_text(n, src) == node_text(name, src)]
    return len(uses) <= 1


def find_dynamic_sql_lines(code: str, include_dapper: bool = False, root=None, src: bytes | None = None) -> dict[int, dict]:
    """Line -> {source, guard} for SQL sinks receiving dynamically built text."""
    lines_list = code.splitlines()
    hits: dict[int, dict] = {}
    literal_helpers = _literal_return_helpers(root, src) if root is not None and src is not None else set()

    def add(line: int, detail: dict):
        parts = detail.get("_parts")
        if parts is not None and literal_helpers:
            real = [p for p in parts if p and not p.startswith("(")]
            # only a part that is exactly one helper call (no member access / operators after it)
            if real and all((m := re.fullmatch(r"(\w+)\s*\([^()]*\)", p.strip())) and m.group(1) in literal_helpers
                            for p in real):
                return  # every dynamic part is a same-file helper that only returns string literals
        if detail.get("_parts") is not None and _all_parts_safe(detail.pop("_parts")):
            return
        detail.pop("_parts", None)
        if line in hits and hits[line].get("_need_origin") and not detail.get("_need_origin"):
            hits[line] = detail  # an unconditional hit wins over a request-origin-only one on the same line
        else:
            hits.setdefault(line, detail)

    for m in re.finditer(
        r'(?:FromSqlRaw|FromSqlRawInterpolated|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlCommand)\s*\(\s*\$"([^"]+)"',
        code, re.IGNORECASE | re.DOTALL,
    ):
        if not _is_safe_guid_set_sql(m.group(1)):
            add(code[:m.start()].count("\n") + 1,
                _sql_detail(_interp_names(m.group(1)), "unparameterized string interpolation ($\"...\") in raw SQL"))

    if root is not None and src is not None:
        consts = collect_const_names(root, src)
        # EF Core's Database.SqlQuery($"...") takes a FormattableString; EF6 (System.Data.Entity) splices it raw
        ef_core = b"Microsoft.EntityFrameworkCore" in src and b"System.Data.Entity" not in src
        tracer = None
        for n in iter_nodes(root):
            expr, anchor = None, None
            if n.type == "invocation_expression":
                _, name = invocation_name(n, src)
                if name in RAW_SQL_METHODS or name in SQL_TEXT_FIRST_ARG_METHODS or (include_dapper and name in DAPPER_SQL_METHODS):
                    args = call_arguments(n)
                    expr = args[0] if args else None
                    # FromSql($"...") binds the interpolation holes as parameters (FormattableString overload);
                    # decided per call, not by searching the file for "FormattableString"
                    if expr is not None and expr.type == "interpolated_string_expression" and (
                            name in {"FromSql", "ExecuteSql", "ExecuteSqlAsync"} or (name == "SqlQuery" and ef_core)):
                        expr = None
                    # a FormattableString built elsewhere (helper return type, typed local) reaches the same parameterized
                    # overload; EF6's string-only SqlQuery would not compile with it, so no EF Core check is needed
                    elif expr is not None and name in {"FromSql", "ExecuteSql", "ExecuteSqlAsync", "SqlQuery"} and (
                            _formattable_value(expr, root, src)):
                        expr = None
                    fn = n.child_by_field_name("function")
                    anchor = (fn.child_by_field_name("name") if fn is not None and fn.type == "member_access_expression" else None) or n
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and node_text(left, src).split(".")[-1] == "CommandText":
                    expr, anchor = n.child_by_field_name("right"), n
            elif n.type in {"object_creation_expression", "implicit_object_creation_expression"}:
                ctype = n.child_by_field_name("type") if n.type == "object_creation_expression" else _declared_type_of_new(n)
                tname = node_text(ctype, src).split(".")[-1].split("<")[0] if ctype is not None else ""
                args = call_arguments(n)
                # `BatchCommands = { new("SELECT ..." + x) }` / `batch.BatchCommands.Add(new("..."))`: target-typed, no type
                # name to read; text that reads as SQL in the first argument is enough here
                untyped = n.type == "implicit_object_creation_expression" and ctype is None and bool(args) and (
                    sql_like(node_text(args[0], src)))
                if ADO_SQL_CTOR_RE.fullmatch(tname) or untyped or (include_dapper and tname == "CommandDefinition"
                                                                   and not _unused_local(n, src)):
                    expr, anchor = (args[0] if args else None), n
            if expr is None:
                continue
            if expr.type == "interpolated_string_expression":
                # $"..." into a raw-string API (EF6 SqlQuery / ExecuteSqlCommand, NHibernate, Dapper, ADO ctors):
                # the holes are spliced into the text. The regex pass above already covers FromSqlRaw & co.
                body = node_text(expr, src).lstrip("$@").strip('"')
                if sql_like(body) and not _is_safe_guid_set_sql(body) and _interp_names(body):
                    add(line_of(anchor), _sql_detail(_interp_names(body),
                                                     "unparameterized string interpolation ($\"...\") in raw SQL")
                        | {"_span": (expr.start_byte, expr.end_byte)})
                continue
            if expr.type == "binary_expression" and is_string_building(expr, consts, src):
                parts = [x for x in dynamic_parts(expr, consts, src) if not re.search(r"Sql$", x.strip())]
                if parts:
                    add(line_of(anchor), _sql_detail(parts, "string concatenation (+) into SQL text instead of parameters")
                        | {"_span": (expr.start_byte, expr.end_byte)})
            elif expr.type in {"member_access_expression", "element_access_expression"}:
                # request data passed straight in (box.Text, Request.Form["q"]): reported only with a request origin
                add(line_of(anchor), _sql_detail([node_text(expr, src)], "request data used as the SQL text") |
                    {"_need_origin": True})
            elif expr.type in {"identifier", "invocation_expression"}:
                # SQL text that arrives through a same-file helper: a parameter fed by callers, a local, or the
                # return value of a helper that builds it.
                tracer = tracer or _SqlFlowTracer(root, src, consts)
                tracer.calls = []
                hit = tracer.resolve(expr, 0)
                if hit:
                    parts, where = hit
                    detail = _sql_detail(parts + [f"(built in {where})"],
                                         "dynamic SQL text built in a helper and executed raw")
                    detail["_calls"] = {m.id: call for m, call in tracer.calls}
                    add(line_of(anchor), detail)
                elif expr.type == "identifier" and _marker_mode() and tracer.is_text_param(expr):
                    # summary build of a callee file: the command text is a parameter of this method, so what the CALLER
                    # passes in that position becomes the SQL text (a thin `Run(string sql)` wrapper around the command)
                    add(line_of(anchor), _sql_detail([node_text(expr, src)], "SQL text taken from a parameter and run as-is")
                        | {"_need_origin": True, "_span": (expr.start_byte, expr.end_byte)})

    var_to_line: dict[str, tuple[int, list[str]]] = {}
    for m in re.finditer(r'(?:var|string)\s+([a-zA-Z0-9_]+)\s*=\s*\$"([^"]+)"', code, re.DOTALL):
        var_name, body = m.group(1), m.group(2)
        if sql_like(body) and not _is_safe_guid_set_sql(body):
            var_to_line[var_name] = (code[:m.start()].count("\n") + 1, _interp_names(body))

    sb_vars: set[str] = set()
    for m in re.finditer(r'(?:var|StringBuilder)\s+([a-zA-Z0-9_]+)\s*=\s*new\s+StringBuilder', code):
        sb_vars.add(m.group(1))

    dynamic_sb_vars: dict[str, list[str]] = {}
    for m in re.finditer(r'\b([a-zA-Z0-9_]+)\.Append(?:Line)?\s*\(\s*(?:\$"([^"]+)"|([^;\n]+))', code, re.DOTALL):
        sb_name, interp_part, raw_part = m.group(1), m.group(2), m.group(3) or ""
        if sb_name in sb_vars:
            if interp_part and sql_like(interp_part) and not _is_safe_guid_set_sql(interp_part):
                dynamic_sb_vars.setdefault(sb_name, []).extend(_interp_names(interp_part))
            elif interp_part and _interp_names(interp_part) and sb_name in dynamic_sb_vars:
                dynamic_sb_vars[sb_name].extend(_interp_names(interp_part))
            if "+" in raw_part and CONCAT_DYNAMIC_RE.search(raw_part):
                dynamic_sb_vars.setdefault(sb_name, []).extend(_concat_names(raw_part))

    for idx, raw_line in enumerate(lines_list, start=1):
        if SQL_EXEC_CALL_RE.search(raw_line):
            for var_name, (decl_line, parts) in var_to_line.items():
                if re.search(rf"\b{re.escape(var_name)}\b", raw_line):
                    add(idx, _sql_detail(parts + [f"(via '{var_name}', line {decl_line})"],
                                         "interpolated SQL stored in a local and executed raw"))
            for sb_name, parts in dynamic_sb_vars.items():
                if re.search(rf"\b{re.escape(sb_name)}\b", raw_line):
                    add(idx, _sql_detail(parts + [f"(via StringBuilder '{sb_name}')"],
                                         "SQL assembled with StringBuilder from dynamic fragments"))

    if include_dapper:
        for m in DAPPER_DYNAMIC_CALL_RE.finditer(code):
            arg_expr = m.group(1).strip()
            line = code[:m.start()].count("\n") + 1
            if arg_expr.startswith('$"') and not _is_safe_guid_set_sql(arg_expr[2:]):
                add(line, _sql_detail(_interp_names(arg_expr), "interpolated SQL passed to Dapper without parameters"))
            elif "+" in arg_expr and CONCAT_DYNAMIC_RE.search(arg_expr):
                add(line, _sql_detail(_concat_names(arg_expr), "concatenated SQL passed to Dapper without parameters"))

        for m in re.finditer(
            r"\.\s*(?:" + "|".join(DAPPER_METHODS) + r")\s*(?:<[^>]+>)?\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\b",
            code, re.IGNORECASE,
        ):
            ident = m.group(1)
            line = code[:m.start()].count("\n") + 1
            if ident in var_to_line:
                decl_line, parts = var_to_line[ident]
                add(line, _sql_detail(parts + [f"(via '{ident}', line {decl_line})"],
                                      "interpolated SQL stored in a local and passed to Dapper"))
            elif ident in dynamic_sb_vars:
                add(line, _sql_detail(dynamic_sb_vars[ident] + [f"(via StringBuilder '{ident}')"],
                                      "StringBuilder SQL passed to Dapper"))
    return hits


def blank_comments(root, src: bytes) -> str:
    """Source text with comments replaced by spaces (newlines kept) so regex layers ignore commented code."""
    buf = bytearray(src)
    for n in iter_nodes(root):
        if n.type == "comment":
            for i in range(n.start_byte, n.end_byte):
                if buf[i] not in (10, 13):
                    buf[i] = 32
    return buf.decode("utf-8", errors="ignore")


def run_sql_taint(code: str, include_dapper: bool = False, regex_code: str | None = None,
                  root=None, src: bytes | None = None) -> list[dict]:
    """Deterministic dynamic-SQL detection (interpolation, concatenation, StringBuilder, locals)."""
    low_code = code.lower()
    if not any(h in low_code for h in SINK_HINTS) and not (include_dapper and any(h in low_code for h in DAPPER_HINTS)):
        return []
    sql_hits = find_dynamic_sql_lines(regex_code or code, include_dapper=include_dapper, root=root, src=src)
    flow = _SqlFlow(TaintAnalyzer(root, src), src) if root is not None and src is not None else None
    out = []
    for ln, d in sql_hits.items():
        hit_flow = flow
        if flow is not None and d.get("_calls"):  # helper reached through a visible call: judge it by that call's arguments
            hit_flow = _SqlFlow(flow.ta, src, d["_calls"])
        origin = _sql_request_origin(root, hit_flow, ln, d.get("_all") or [], d.get("_span")) if flow is not None else "unknown"
        if d.get("_need_origin") and (not origin or origin == "unresolved dynamic SQL part"):
            continue
        if origin:
            fd = make_finding("SQL_INJ", ln, confidence=0.9, source=d["source"], guard=d["guard"],
                              sink="SQL command execution", reason=SQL_REASON)
            fd["_origin"] = origin  # private: where the data comes from (cross-file probing reads markers here); stripped before output
            out.append(fd)
        else:  # only constants / locals with no request data reach the text: a smell, not an injection
            out.append(make_finding("SQL_INJ", ln, severity="low", confidence=0.5, source=d["source"],
                                    guard=d["guard"] + "; built only from constants/locals, no request data or string parameter",
                                    sink="SQL command execution", reason=SQL_REASON))
    return out


def _innermost_scope(root, line: int):
    best = None
    for n in iter_nodes(root):
        if n.type in FUNCTION_LIKE and n.start_point[0] + 1 <= line <= n.end_point[0] + 1:
            if best is None or n.start_byte >= best.start_byte:
                best = n
    if best is None and any(g.type == "global_statement" and g.start_point[0] + 1 <= line <= g.end_point[0] + 1
                            for g in root.children):
        return root  # top-level statements (Program.cs without a Main): the compilation unit is the scope
    return best



_EXTRA_SAFE_TYPES = {"sbyte", "ushort", "Int16", "UInt16", "UInt32", "UInt64", "Single", "Byte", "DateOnly", "TimeOnly",
                     "CancellationToken", "System.Guid", "System.DateTime", "Guid", "int", "long"}


def _is_private(method, src: bytes) -> bool:
    if method.type == "local_function_statement":
        return True
    mods = {node_text(c, src) for c in method.children if c.type == "modifier"}
    return not mods & {"public", "protected", "internal"}


_TEST_DATA_ATTR_RE = re.compile(r"\b(?:Theory|InlineData|MemberData|ClassData|TestCase|TestCaseSource|DataRow|DataTestMethod)\b")


def _has_test_data_attrs(method, src: bytes) -> bool:
    return any(c.type == "attribute_list" and _TEST_DATA_ATTR_RE.search(node_text(c, src)) for c in method.children)


NOT_FOUND = object()


class _SqlFlow:
    """Per-file view of which parameters may carry outside input (see `taint`)."""

    def __init__(self, ta, src: bytes, pinned: dict | None = None):
        self.ta, self.src = ta, src
        ta.sql_flow = True
        self._bound: set[str] | None = None
        self.pinned: dict[int, object] = pinned or {}  # helper method id -> the same-file call that feeds the sink
        self.cache: dict[int, dict[str, str]] = {}
        self.busy: set[int] = set()  # scopes being computed: reaching one again means recursion
        self.callers: dict[int, list] = {}
        self.enums = {node_text(n.child_by_field_name("name"), src) for n in iter_nodes(ta.root)
                      if n.type == "enum_declaration" and n.child_by_field_name("name") is not None}
        for n in iter_nodes(ta.root):
            if n.type == "invocation_expression":
                for m in ta._local_callees(n):
                    self.callers.setdefault(m.id, []).append(n)

    def scope_for(self, node):
        """Function-like scope of `node`; the compilation unit for top-level statements."""
        sc = self.ta.scope_of(node)
        if sc is not None:
            return sc
        n = node
        while n is not None and n.parent is not None:
            if n.type == "global_statement":
                return self.ta.root
            n = n.parent
        return None

    def safe_type(self, ptxt: str) -> bool:
        """Provably non-injectable parameter type: numbers, bool, Guid, date/time, same-file enums (nullable and
        collections of those). Anything else (strings, DTOs, objects, unknown types) may carry outside text."""
        base = ptxt.rstrip("?")
        m = re.fullmatch(r"(?:List|IList|IEnumerable|ICollection|IReadOnlyList|IReadOnlyCollection|HashSet|Nullable)<(.+)>", base)
        if m:
            base = m.group(1).rstrip("?")
        base = re.sub(r"\[\]$", "", base)
        return bool(SAFE_TYPE_RE.match(base) or base in _EXTRA_SAFE_TYPES or base in self.enums)

    def param_from_input(self, method, idx: int) -> bool:
        """A text parameter may carry outside input: the method is reachable from other files, or some
        same-file caller passes request data or a value that is itself such a parameter."""
        if _has_test_data_attrs(method, self.src):
            return False  # test parameters come from attribute literals / data sources
        pinned = self.pinned.get(method.id)  # the call that feeds this sink: judge the parameters by its arguments
        if pinned is None and not _is_private(method, self.src):
            return True
        for inv in ([pinned] if pinned is not None else self.callers.get(method.id, [])):
            args = call_arguments(inv)
            if idx >= len(args):
                continue
            caller = self.scope_for(inv)
            if caller is None or caller.id in self.busy:
                return True  # recursion: do not claim it is safe
            if self.ta.expr_taint(args[idx], self.taint(caller)):
                return True
        return False

    def bound_types(self) -> set[str]:
        """Core names of the types the request is bound into: the type of every endpoint parameter that carries request
        data (`[FromQuery] Criteria c`, `[FromBody] Filter f`, a model-bound action parameter, a minimal-API lambda
        parameter)."""
        if self._bound is None:
            ta, out = self.ta, set()
            for sc in iter_nodes(ta.root):
                if sc.type not in {"method_declaration", "lambda_expression", "local_function_statement"}:
                    continue
                params = ta._params(sc)
                if not params:
                    continue
                seeds = ta._seed_params(sc, call_site=False)
                for p in params:
                    pn, pt = p.child_by_field_name("name"), p.child_by_field_name("type")
                    if pn is not None and pt is not None and node_text(pn, self.src) in seeds:
                        out.add(type_core(node_text(pt, self.src)))
            self._bound = out
        return self._bound

    def bound_members(self, scope) -> dict[str, str]:
        """Inside an instance method of a request-bound model class, its own text members hold what the request put
        there: `Title` / `this.Title` in `criteria.ToSql()`."""
        cls = self.ta.class_of(scope)
        if cls is None or any(node_text(c, self.src) == "static" for c in scope.children if c.type == "modifier"):
            return {}
        cname = cls.child_by_field_name("name")
        if cname is None or node_text(cname, self.src) not in self.bound_types():
            return {}
        out: dict[str, str] = {}
        for c in self.ta._class_chain(cls):
            names = [(p.child_by_field_name("name"), p.child_by_field_name("type")) for p in self.ta._params(c)]  # primary ctor
            for dl in c.children:
                if dl.type == "declaration_list":
                    names += [(p.child_by_field_name("name"), p.child_by_field_name("type")) for p in dl.children
                              if p.type == "property_declaration" and not any(
                                  x.type == "arrow_expression_clause" for x in p.children)]
            for n, t in names:
                if n is not None and t is not None and not self.safe_type(node_text(t, self.src).replace(" ", "")):
                    nm = node_text(n, self.src)
                    origin = f"request-bound model '{node_text(cname, self.src)}' member '{nm}'"
                    out[nm] = out["this." + nm] = origin
        return out

    def taint(self, scope) -> dict[str, str]:
        """Request taint plus text-typed parameters that may carry outside input.

        A string parameter of a public/internal method is data from a caller the analysis cannot see (often
        another file), so it counts as possible input. A private helper's parameter counts only when a
        same-file caller passes such data. Constants, literals and non-text values (Guid, int) are safe.
        """
        if scope.id in self.cache:
            return self.cache[scope.id]
        ta, src = self.ta, self.src
        self.busy.add(scope.id)
        chain, sc = [], scope
        while sc is not None:
            chain.append(sc)
            sc = ta.scope_of(sc)
        taint: dict[str, str] = {}
        for sc in reversed(chain):
            if sc.type not in {"method_declaration", "local_function_statement", "constructor_declaration"}:
                continue
            nm = sc.child_by_field_name("name")
            owner = node_text(nm, src) if nm is not None else "method"
            for i, prm in enumerate(ta._params(sc)):
                pn, pt = prm.child_by_field_name("name"), prm.child_by_field_name("type")
                if pn is None or pt is None:
                    continue
                ptxt = re.sub(r"\b(?:System\.)?String\b", "string", node_text(pt, src).replace(" ", ""))
                if not self.safe_type(ptxt) and self.param_from_input(sc, i):
                    taint[node_text(pn, src)] = f"text parameter '{node_text(pn, src)}' of {owner}()"
        if scope.type in {"method_declaration", "accessor_declaration"}:
            for k, v in self.bound_members(scope).items():
                taint.setdefault(k, v)
        if scope.type == "compilation_unit":
            for g in scope.children:
                if g.type == "global_statement":
                    ta._propagate(g, taint, "any")
        else:
            if scope.id in self.pinned:
                # judged by the one call that feeds the sink: no seeds from the helper's other callers
                ta._ensure_seeds()
                cls = ta.class_of(scope)
                if cls is not None and ta._fs_by_class:  # fields of the class that receive request data elsewhere
                    shadow = ta._scope_decls(scope)
                    for c in ta._class_chain(cls):
                        for nm, o in ta._fs_by_class.get(c.id, {}).items():
                            if nm not in shadow:
                                taint.setdefault(nm, o)
                taint.update(ta._seed_params(scope, call_site=False))
            else:
                taint.update(ta.tainted(scope))
            ta._propagate(scope.child_by_field_name("body") or scope, taint, "any")
        self.busy.discard(scope.id)
        self.cache[scope.id] = taint
        return taint

    def taint_in(self, scope, texts: set[str], found: set[str], lines: set[int] | None = None, span=None) -> str | None:
        """Taint of the dynamic parts inside `scope`. With `lines`, occurrences on those lines (the sink statement)
        are judged first and alone: a value that is validated at the sink is not tainted because of an unrelated
        mention of the same name (the validation call itself)."""
        if lines:
            here = self._taint_in(scope, texts, found, lines, span)
            if here is not NOT_FOUND:
                return here
        return self._taint_in(scope, texts, found, None)

    def _taint_in(self, scope, texts: set[str], found: set[str], lines, span=None):
        taint = self.taint(scope)
        seen_here = False
        if scope.type == "compilation_unit":  # top-level statements only; type members have their own scopes
            nodes = (x for g in scope.children if g.type == "global_statement" for x in iter_nodes(g))
        else:
            nodes = iter_nodes(scope)
        for n in nodes:
            if n.is_named and n.type not in STRING_NODES:
                t = node_text(n, self.src).strip()
                if t in texts and (lines is None or (n.start_point[0] + 1) in lines) and (
                        span is None or span[0] <= n.start_byte and n.end_byte <= span[1]) and not (
                        n.parent is not None and n.parent.type == "parameter"):
                    found.add(t)
                    seen_here = True
                    o = self.ta.expr_taint(n, taint)
                    if o:
                        return o
        return None if (seen_here or lines is None) else NOT_FOUND


def _sql_request_origin(root, flow, line: int, parts: list[str], span=None) -> str | None:
    """Origin if any dynamic SQL part carries HTTP request data (same-file taint), else None."""
    texts, lines = set(), {line}
    for p in parts:
        m = re.search(r"line (\d+)\)?$", p)
        if p.startswith("(") and m:
            lines.add(int(m.group(1)))
            continue
        if REQUEST_SOURCE_RE.search(p):
            return f"HTTP request data '{short(p, 60)}'"
        t = re.sub(r"\.ToString\(\)$", "", p.strip())
        if t and not re.fullmatch(r"\{*\d+\}*", t):  # {{0}} placeholders are not values
            texts.add(t)
    found: set[str] = set()
    for ln in lines:
        scope = _innermost_scope(root, ln)
        if scope is None:
            continue
        o = flow.taint_in(scope, texts, found, lines, span)
        if o:
            return o
    missing = texts - found  # text built in another helper (call-site seeded): look in every scope of the file
    if missing:
        seen: set[str] = set()
        for scope in (n for n in iter_nodes(root) if n.type in FUNCTION_LIKE):
            o = flow.taint_in(scope, missing, seen)
            if o:
                return o
        if missing - seen:  # a part this lookup cannot place in the tree: do not claim it is safe
            return "unresolved dynamic SQL part"
    return None


def analyze(root, src: bytes, code: str, *, include_dapper: bool = False, path: str = "", **_) -> list[dict]:
    findings = run_deterministic_rules(root, src, path)
    findings.extend(run_sql_taint(code, include_dapper=include_dapper, regex_code=blank_comments(root, src),
                                  root=root, src=src))
    for f in findings:
        f.setdefault("severity", RULE_SEVERITY.get(f["rule"], "medium"))
        f["module"] = MODULE
    return findings
