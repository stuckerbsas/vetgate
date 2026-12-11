"""csharp-security, hardening rules: CSRF_MISSING, cookie attributes (INSECURE_COOKIE), security headers
(SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED) and cryptographic misuse (WEAK_CRYPTO variants).

Absence rules (no antiforgery, no HSTS / X-Frame-Options) report only when the file has no trace of the control and
`vetgate.projectfacts` proves no file of the project mentions it; they are `low`, except an action next to validated
siblings in the same controller (`medium`)."""
import re

from ...core import make_finding
from .common import (call_arguments, enclosing, enclosing_member_name, extract_attribute_names, invocation_name,
                     iter_nodes, line_of,
                     node_text, short)

MODULE = "csharp-security"

STATE_VERBS = {"HttpPost", "HttpPut", "HttpPatch", "HttpDelete"}
ANTI_RE = re.compile(r"(?i)anti-?forgery|antixsrf|csrf|xsrf")
API_BASE_RE = re.compile(r"(?i)^(?:ApiController|ControllerBase|ODataController|Hub|.*Api.*|.*OData.*|.*Rest.*|"
                         r".*Hub|.*Odata.*)$")
HOOK_NAME_RE = re.compile(r"(?i)webhook|callback|notif|\bipn\b|\bhook\b|signalr|\bping\b|health|\btoken\b|"
                          r"\boauth|saml|openid|signin-")
MANUAL_VALIDATION_RE = re.compile(r"(?i)antiforgery\.validate|ValidateRequestAsync|IsRequestValidAsync|"
                                  r"AntiForgery\.GetTokens|ValidateAntiForgeryToken\s*\(")
TOKEN_AUTH_RE = re.compile(r"(?i)AuthenticationSchemes\s*=\s*[^,\])]*(?:Bearer|Jwt|ApiKey|Basic)|"
                           r"JwtBearerDefaults|\[ApiKey")


def _f(rule, node, sev, **kw):
    f = make_finding(rule, line_of(node), severity=sev, **kw)
    f["module"] = MODULE
    return f


def _base_names(cls, src: bytes) -> list[str]:
    bl = next((c for c in cls.children if c.type == "base_list"), None)
    if bl is None:
        return []
    return [node_text(c, src).split("<")[0].split(".")[-1].strip() for c in bl.children if c.is_named]


def _attr_nodes(node, src: bytes) -> list[str]:
    return [node_text(a, src) for lst in node.children if lst.type == "attribute_list"
            for a in lst.children if a.type == "attribute"]


def _attr_names(node, src: bytes) -> set[str]:
    return {re.sub(r"Attribute$", "", n) for n in extract_attribute_names(node, src)}


def _param_attr_names(method, src: bytes) -> set[str]:
    out = set()
    pl = method.child_by_field_name("parameters")
    for p in (pl.children if pl is not None else []):
        if p.type == "parameter":
            out |= _attr_names(p, src)
    return out


# ------------------------------------------------------------------ CSRF_MISSING
def rule_csrf(root, src: bytes, code: str, path, out: list):
    if "Controller" not in code or not re.search(r"\bHttp(?:Post|Put|Patch|Delete)\b", code):
        return
    if re.search(r"AutoValidateAntiforgery", code):
        return
    pending = []
    for cls in iter_nodes(root):
        if cls.type != "class_declaration":
            continue
        bases = _base_names(cls, src)
        if not any(b == "Controller" or (b.endswith("Controller") and not API_BASE_RE.match(b)) for b in bases):
            continue
        cattrs = _attr_names(cls, src)
        if "ApiController" in cattrs or any(ANTI_RE.search(a) for a in cattrs):
            continue
        ctext = " ".join(_attr_nodes(cls, src))
        if re.search(r"(?i)Route\(\s*\"[^\"]*\bapi\b", ctext) or TOKEN_AUTH_RE.search(ctext) or \
                re.search(r"(?i)Produces\(|Consumes\(", ctext):
            continue
        body = cls.child_by_field_name("body")
        methods = [m for m in (body.children if body is not None else []) if m.type == "method_declaration"]
        state, validated = [], False
        for m in methods:
            attrs = _attr_names(m, src)
            if attrs & STATE_VERBS:
                state.append((m, attrs))
                validated = validated or any(ANTI_RE.search(a) and not a.startswith("Ignore") for a in attrs)
        for m, attrs in state:
            if any(ANTI_RE.search(a) for a in attrs) or "FromBody" in _param_attr_names(m, src):
                continue
            mtext = " ".join(_attr_nodes(m, src))
            name = node_text(m.child_by_field_name("name"), src)
            rtype = m.child_by_field_name("returns") or m.child_by_field_name("type")
            rtxt = node_text(rtype, src) if rtype is not None else ""
            if "ActionResult<" in rtxt or HOOK_NAME_RE.search(name) or HOOK_NAME_RE.search(mtext) or \
                    re.search(r"(?i)Route\(\s*\"[^\"]*\bapi\b|Produces\(|Consumes\(", mtext) or TOKEN_AUTH_RE.search(mtext):
                continue
            if MANUAL_VALIDATION_RE.search(node_text(m, src)):
                continue
            pending.append((m, name, validated))
    if not pending:
        return
    from ...projectfacts import has_fact
    if has_fact(path, "cs_antiforgery_global"):  # hook / --diff: silent, a controller is not the startup file
        return
    for m, name, validated in pending:
        verb = next(a for a in sorted(_attr_names(m, src)) if a in STATE_VERBS)
        anchor = next((a for lst in m.children if lst.type == "attribute_list" for a in lst.children
                       if a.type == "attribute" and re.sub(r"Attribute$", "", node_text(a, src).split("(")[0].strip()) == verb), m)
        out.append(_f(
            "CSRF_MISSING", anchor, "medium" if validated else "low",
            source=f"[{verb}] action {name} without [ValidateAntiForgeryToken]",
            guard=("no antiforgery check here, though other actions of this controller have one"
                   if validated else "no antiforgery attribute or global filter in the project"),
            sink="state-changing MVC action authenticated by cookies",
            reason="A cookie-authenticated POST without an antiforgery token can be triggered by any other site the "
                   "victim visits. Add [ValidateAntiForgeryToken] (or a global AutoValidateAntiforgeryTokenAttribute "
                   "filter); skip it only for token-authenticated APIs."))


# ------------------------------------------------------------------ INSECURE_COOKIE (SameSite, domain, lifetime)
COOKIE_TYPES = {"CookieOptions", "CookieBuilder", "HttpCookie", "Cookie", "CookieAuthenticationOptions",
                "SessionOptions", "CookieTempDataProviderOptions", "AntiforgeryOptions"}
AUTH_CTX_RE = re.compile(r"(?i)auth|session|token|jwt|refresh|identity|login|\bsid\b")
NOT_AUTH_CTX_RE = re.compile(r"(?i)csrf|xsrf|antiforgery|remember|persist|consent|culture|lang|theme|locale|"
                             r"tracking|analytics|preference")
LONG_DAYS = 90


def _num(arg_node, src: bytes):
    if arg_node is None:
        return None
    txt = node_text(arg_node, src).replace("_", "").strip()
    try:
        return float(txt)
    except ValueError:
        return None


def _long_duration_days(expr, src: bytes) -> float | None:
    """Days of `X.AddYears(n)`, `AddMonths(n)`, `AddDays(n)`, `TimeSpan.FromDays(n)`, ... (None if unknown/short)."""
    for n in iter_nodes(expr):
        if n.type != "invocation_expression":
            continue
        recv, name = invocation_name(n, src)
        args = call_arguments(n)
        v = _num(args[0], src) if args else None
        if v is None:
            continue
        days = {"AddYears": v * 365, "AddMonths": v * 30, "AddDays": v, "FromDays": v, "AddHours": v / 24,
                "FromHours": v / 24}.get(name)
        if days is not None and name.startswith(("Add", "From")):
            return days
    return None


def _cookie_scope_context(node, src: bytes) -> tuple[bool, str]:
    """(is a cookie option assignment, surrounding text used to judge auth / session purpose)."""
    left = node.child_by_field_name("left")
    if left is None:
        return False, ""
    recv = node_text(left, src)
    root_name = recv.split(".")[0].strip()
    holder = enclosing(node, {"object_creation_expression"})
    htype = holder.child_by_field_name("type") if holder is not None else None
    htxt = node_text(htype, src).split(".")[-1] if htype is not None else ""
    scope = enclosing(node, {"lambda_expression", "method_declaration", "local_function_statement",
                             "constructor_declaration"})
    scope_txt = node_text(scope, src) if scope is not None else ""
    is_var = bool(re.search(rf"\b(?:{'|'.join(COOKIE_TYPES)})\s+{re.escape(root_name)}\b", scope_txt)) or \
        bool(re.search(rf"\b{re.escape(root_name)}\s*=\s*new\s+(?:{'|'.join(COOKIE_TYPES)})\b", scope_txt))
    if htxt not in COOKIE_TYPES and "cookie" not in recv.lower() and not is_var:
        return False, ""
    stmt = enclosing(node, {"expression_statement", "local_declaration_statement"})
    call = enclosing(node, {"invocation_expression"})
    ctx = " ".join(filter(None, [enclosing_member_name(node, src), node_text(stmt, src) if stmt is not None else "",
                                 node_text(call, src) if call is not None else "", scope_txt]))
    return True, ctx


def rule_cookie_attrs(node, src: bytes, out: list):
    if node.type != "assignment_expression":
        return
    left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
    if left is None or right is None:
        return
    lname = node_text(left, src).split(".")[-1].strip()
    if lname not in {"SameSite", "Domain", "Expires", "MaxAge", "ExpireTimeSpan"}:
        return
    ok, ctx = _cookie_scope_context(node, src)
    if not ok or not AUTH_CTX_RE.search(ctx) or NOT_AUTH_CTX_RE.search(ctx):
        return
    rtxt = node_text(right, src).replace(" ", "")
    if lname == "SameSite" and rtxt.endswith("SameSiteMode.None"):
        out.append(_f("INSECURE_COOKIE", node, "low", source="cookie SameSite = None",
                      guard="auth/session cookie sent on every cross-site request",
                      sink="browser cookie",
                      reason="SameSite=None removes the browser's CSRF mitigation for this cookie; use Lax or Strict "
                             "unless a cross-site embed really needs it (then keep Secure and an antiforgery token)."))
    elif lname == "Domain" and re.fullmatch(r'"\.[^"]+"', rtxt):
        out.append(_f("INSECURE_COOKIE", node, "low", source=f"cookie Domain = {rtxt}",
                      guard="auth/session cookie shared with every subdomain",
                      sink="browser cookie",
                      reason="A leading-dot domain sends the cookie to all subdomains; one vulnerable or "
                             "attacker-controlled subdomain can read or overwrite the session."))
    elif lname in {"Expires", "MaxAge", "ExpireTimeSpan"}:
        days = _long_duration_days(right, src)
        if days is not None and days >= LONG_DAYS:
            out.append(_f("INSECURE_COOKIE", node, "low", source=f"auth/session cookie {lname} of ~{int(days)} days",
                          guard="long-lived session cookie",
                          sink="browser cookie",
                          reason="A stolen persistent session cookie works for months; keep session lifetimes short "
                                 "and use a separate, revocable remember-me token."))


# ------------------------------------------------------------------ SECURITY_HEADER_MISSING / SECURITY_HEADER_DISABLED
PIPELINE_RE = re.compile(r"\bWebApplication\s*\.\s*CreateBuilder\b|\bIApplicationBuilder\b|\bUseRouting\s*\(|"
                         r"\bUseEndpoints\s*\(|\bMapControllers\s*\(|\bMapRazorPages\s*\(")
PAGES_RE = re.compile(r"\bAddControllersWithViews\s*\(|\bAddRazorPages\s*\(|\bMapRazorPages\s*\(|"
                      r"\bMapDefaultControllerRoute\s*\(|\bMapControllerRoute\s*\(|\bAddServerSideBlazor\s*\(|"
                      r"\bMapBlazorHub\s*\(|\bAddRazorComponents\s*\(")
BROWSER_RE = re.compile(PAGES_RE.pattern + r"|\bUseStaticFiles\s*\(|\bMapStaticAssets\s*\(|\bUseDefaultFiles\s*\(|"
                        r"\bMapFallbackToFile\s*\(|\bUseSpa\w*\s*\(")
XFO_MENTION_RE = re.compile(r"(?i)x-frame-options|frame-ancestors|\bUseXfo\b|nwebsec|XFrameOptions|"
                            r"Content-Security-Policy|\bUseCsp\b")
HSTS_MENTION_RE = re.compile(r"(?i)strict-transport-security|\bUseHsts\b|\bAddHsts\b|\bhsts\b|nwebsec|"
                             r"HttpStrictTransportSecurity")
HEADER_ADD_NAMES = {"Add", "Append", "AddHeader", "AppendHeader", "SetHeader", "TryAdd", "Set"}
FRAME_HEADER_RE = re.compile(r"(?i)^x-frame-options$")
HSTS_HEADER_RE = re.compile(r"(?i)^strict-transport-security$")


def _lit(node, src: bytes):
    if node is None or node.type not in {"string_literal", "verbatim_string_literal"}:
        return None
    return node_text(node, src).lstrip("@").strip('"')


def _first_call(root, src: bytes, names: set[str]):
    for n in iter_nodes(root):
        if n.type == "invocation_expression" and invocation_name(n, src)[1] in names:
            return n
    return None


def rule_headers_missing(root, src: bytes, code: str, path, out: list):
    if not PIPELINE_RE.search(code):
        return
    plain = re.sub(r"//[^\n]*|/\*.*?\*/", "", code, flags=re.S)
    if not re.search(r"\bapp\s*\.\s*Use|\bUseRouting\b|\bUseEndpoints\b|\bMap\w+\s*\(", plain):
        return
    from ...projectfacts import has_fact
    if PAGES_RE.search(plain) and not XFO_MENTION_RE.search(plain) and not has_fact(path, "headers_xfo", local_config=True):
        anchor = _first_call(root, src, {"UseRouting", "UseEndpoints", "MapRazorPages", "MapControllerRoute",
                                         "MapDefaultControllerRoute", "UseStaticFiles", "Run"}) or root
        out.append(_f("SECURITY_HEADER_MISSING", anchor, "low", source="X-Frame-Options / frame-ancestors never set",
                      guard="no X-Frame-Options header or CSP frame-ancestors anywhere in the project",
                      sink="pages rendered by this app",
                      reason="Without a framing policy any site can embed the pages in an iframe and trick users into "
                             "clicking (clickjacking). Add an X-Frame-Options: DENY|SAMEORIGIN header or a CSP "
                             "frame-ancestors directive."))
    # HSTS is a browser instruction: only an app that serves browser pages / files needs it (the ASP.NET Core Web API
    # template itself ships UseHttpsRedirection without UseHsts; API clients do not honour the header).
    if re.search(r"\bUseHttpsRedirection\s*\(", plain) and BROWSER_RE.search(plain) and not HSTS_MENTION_RE.search(plain) \
            and not has_fact(path, "headers_hsts", local_config=True):
        anchor = _first_call(root, src, {"UseHttpsRedirection"}) or root
        out.append(_f("SECURITY_HEADER_MISSING", anchor, "low", source="HTTPS redirect without Strict-Transport-Security",
                      guard="no UseHsts() or Strict-Transport-Security header anywhere in the project",
                      sink="first plain-HTTP request of every browser",
                      reason="A redirect alone leaves the first request open to SSL stripping; HSTS makes browsers "
                             "go straight to HTTPS. Call app.UseHsts() outside development."))


def rule_headers_disabled(node, src: bytes, out: list):
    t = node.type
    if t == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return
        ltxt = node_text(left, src)
        if ltxt.split(".")[-1] == "SuppressXFrameOptionsHeader" and node_text(right, src).strip() == "true":
            out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source="SuppressXFrameOptionsHeader = true",
                          guard="antiforgery no longer adds X-Frame-Options", sink="pages with forms",
                          reason="Antiforgery sets X-Frame-Options: SAMEORIGIN for you; suppressing it is safe only "
                                 "when a CSP frame-ancestors or another header middleware sets a policy."))
        elif left.type == "element_access_expression" and re.search(r'(?i)\[\s*"x-frame-options"\s*\]', ltxt):
            _xfo_value(node, _lit(right, src), out)
    elif t == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in HEADER_ADD_NAMES and len(args) >= 2 and FRAME_HEADER_RE.match(_lit(args[0], src) or ""):
            _xfo_value(node, _lit(args[1], src), out)
        elif name in {"Remove", "RemoveHeader"} and args and recv.lower().endswith(("headers", "response")):
            h = _lit(args[0], src) or ""
            if FRAME_HEADER_RE.match(h) or HSTS_HEADER_RE.match(h):
                out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source=f"Headers.Remove(\"{h}\")",
                              guard="security header stripped from the response", sink="HTTP response",
                              reason="Removing the header turns off a browser protection (clickjacking / HTTPS "
                                     "enforcement) for every response that passes here."))


def _xfo_value(node, value, out: list):
    v = (value or "").strip().lower()
    if v == "allowall" or re.fullmatch(r"allow-from\s+\*", v):
        out.append(_f("SECURITY_HEADER_DISABLED", node, "low", source=f"X-Frame-Options: {value}",
                      guard="framing allowed from any origin (ALLOWALL is not a valid value, browsers ignore it)",
                      sink="HTTP response",
                      reason="The page can be framed by any site. If embedding is intended, list the origins in a CSP "
                             "frame-ancestors directive instead."))


# ------------------------------------------------------------------ WEAK_CRYPTO variants
ECB_METHODS = {"EncryptEcb", "DecryptEcb", "TryEncryptEcb", "TryDecryptEcb"}
RSA_LIKE_RE = re.compile(r"(?i)rsa")
DSA_LIKE_RE = re.compile(r"(?i)\bdsa\b|dsacryptoserviceprovider")
MIN_ASYM_BITS = 2048
MIN_MAC_BITS = 96
STATIC_BYTES_FUNCS = {"GetBytes", "FromBase64String", "FromHexString", "HexToBytes", "ToByteArray"}
IV_CONSUMERS = {"CreateEncryptor", "CreateDecryptor", "EncryptCbc", "DecryptCbc", "EncryptCfb", "DecryptCfb",
                "ToBase64String", "ToHexString", "Length"}


def _crypto_f(node, source, guard, sink, reason, sev="medium"):
    return _f("WEAK_CRYPTO", node, sev, source=source, guard=guard, sink=sink, reason=reason)


def _int_literal(node, src: bytes):
    if node is None or node.type != "integer_literal":
        return None
    try:
        return int(node_text(node, src).replace("_", "").rstrip("uUlL"), 0)
    except ValueError:
        return None


def _is_constant_bytes(expr, src: bytes) -> bool:
    """`new byte[16]` (zeros), `{1, 2, 3}` / `new byte[] { 0x01 }`, or GetBytes / FromBase64String of a string literal."""
    if expr is None:
        return False
    if expr.type == "array_creation_expression":
        init = next((c for c in expr.children if c.type == "initializer_expression"), None)
        if init is None:
            return True  # new byte[n]: all zeros
        vals = [c for c in init.named_children]
        return bool(vals) and all(v.type in {"integer_literal", "character_literal"} or
                                  (v.type == "cast_expression") for v in vals)
    if expr.type in {"implicit_array_creation_expression", "initializer_expression"}:
        vals = [c for c in expr.named_children if c.type != "initializer_expression"] or \
               [c for n in expr.named_children for c in n.named_children]
        return bool(vals) and all(v.type in {"integer_literal", "character_literal", "cast_expression"} for v in vals)
    if expr.type == "invocation_expression":
        recv, name = invocation_name(expr, src)
        args = call_arguments(expr)
        return name in STATIC_BYTES_FUNCS and bool(args) and all(
            a.type in {"string_literal", "verbatim_string_literal", "raw_string_literal"} for a in args[:1]) and \
            (recv.split(".")[-1] in {"Convert", "ASCII", "UTF8", "Unicode", "UTF32", "Latin1", "Default"} or "Hex" in name)
    if expr.type == "binary_expression":
        return False
    return False


def _resolve_static_iv(expr, node, src: bytes) -> bool:
    """True when `expr` is a constant byte array, or an identifier declared (same file) with one and never filled."""
    if _is_constant_bytes(expr, src):
        return True
    if expr is None or expr.type != "identifier":
        return False
    name = node_text(expr, src)
    root = node
    while root.parent is not None:
        root = root.parent
    decl = None
    for d in iter_nodes(root):
        if d.type == "variable_declarator":
            dn = d.child_by_field_name("name") or (d.children[0] if d.children else None)
            if dn is not None and node_text(dn, src) == name:
                init = d.children[-1] if len(d.children) > 1 else None
                if init is not None and init.type == "equals_value_clause":
                    init = init.named_children[0] if init.named_children else None
                if init is not None and _is_constant_bytes(init, src):
                    decl = d
                    break
    if decl is None:
        return False
    # filled by an RNG / stream read / copy anywhere in the file: not constant
    for c in iter_nodes(root):
        if c.type == "invocation_expression":
            _, mname = invocation_name(c, src)
            if mname not in IV_CONSUMERS and any(node_text(a, src) in {name, "out " + name, "ref " + name}
                                                 for a in call_arguments(c)):
                return False  # handed to something that may fill it (RNG, stream read, copy, helper)
        elif c.type == "assignment_expression" and node_text(c.child_by_field_name("left"), src) == name:
            return False
        elif c.type == "element_access_expression" and node_text(c, src).startswith(name + "[") and \
                c.parent is not None and c.parent.type == "assignment_expression" and c.parent.child_by_field_name("left").id == c.id:
            return False
    return True


def rule_crypto(node, src: bytes, code: str, out: list):
    from .security import _pragma_disabled
    t = node.type
    if t == "assignment_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        if left is None or right is None:
            return
        lname = node_text(left, src).split(".")[-1].strip()
        rtxt = node_text(right, src).replace(" ", "")
        if lname == "Mode" and rtxt.endswith("CipherMode.ECB") and not _pragma_disabled(node, src, ("CA5358",)):
            out.append(_crypto_f(node, "CipherMode.ECB", "ECB mode leaks plaintext patterns and is not authenticated",
                                 "symmetric encryption",
                                 "Equal plaintext blocks give equal ciphertext blocks, so structure and repeated values "
                                 "are visible and blocks can be rearranged. Use AES-GCM (AesGcm) or CBC with a random IV "
                                 "plus a MAC."))
        elif lname == "IV" and "." in node_text(left, src) and _resolve_static_iv(right, node, src):
            out.append(_crypto_f(node, "constant / zero IV assigned to the cipher",
                                 "IV is the same for every message", "symmetric encryption",
                                 "A fixed IV makes CBC/CTR encryption deterministic: equal plaintexts leak, and CTR keystream "
                                 "reuse recovers plaintext. Generate a random IV per message (aes.GenerateIV()) and store it "
                                 "with the ciphertext."))
        elif lname == "KeySize" and (RSA_LIKE_RE.search(node_text(left, src).split(".")[0]) or
                                     DSA_LIKE_RE.search(node_text(left, src).split(".")[0])):
            bits = _int_literal(right, src)
            if bits is not None and bits < MIN_ASYM_BITS:
                out.append(_crypto_f(node, f"RSA/DSA KeySize = {bits}", f"key shorter than {MIN_ASYM_BITS} bits",
                                     "asymmetric cryptography",
                                     "1024-bit and shorter RSA/DSA keys can be factored with modest resources; use at "
                                     "least 2048 bits (3072 for long-lived keys)."))
    elif t == "invocation_expression":
        recv, name = invocation_name(node, src)
        args = call_arguments(node)
        if name in ECB_METHODS and not _pragma_disabled(node, src, ("CA5358",)):
            out.append(_crypto_f(node, f"{name}(...)", "ECB mode leaks plaintext patterns and is not authenticated",
                                 "symmetric encryption",
                                 "Equal plaintext blocks give equal ciphertext blocks. Use AES-GCM (AesGcm) or CBC with a "
                                 "random IV plus a MAC."))
        elif name in {"CreateEncryptor", "CreateDecryptor"} and len(args) == 2 and _resolve_static_iv(args[1], node, src):
            out.append(_crypto_f(node, f"{name}(key, <constant IV>)", "IV is the same for every message",
                                 "symmetric encryption",
                                 "A fixed IV makes CBC/CTR encryption deterministic: equal plaintexts leak. Generate a "
                                 "random IV per message and store it with the ciphertext."))
        elif name in {"Encrypt", "Decrypt"} and len(args) == 2 and RSA_LIKE_RE.search(recv.split(".")[-1]):
            pad = node_text(args[1], src).replace(" ", "")
            if pad == "false" or pad.endswith("RSAEncryptionPadding.Pkcs1"):
                out.append(_crypto_f(node, f"RSA {name} with PKCS#1 v1.5 padding",
                                     "PKCS#1 v1.5 encryption padding allows padding-oracle (Bleichenbacher) attacks",
                                     "asymmetric encryption",
                                     "Use OAEP: rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256) (fOAEP: true on "
                                     "RSACryptoServiceProvider)."))
        elif name == "Create" and recv.split(".")[-1] == "RSA" and len(args) == 1:
            bits = _int_literal(args[0], src)
            if bits is not None and bits < MIN_ASYM_BITS:
                out.append(_crypto_f(node, f"RSA.Create({bits})", f"key shorter than {MIN_ASYM_BITS} bits",
                                     "asymmetric cryptography",
                                     "1024-bit and shorter RSA keys can be factored with modest resources; use at least "
                                     "2048 bits."))
    elif t == "object_creation_expression":
        ctype = node.child_by_field_name("type")
        tname = node_text(ctype, src).split(".")[-1] if ctype is not None else ""
        args = call_arguments(node)
        if tname in {"RSACryptoServiceProvider", "DSACryptoServiceProvider"} and args:
            bits = _int_literal(args[0], src)
            if bits is not None and bits < MIN_ASYM_BITS:
                out.append(_crypto_f(node, f"new {tname}({bits})", f"key shorter than {MIN_ASYM_BITS} bits",
                                     "asymmetric cryptography",
                                     "1024-bit and shorter RSA/DSA keys can be factored with modest resources; use at "
                                     "least 2048 bits."))
        elif tname == "AeadParameters" and len(args) >= 3:
            bits = _int_literal(args[1], src)
            if bits is not None and bits < MIN_MAC_BITS:
                out.append(_crypto_f(node, f"AeadParameters with a {bits}-bit tag",
                                     f"authentication tag shorter than {MIN_MAC_BITS} bits", "AES-GCM / CCM",
                                     "A truncated tag makes forgery feasible (a 32-bit tag is guessed in 2^32 tries). Use "
                                     "a 128-bit tag."))
        elif tname in {"RSAPKCS1KeyExchangeFormatter", "RSAPKCS1KeyExchangeDeformatter"}:
            out.append(_crypto_f(node, f"new {tname}(...)", "PKCS#1 v1.5 key exchange padding", "asymmetric encryption",
                                 "PKCS#1 v1.5 encryption is vulnerable to Bleichenbacher-style padding oracles; use "
                                 "OAEP (RSAOAEPKeyExchangeFormatter).", sev="low"))


CRYPTO_HINTS = ("CipherMode", ".IV", "CreateEncryptor", "CreateDecryptor", "Ecb", "RSA", "DSA", "AeadParameters",
                "PKCS1KeyExchange")


def analyze(root, src: bytes, code: str, path) -> list[dict]:
    out: list[dict] = []
    rule_csrf(root, src, code, path, out)
    rule_headers_missing(root, src, code, path, out)
    cookie = "Cookie" in code
    headers = any(k in code for k in ("X-Frame-Options", "Strict-Transport-Security", "x-frame-options",
                                      "SuppressXFrameOptionsHeader"))
    crypto = any(k in code for k in CRYPTO_HINTS)
    if not (cookie or headers or crypto):
        return out
    for n in iter_nodes(root):
        t = n.type
        if cookie and t == "assignment_expression":
            rule_cookie_attrs(n, src, out)
        if headers and t in {"assignment_expression", "invocation_expression"}:
            rule_headers_disabled(n, src, out)
        if crypto and t in {"assignment_expression", "invocation_expression", "object_creation_expression"}:
            rule_crypto(n, src, code, out)
    return out
