"""PHP debug / quality rules (all low; reported, never blocking).

DEBUG_CONSOLE_OUTPUT  var_dump / print_r / var_export (without return=true) / dd / dump / debug_zval_dump
EMPTY_CATCH_BLOCK     catch (...) { } with no statement and no comment
ERROR_SUPPRESSED_CALL @mail(...) / @file_put_contents(...) as a bare statement: the failure is hidden and the result
                      that would report it is thrown away (cleanup calls such as @unlink / @mkdir are quiet)
DEBUG_ERROR_DETAILS_ENABLED  error details shown to every visitor: Laravel config/app.php `'debug' => true` as a literal
                      (not env('APP_DEBUG')), or ini_set('display_errors', '1') outside any condition
SELF_RECURSION        a function or method that calls itself
OVERLONG_METHOD       own body over overlong_method_lines (default 80) lines; branch density is HIGH_COMPLEXITY
"""
import re

from ...core import make_finding
from ...errdetail import parse_only_try
from ...thresholds import get as threshold
from .common import CALL_TYPES, FUNCTION_LIKE, call_args, call_name, enclosing, iter_nodes, line_of, node_text

_CLOSURES = {"arrow_function", "anonymous_function", "anonymous_function_creation_expression"}  # callbacks belong to their parent
# calls whose failure means lost work (a mail, a write, a webhook, an upload); cleanup and setup calls are not listed
SUPPRESSED_IO_FUNCS = {"mail", "file_get_contents", "file_put_contents", "fwrite", "fputs", "copy", "rename",
                       "move_uploaded_file", "fsockopen", "curl_exec", "stream_socket_client", "ftp_put", "ftp_get",
                       "fopen", "socket_write", "socket_send", "imap_mail", "mb_send_mail"}
DEBUG_FUNCS = {"var_dump", "print_r", "var_export", "dd", "dump", "debug_zval_dump", "ddd", "debug_print_backtrace"}


def _f(rule, node, module, **kw):
    f = make_finding(rule, line_of(node), severity="low", **kw)
    f["module"] = module
    return f


def _self_call(fn, src: bytes):
    name_n = fn.child_by_field_name("name")
    body = fn.child_by_field_name("body")
    if name_n is None or body is None:
        return None
    name = node_text(name_n, src)
    for c in iter_nodes(body):
        if c.type not in CALL_TYPES or enclosing(c, FUNCTION_LIKE - _CLOSURES).id != fn.id:
            continue
        recv, cname = call_name(c, src)
        if cname != name:
            continue
        if fn.type == "function_definition" and c.type == "function_call_expression":
            return c
        if fn.type == "method_declaration" and recv in {"$this", "self", "static"}:
            return c
    return None


_TRUE_RE = re.compile(r"(?i)^(?:true|1|['\"](?:1|on|true|stdout)['\"])$|"
                      # r3-err: read from the environment but defaulting to on: env('APP_DEBUG', true)
                      r"^(?:\(bool\)\s*)?env\(\s*['\"]APP_DEBUG['\"]\s*,\s*(?:true|1|['\"](?:1|true|on)['\"])\s*\)$")


def _debug_error_details(n, src: bytes, path) -> dict | None:
    """DEBUG_ERROR_DETAILS_ENABLED (r2-err)."""
    if n.type == "array_element_initializer" and path is not None and \
            re.search(r"(?:^|/)config/app\.php$", path.as_posix()):
        kids = [c for c in n.named_children]
        if len(kids) == 2 and kids[0].type in {"string", "encapsed_string"} and \
                node_text(kids[0], src).strip("'\"") == "debug" and _TRUE_RE.match(node_text(kids[1], src).strip()) and \
                enclosing(n, {"array_creation_expression"}) is not None and \
                enclosing(enclosing(n, {"array_creation_expression"}), {"array_creation_expression"}) is None:
            return _f("DEBUG_ERROR_DETAILS_ENABLED", n, "php-practices", source="config/app.php 'debug' => true",
                      guard="debug mode hard-coded on instead of env('APP_DEBUG', false)",
                      sink="error pages with stack traces, queries and environment",
                      reason="With debug on, every unhandled exception renders the full trace, SQL and config to the "
                             "visitor in production. Use 'debug' => (bool) env('APP_DEBUG', false).")
    if n.type == "function_call_expression" and call_name(n, src)[1].lower().lstrip("\\") == "ini_set":
        args = call_args(n)
        if len(args) == 2 and node_text(args[0], src).strip("'\"").lower() == "display_errors" and \
                _TRUE_RE.match(node_text(args[1], src).strip()) and \
                enclosing(n, {"if_statement", "switch_statement", "conditional_expression"}) is None:
            return _f("DEBUG_ERROR_DETAILS_ENABLED", n, "php-practices", source="ini_set('display_errors', on)",
                      guard="PHP errors printed into the response, unconditionally",
                      sink="error messages with paths, queries and stack traces",
                      reason="display_errors belongs off in production: log errors instead (log_errors=On) and "
                             "enable display only behind a development check.")
    return None


def analyze(root, src: bytes, focuses: list[str], thresholds: dict | None = None, path=None) -> list[dict]:
    max_lines = threshold(thresholds, "overlong_method_lines")
    out: list[dict] = []
    for n in iter_nodes(root):
        t = n.type
        if "debug" in focuses and t == "function_call_expression":
            _, name = call_name(n, src)
            name = name.lower()
            args = call_args(n)
            if name in DEBUG_FUNCS and not (name in {"print_r", "var_export"} and len(args) > 1):
                out.append(_f("DEBUG_CONSOLE_OUTPUT", n, "php-debug", source=f"{name}(...)",
                              guard="debug dump instead of a logger", sink="HTTP response / stdout",
                              reason="Leftover dumps leak internal data to users and break responses; remove them "
                                     "or use a PSR-3 logger."))
        if "practices" in focuses and t in {"array_element_initializer", "function_call_expression"}:
            dbg = _debug_error_details(n, src, path)
            if dbg is not None:
                out.append(dbg)
        if "quality" not in focuses:
            continue
        if t == "error_suppression_expression" and n.parent is not None and n.parent.type == "expression_statement":
            inner = next((c for c in n.named_children), None)
            fname = call_name(inner, src)[1].lower().lstrip("\\") if inner is not None and \
                inner.type == "function_call_expression" else ""
            if fname in SUPPRESSED_IO_FUNCS:
                out.append(_f("ERROR_SUPPRESSED_CALL", n, "php-quality", source=f"@{fname}(...) result discarded",
                              guard="@ hides the warning and nothing checks the return value",
                              sink="silent failure (mail / write / remote call lost)",
                              reason="The operation can fail with no trace. Drop the @, check the return value "
                                     "(=== false) and log or throw."))
        if t == "catch_clause":
            body = n.child_by_field_name("body")
            if body is not None and (not body.named_children or all(
                    c.type == "return_statement" and not c.named_children for c in body.named_children) and
                    not parse_only_try(n, src)):
                out.append(_f("EMPTY_CATCH_BLOCK", n, "php-quality",
                              source="catch { }" if not body.named_children else "catch { return; }",
                              guard="exception swallowed silently", sink="error handling",
                              reason="Swallowed exceptions hide failures; log, rethrow, or comment why it is safe."))
        elif t in {"function_definition", "method_declaration"}:
            call = _self_call(n, src)
            if call is not None:
                nm = node_text(n.child_by_field_name("name"), src)
                out.append(_f("SELF_RECURSION", call, "php-quality", source=f"{nm}() calls itself",
                              guard="recursion depth depends on the input", sink="call stack",
                              reason="Deep or cyclic input exhausts the stack; use a loop with an explicit stack "
                                     "or a depth limit."))
            body = n.child_by_field_name("body")
            if body is not None:
                lines = body.end_point[0] - body.start_point[0] + 1
                if lines > max_lines:
                    out.append(_f("OVERLONG_METHOD", n, "php-quality",
                                  source=f"function of {lines} lines",
                                  guard=f"exceeds {max_lines} lines",
                                  sink="maintainability",
                                  reason="Long functions are hard to review and test; extract steps."))
    return out
