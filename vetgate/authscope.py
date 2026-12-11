"""Shared scope decisions for ENDPOINT_NO_AUTH (C#, Node, PHP).

The rule means "this endpoint sits outside the app's authentication". Two shapes make that claim empty:

- an endpoint that must be reachable without a session (login, sign-up, password reset, token refresh, OAuth
  callback, health probe): asking for [Authorize] there is wrong advice;
- an app where nothing authenticates at all (a completed project walk finds no auth scheme, no auth middleware, no
  user / session / Authorization-header read): there is no auth to be outside of. The app is anonymous by design or
  protected in front of it (gateway, VPN); the scan cannot tell which. Admin-looking endpoints still report there:
  an admin surface with no auth anywhere is the classic missing-authentication bug.

Hook / --diff scope and paths outside a git checkout never take the second exit (no walk: keep reporting)."""
from __future__ import annotations

import re

from .payments import tokens

ADMIN_WORDS = {"admin", "admins", "administrator", "administration", "backoffice", "superadmin", "superuser",
               "staff", "internal", "sudo"}
# endpoints that are anonymous by necessity (the caller has no session yet, or is a probe)
_ANON_JOINED = {"login", "logon", "signin", "signup", "register", "registration", "forgotpassword", "resetpassword",
                "passwordreset", "refreshtoken", "tokenrefresh", "verifyemail", "confirmemail", "healthz", "readyz",
                "livez", "oauthcallback", "oauthtoken", "connecttoken", "authtoken"}
_ANON_WORDS = {"login", "logon", "signin", "signup", "register", "registration", "health", "healthz", "readyz",
               "livez", "ping", "forgot"}


def _joined(text: str) -> set[str]:
    toks = tokens(text)
    return set(toks) | {a + b for a, b in zip(toks, toks[1:])}


def is_admin_scope(*texts: str) -> bool:
    return any(ADMIN_WORDS & set(tokens(t)) for t in texts if t)


def is_anonymous_endpoint(*texts: str) -> bool:
    """Method name / route segments of an endpoint that must work without a session."""
    for t in texts:
        if not t:
            continue
        words = _joined(t)
        if words & _ANON_WORDS or words & _ANON_JOINED:
            return True
    return False


def walk_covers(path) -> bool:
    """The project walk reads the folder of `path` (it skips tests, fixtures, vendor...): only then can its "absent"
    answer speak for this file's neighbourhood."""
    from pathlib import Path
    from .globallimit import project_root
    from .projectfacts import SKIP_DIRS
    p = Path(str(path))
    try:
        rel = p.resolve().relative_to(project_root(p).resolve()).parts[:-1]
    except (OSError, ValueError):
        return False
    return not any(part in SKIP_DIRS for part in rel)


def app_without_auth(path, fact: str, code: str | None = None) -> bool:
    """A completed walk of the git project found no sign of authentication (`fact`), the analyzed file included."""
    if path is None or not walk_covers(path):
        return False
    from .projectfacts import proves_absent
    return proves_absent(path, (fact,), code)
