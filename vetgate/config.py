"""Per-repo configuration: `.vetgate.toml` at the git top-level (or the scan root).

Read by the CLI, the PostToolUse hook and the pre-commit hook. CLI flags always override the file.
Unknown keys or bad values print a warning on stderr and are ignored; a config file never crashes the gate.
"""
import fnmatch
import sys
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

from . import thresholds as _thresholds

CONFIG_NAME = ".vetgate.toml"
SEVERITIES = ("info", "low", "medium", "high")
FOCUSES = ("security", "debug", "quality", "practices", "performance", "all", "deps", "seo")
THRESHOLDS = tuple(_thresholds.DEFAULTS)  # defaults live in vetgate/thresholds.py
TOP_KEYS = ("focus", "min_severity", "disable", "exclude", "include_tests", "strict_ignores", "thresholds", "severity",
            "deps")


def _warn(msg: str) -> None:
    print(f"vetgate: config: {msg}", file=sys.stderr)


def repo_root(start: Path) -> Path:
    """Git top-level of `start` (a file or directory), else the directory itself."""
    from .gitsafe import toplevel
    d = start if start.is_dir() else start.parent
    top = toplevel(d)
    return top if top is not None else d


def _str_list(key: str, value) -> list[str]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        _warn(f"'{key}' must be a list of strings; ignored")
        return []
    return value


def parse(data: dict, origin: str = CONFIG_NAME) -> dict:
    """Validate raw TOML data into a normalized config dict (only valid keys survive)."""
    cfg: dict = {}
    for key in data:
        if key not in TOP_KEYS:
            _warn(f"unknown key '{key}' in {origin}; ignored")
    if "focus" in data:
        focus = _str_list("focus", data["focus"])
        bad = [f for f in focus if f not in FOCUSES]
        if bad:
            _warn(f"unknown focus {', '.join(bad)}; ignored")
        if [f for f in focus if f in FOCUSES]:
            cfg["focus"] = [f for f in focus if f in FOCUSES]
    if "min_severity" in data:
        if data["min_severity"] in SEVERITIES:
            cfg["min_severity"] = data["min_severity"]
        else:
            _warn(f"min_severity must be one of {', '.join(SEVERITIES)}; ignored")
    for key in ("disable", "exclude"):
        if key in data:
            cfg[key] = _str_list(key, data[key])
    if "include_tests" in data:
        if isinstance(data["include_tests"], bool):
            cfg["include_tests"] = data["include_tests"]
        else:
            _warn("include_tests must be true or false; ignored")
    if "strict_ignores" in data:
        if isinstance(data["strict_ignores"], bool):
            cfg["strict_ignores"] = data["strict_ignores"]
        else:
            _warn("strict_ignores must be true or false; ignored")
    th = data.get("thresholds", {})
    if not isinstance(th, dict):
        _warn("[thresholds] must be a table; ignored")
        th = {}
    for key, value in th.items():
        if key in _thresholds.DEPRECATED:
            _warn(f"threshold '{key}' is deprecated and ignored: {_thresholds.DEPRECATED[key]}")
        elif key not in THRESHOLDS:
            _warn(f"unknown threshold '{key}'; ignored")
        elif isinstance(value, bool) or not isinstance(value, int) or value < 1:
            _warn(f"threshold '{key}' must be a positive integer; ignored")
        else:
            cfg.setdefault("thresholds", {})[key] = value
    sev = data.get("severity", {})
    if not isinstance(sev, dict):
        _warn("[severity] must be a table; ignored")
        sev = {}
    for rule, value in sev.items():
        if value in SEVERITIES:
            cfg.setdefault("severity", {})[rule] = value
        else:
            _warn(f"severity for '{rule}' must be one of {', '.join(SEVERITIES)}; ignored")
    if "deps" in data:  # [deps] private_packages / ignore_advisories (vetgate/deps/settings.py)
        from .deps.settings import parse as parse_deps
        deps_cfg = parse_deps(data["deps"], _warn)
        if deps_cfg:
            cfg["deps"] = deps_cfg
    return cfg


def load(path: Path) -> dict:
    """Load and validate one config file. A missing or unreadable file yields {} plus a warning."""
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        _warn(f"{path} not found; ignored")
        return {}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
        _warn(f"cannot read {path}: {e}; ignored")
        return {}
    cfg = parse(data, str(path))
    cfg["root"] = path.resolve().parent
    return cfg


def discover(start: Path) -> dict:
    """Config for `start`: `.vetgate.toml` in the git top-level, else in the scan root. {} when none."""
    root = repo_root(start)
    d = start if start.is_dir() else start.parent
    for cand in (root / CONFIG_NAME, d / CONFIG_NAME):
        if cand.is_file():
            return load(cand)
    return {}


def is_excluded(path: Path, cfg: dict) -> bool:
    """True when `path` matches an `exclude` glob (relative to the config root, '/' separators)."""
    patterns = cfg.get("exclude")
    if not patterns:
        return False
    root = cfg.get("root") or Path.cwd()
    try:
        rel = path.resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return False
    return any(fnmatch.fnmatch(rel, p) or (p.endswith("/**") and rel.startswith(p[:-2])) for p in patterns)


def apply_severity(findings: list[dict], cfg: dict) -> list[dict]:
    """Per-rule severity overrides from the [severity] table (in place)."""
    overrides = cfg.get("severity") or {}
    for f in findings:
        if f.get("rule") in overrides:
            f["severity"] = overrides[f["rule"]]
    return findings
