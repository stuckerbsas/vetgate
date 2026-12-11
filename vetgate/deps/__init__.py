"""Dependency checks for NuGet, npm, Composer and PyPI manifests / lockfiles.

- DEPENDENCY_VULNERABLE (focus `deps`): known advisories via OSV.dev. Opt-in only (`--focus deps` or
  `vetgate deps`): it is the only check that uses the network, so it is not part of `security` or `all`, and it
  never runs in the post-edit or pre-commit hooks (VETGATE_NO_NETWORK=1 is a hard off switch).
- DEPENDENCY_UNPINNED (focus `security`, low, offline): a dependency that accepts any version.
See docs/rules/deps.md.
"""
import os
import re
from pathlib import Path

from ..core import SEVERITY_RANK, finalize, make_finding
from . import manifests, settings
from .osv import Client

RULE = "DEPENDENCY_VULNERABLE"
UNPINNED = "DEPENDENCY_UNPINNED"
OSV_SEVERITY = {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}
LOWER = {"high": "medium", "medium": "low", "low": "low", "info": "info"}
MAX_ADVISORIES_IN_REASON = 3


# ------------------------------------------------------------------ versions

def version_key(v: str) -> tuple:
    """Semver-ish ordering that also fits NuGet 4-part versions: 1.2.3-beta < 1.2.3 < 1.2.3.1."""
    v = v.strip().lstrip("vV").split("+", 1)[0]
    core, _, pre = v.partition("-")
    nums = []
    for part in core.split("."):
        m = re.match(r"(\d*)(.*)", part)
        if m.group(1):
            nums.append(int(m.group(1)))
        tail = m.group(2).lower()
        if re.match(r"(a|b|c|rc|alpha|beta|pre|preview|dev)\d*$", tail) and not pre:
            pre = tail  # PEP 440 pre-release (1.0rc1, 1.0.dev0)
    nums = (nums + [0, 0, 0, 0])[:4]
    pre_key = tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in pre.split(".") if p)
    return (*nums, 0 if pre else 1, pre_key)


def _match_pkg(affected: dict, eco: str, name: str) -> bool:
    pkg = affected.get("package") or {}
    if pkg.get("ecosystem") != eco:
        return False
    if eco == "PyPI":
        return manifests.py_name(str(pkg.get("name", ""))) == manifests.py_name(name)
    return pkg.get("name") == name if eco == "npm" else str(pkg.get("name", "")).lower() == name.lower()


def fixed_version(vuln: dict, eco: str, name: str, version: str) -> str | None:
    """Fix for the range that contains `version`; else the lowest fix above it. None = no fix published."""
    cur = version_key(version)
    containing, above = [], []
    for aff in vuln.get("affected") or []:
        if not _match_pkg(aff, eco, name):
            continue
        for rng in aff.get("ranges") or []:
            if rng.get("type") not in ("SEMVER", "ECOSYSTEM"):
                continue
            introduced = None
            for ev in rng.get("events") or []:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                elif "fixed" in ev:
                    fix = ev["fixed"]
                    if version_key(fix) > cur:
                        above.append(fix)
                        if introduced is None or introduced == "0" or version_key(introduced) <= cur:
                            containing.append(fix)
                    introduced = None
    pool = containing or above
    return min(pool, key=version_key) if pool else None


def advisory_severity(vuln: dict) -> str:
    if str(vuln.get("id", "")).startswith("MAL-"):
        return "high"  # malicious package
    label = str((vuln.get("database_specific") or {}).get("severity") or "").upper()
    if not label:
        for aff in vuln.get("affected") or []:
            label = str((aff.get("database_specific") or {}).get("severity")
                        or (aff.get("ecosystem_specific") or {}).get("severity") or "").upper()
            if label:
                break
    return OSV_SEVERITY.get(label, "medium")


# ------------------------------------------------------------------ findings

def _advisory_label(v: dict) -> str:
    cves = [a for a in v.get("aliases") or [] if a.startswith("CVE-")]
    label = v.get("id", "?") + (f" ({', '.join(cves[:2])})" if cves else "")
    summary = " ".join(str(v.get("summary") or "").split())
    return f"{label}: {summary[:100]}" if summary else label


def _ignored(v: dict, ignore: set[str]) -> bool:
    return bool(ignore) and any(str(x).upper() in ignore for x in [v.get("id", ""), *(v.get("aliases") or [])])


def build_finding(pkg, vulns: list[dict], also_in: list[str], ignore: set[str] | None = None) -> dict | None:
    vulns = [v for v in vulns if not v.get("withdrawn") and not _ignored(v, ignore or set())]
    alias_of = {a for v in vulns for a in (v.get("aliases") or [])}
    vulns = [v for v in vulns if v.get("id") not in alias_of or str(v.get("id", "")).startswith("GHSA-")]
    if not vulns:
        return None
    vulns.sort(key=lambda v: (-SEVERITY_RANK[advisory_severity(v)], v.get("id", "")))
    sev = advisory_severity(vulns[0])
    if pkg.dev:
        sev = LOWER[sev]
    fixes = [fixed_version(v, pkg.ecosystem, pkg.name, pkg.version) for v in vulns]
    known = [f for f in fixes if f]
    target = max(known, key=version_key) if known else None
    unfixed = [v.get("id", "?") for v, f in zip(vulns, fixes) if not f]
    no_details = all(set(v) <= {"id"} for v in vulns)
    guard = (f"upgrade to {target} or later" if target else
             "advisory details unavailable (offline / lookup failed): check the advisory" if no_details else
             "no fixed version published: replace or mitigate")
    if target and unfixed:
        guard += f" (no fix yet for {', '.join(unfixed[:3])})"
    labels = [_advisory_label(v) for v in vulns]
    reason = "; ".join(labels[:MAX_ADVISORIES_IN_REASON])
    if len(labels) > MAX_ADVISORIES_IN_REASON:
        reason += f"; +{len(labels) - MAX_ADVISORIES_IN_REASON} more"
    scope = "dev" if pkg.dev else "prod"
    sink = ("build / test toolchain (dev dependency)" if pkg.dev else "application runtime (shipped dependency)")
    if also_in:
        sink += f"; also in {', '.join(also_in[:3])}" + (f" +{len(also_in) - 3}" if len(also_in) > 3 else "")
    f = make_finding(RULE, pkg.line, engine="osv", severity=sev,
                     source=f"{pkg.name}@{pkg.version} ({pkg.ecosystem}, {scope})",
                     guard=guard, sink=sink, reason=f"Known vulnerability: {reason}")
    f.update({"module": "deps", "language": "deps", "ecosystem": pkg.ecosystem, "package": pkg.name,
              "version": pkg.version, "dev": pkg.dev, "advisories": [v.get("id") for v in vulns], "fixed": target})
    return f


def _name_key(eco: str, name: str) -> tuple:
    return (eco, name if eco == "npm" else manifests.py_name(name) if eco == "PyPI" else name.lower())


def _identity(p) -> tuple:
    return (*_name_key(p.ecosystem, p.name), p.version)


def _display(path: Path) -> str:
    try:
        return path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def collect(paths: list[Path], stop: Path | None = None) -> tuple[dict, dict]:
    """Parse manifests and dedupe package@version. Returns ({identity: [Package...]}, stats)."""
    stats = {"manifests": 0, "skipped_versions": 0, "notes": [], "unpinned": [], "private": set()}
    by_id: dict[tuple, list] = {}
    for path in paths:
        res = manifests.parse(path, stop)
        if res is None:
            continue
        stats["manifests"] += 1
        stats["skipped_versions"] += res.skipped
        if res.error:
            stats["notes"].append(f"deps: {res.error}")
        stats["unpinned"] += res.unpinned
        stats["private"] |= {_name_key(eco, name) for eco, name in res.private}
        for p in res.packages:
            by_id.setdefault(_identity(p), []).append(p)
    return by_id, stats


def _private_ids(by_id: dict, cfg: dict, stop: Path | None, private_names: set | None = None,
                 projects: set | None = None) -> list[tuple]:
    """Identities never sent: [deps] private_packages globs; names a parser saw coming from a private source in
    any manifest (private wins over a public-looking occurrence elsewhere); npm packages from a private registry
    configured in .npmrc / .yarnrc.yml; NuGet ids matched to a private feed of nuget.config
    (settings.nuget_rules), all next to (or above) their manifest."""
    patterns = (cfg.get("deps") or {}).get("private_packages", [])
    rules: dict[Path, tuple] = {}
    nuget: dict[Path, settings.NugetRules] = {}
    private_names = private_names or set()
    out = []
    for ident, occ in by_id.items():
        private = (bool(patterns) and settings.is_private(occ[0].name, patterns)) or ident[:2] in private_names
        if not private and ident[0] == "NuGet":
            for p in occ:
                d = p.file.parent
                if d not in nuget:
                    nuget[d] = settings.nuget_rules(d, stop)
                if nuget[d].is_private(p.name, projects or set()):
                    private = True
                    break
        if not private and ident[0] == "npm":
            for p in occ:
                d = p.file.parent
                if d not in rules:
                    rules[d] = settings.registry_rules(d, stop)
                scopes, all_private = rules[d]
                name = p.name.lower()
                if all_private or (name.startswith("@") and name.split("/", 1)[0] in scopes):
                    private = True
                    break
        if private:
            out.append(ident)
    return out


def _primary(occurrences: list):
    """Where to report: a prod occurrence first, then the declared manifest over a lockfile, then path order."""
    occ = sorted(occurrences, key=lambda p: (p.dev, p.lockfile, str(p.file), p.line))
    primary = occ[0]
    primary.dev = all(p.dev for p in occurrences)  # dev-only when every occurrence is dev
    others = sorted({_display(p.file) for p in occ[1:] if p.file != primary.file})
    return primary, others


def scan(paths: list[Path], *, offline: bool = False, min_severity: str = "medium", disabled: set | None = None,
         cfg: dict | None = None, transport=None, cache_root: Path | None = None, stop: Path | None = None):
    """Manifests -> OSV -> per-file results (same shape as language results) and a stats dict."""
    from ..config import apply_severity, is_excluded
    cfg = cfg or {}
    paths = [p for p in paths if not is_excluded(p, cfg)]
    by_id, stats = collect(paths, stop)
    private = _private_ids(by_id, cfg, stop, stats["private"], settings.project_tokens(paths))
    for ident in private:
        del by_id[ident]
    if private:
        stats["notes"].append(f"deps: {len(private)} private package(s) not sent to OSV "
                              "([deps] private_packages, .npmrc / .yarnrc.yml / nuget.config feeds, private "
                              "Composer repositories / lockfile URLs, requirements index options)")
    unseen = len(stats["private"] - {i[:2] for i in private})
    if unseen:
        stats["notes"].append(f"deps: {unseen} package(s) from a private source (lockfile URL, path / VCS "
                              "repository, private index) skipped")
    ignore, expired = settings.active_ignores(cfg)
    stats["notes"] += expired
    client = Client(offline=offline, transport=transport, cache_root=cache_root)
    answers = client.query(list(by_id)) if by_id else {}
    all_ids = [i for ids in answers.values() for i in ids]
    details = client.vulns(all_ids) if all_ids else {}
    per_file: dict[Path, list] = {}
    for ident, ids in answers.items():
        if not ids:
            continue
        primary, others = _primary(by_id[ident])
        try:
            f = build_finding(primary, [details.get(i) or {"id": i} for i in ids], others, ignore)
        except Exception as e:  # noqa: BLE001  a malformed advisory must not crash the gate
            stats["notes"].append(f"deps: advisory data for {primary.name} unreadable ({type(e).__name__})")
            continue
        if f:
            per_file.setdefault(primary.file, []).append(f)
    results = []
    for file, findings in sorted(per_file.items(), key=lambda kv: str(kv[0])):
        apply_severity(findings, cfg)
        try:
            source = file.read_bytes()
        except OSError:
            source = None
        kept = finalize(file, findings, min_severity, source, disabled)
        results.append({"file": str(file), "language": "deps", "syntax_errors": [], "findings": kept})
    stats.update({"packages": len(by_id), "vulnerable": sum(len(r["findings"]) for r in results),
                  "checked": len(answers)})
    stats["notes"] += client.notes
    if stats["skipped_versions"]:
        stats["notes"].append(f"deps: {stats['skipped_versions']} dependency entr(ies) without an exact version "
                              "skipped (ranges, floating, git/file/workspace or private registry)")
    if not client.cache.ok:
        stats["notes"].append("deps: cache directory not writable; results were not cached")
    return results, stats


# ------------------------------------------------------------------ offline: DEPENDENCY_UNPINNED

def unpinned_finding(u) -> dict:
    f = make_finding(UNPINNED, u.line, severity="low", source=f"{u.name} {u.spec!r} ({u.ecosystem}, "
                     f"{'dev' if u.dev else 'prod'})", guard="no exact version and no lockfile pin",
                     sink="dependency resolved at install time",
                     reason="Any future release (including a compromised or breaking one) is installed silently; "
                            "pin an exact version or commit a lockfile.")
    f.update({"module": "deps", "language": "deps", "ecosystem": u.ecosystem, "package": u.name, "dev": u.dev})
    return f


def unpinned_results(paths: list[Path], *, cfg: dict | None = None, min_severity: str = "low",
                     disabled: set | None = None, stop: Path | None = None) -> list[dict]:
    """DEPENDENCY_UNPINNED per manifest (offline, no network)."""
    from ..config import apply_severity
    _, stats = collect(paths, stop)
    by_file: dict[Path, list] = {}
    for u in stats["unpinned"]:
        by_file.setdefault(u.file, []).append(unpinned_finding(u))
    out = []
    for file, fds in sorted(by_file.items(), key=lambda kv: str(kv[0])):
        apply_severity(fds, cfg or {})
        try:
            source = file.read_bytes()
        except OSError:
            source = None
        kept = finalize(file, fds, min_severity, source, disabled)
        if kept:
            out.append({"file": str(file), "language": "deps", "syntax_errors": [], "findings": kept})
    return out


def _merge(results: list[dict], file: Path, kept: list[dict]) -> None:
    for r in results:
        if r["file"] == str(file):
            r["findings"].extend(kept)
            return
    results.append({"file": str(file), "language": "deps", "syntax_errors": [], "findings": kept})


def run_cli(args, cfg: dict, targets: list[Path], candidates: list[Path], full_scan: bool, results: list[dict],
            min_sev: str) -> dict:
    """CLI glue: DEPENDENCY_UNPINNED under `security` (offline), DEPENDENCY_VULNERABLE under `deps` (network).
    Full scans walk the targets for manifests; --diff / --files-from only look at the listed manifests."""
    from ..baseline import find_root
    from ..config import is_excluded
    focuses = set(args.focus) | ({"security"} if "all" in args.focus else set())
    paths = manifests.discover(targets) if full_scan else [c for c in candidates if c.is_file() and manifests.is_manifest(c)]
    paths = [p for p in paths if not is_excluded(p, cfg)]
    if not paths:
        return {}
    stop = find_root(targets[0]) if targets else None
    disabled = set(args.disable)
    info: dict = {"notes": []}
    if "security" in focuses:
        for r in unpinned_results(paths, cfg=cfg, min_severity=min_sev, disabled=disabled, stop=stop):
            _merge(results, Path(r["file"]), r["findings"])
    if "deps" in args.focus:
        if os.environ.get("VETGATE_NO_NETWORK"):
            info["notes"].append("deps: skipped (VETGATE_NO_NETWORK is set; hooks never run the deps focus)")
            return info
        dep_results, stats = scan(paths, offline=getattr(args, "offline", False), min_severity=min_sev,
                                  disabled=disabled, cfg=cfg, stop=stop)
        for r in dep_results:
            if r["findings"]:
                _merge(results, Path(r["file"]), r["findings"])
        info["notes"] += stats["notes"]
        info["deps"] = {k: stats[k] for k in ("manifests", "packages", "checked", "vulnerable", "skipped_versions")}
    return info if info["notes"] or "deps" in info else {}
