

from __future__ import annotations
from .presence import path_is_dir
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, time
from .constants import __version__
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .journald import audit_journald, jd_summary
from .logrotate import _VERSION_PKG, audit_logrotate, audit_varlog, check_config_perms, lr_summary, varlog_summary
from .paths import Ctx, Unit, dpkg_versions, expand_dir
from .rsyslog_checks import _safe_check, audit_rsyslog, rs_summary
from .syslogng import audit_syslogng, sn_summary
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))


_AUDITORS: Dict[str, Tuple[Any, Any]] = {
    "rsyslog":   (audit_rsyslog, rs_summary), "syslogng":  (audit_syslogng, sn_summary),
    "journald":  (audit_journald, jd_summary), "logrotate": (audit_logrotate, lr_summary),
    "varlog":    (audit_varlog, varlog_summary),
}

_PRODUCT_ORDER = ("rsyslog", "syslogng", "journald", "logrotate", "varlog")

def audit_unit(u: Unit, versions: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    t0 = time.time()
    fn, sfn = _AUDITORS[u.product]
    try:
        fn(u)
    except Exception as e:
        u.add("OSX-093", evidence=type(e).__name__ + ": " + str(e))
    for disp, e in u.read_errors:
        u.add("OSX-092", file=disp, evidence=e)
    _safe_check(u, check_config_perms)
    summary: Dict[str, Any] = {}
    role = PRODUCTS.get(u.product, u.product)
    try:
        summary = sfn(u) if (u.files or u.product == "varlog") else {}
        role = summary.get("role", role)
    except Exception as e:
        u.add("OSX-093", evidence="summary: " + type(e).__name__ + ": " + str(e))
    for pkg in _VERSION_PKG.get(u.product, ()):
        if versions and pkg in versions:
            u.add("OSX-090", evidence=pkg + " " + versions[pkg], file="/var/lib/dpkg/status")
            summary["version"] = versions[pkg]
            break
    if u.files or u.product == "varlog":
        u.add("OSX-091", evidence=role + ", " + str(len(u.files) if u.product != "varlog" else
                                               u.model.get("files", 0)) + " file(s)")
    ff = sort_findings(dedupe(u.findings))
    return {
        "target": u.display, "path": str(u.paths[0]) if u.paths else u.display,
        "kind": u.product, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: product → list of files / directories (each becomes one report)."""
    reports: List[Dict[str, Any]] = []
    ctx.shared.clear()
    versions = dpkg_versions(ctx)
    for product in _PRODUCT_ORDER:
        for p in targets.get(product, []):
            if product == "varlog":
                paths = [p]
            else:
                paths = expand_dir(p, product)
                if not paths:
                    continue
            disp = ctx.display(p) + ("/" if path_is_dir(p) and product != "varlog" else "")
            reports.append(audit_unit(Unit(product, paths, ctx, disp), versions))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OSyslogX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports, "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
