

from __future__ import annotations
from .presence import path_entries, path_is_dir
from .deps import Any, Dict, List, Optional, Path, Tuple
from .config import CONFIG
from .knowledge import _JOURNALD_LEVELS
from .paths import Unit, size_bytes, timespan_s
from .rsyslog_checks import _safe_check

# ═══════════════════════════════════════════════════════════════
# SYSTEMD-JOURNALD
# ═══════════════════════════════════════════════════════════════

_JD_DROPIN_DIRS = ("/etc/systemd/journald.conf.d", "/run/systemd/journald.conf.d",
                   "/usr/lib/systemd/journald.conf.d", "/usr/local/lib/systemd/journald.conf.d")

def jd_load(u: Unit) -> None:
    M: Dict[str, Any] = {"keys": {}, "lines": {}}
    u.model = M
    files: List[Path] = list(u.paths)
    drop: Dict[str, Path] = {}
    dirs: List[Path] = [p.parent / "journald.conf.d" for p in u.paths if p.name == "journald.conf"]
    if u.ctx.root:
        dirs += [u.ctx.real(d) for d in _JD_DROPIN_DIRS]
    for rd in dirs:
        if path_is_dir(rd):
            for x in sorted(path_entries(rd)):
                if x.suffix == ".conf" and x.name not in drop:
                    drop[x.name] = x
    for name in sorted(drop):
        if drop[name] not in files:
            files.append(drop[name])
    main = [f for f in files if f.name == "journald.conf"]
    rest = sorted((f for f in files if f.name != "journald.conf"), key=lambda x: x.name)
    for p in main + rest:
        txt = u.read(p)
        if txt is None:
            continue
        disp = u.ctx.display(p)
        section_name = ""
        for n, raw in enumerate(txt.splitlines(), 1):
            line = raw.strip()
            if not line or line[0] in "#;":
                continue
            if line.startswith("["):
                section_name = line.strip("[]").strip()
                continue
            if "=" not in line or section_name.lower() != "journal":
                continue
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            M["keys"][k] = v
            M["lines"][k] = (disp, n)

def jd(u: Unit, key: str, default: str = "") -> Tuple[str, str, int]:
    M = u.model
    if key in M["keys"]:
        d, ln = M["lines"][key]
        return M["keys"][key], d, ln
    return default, "", 0

def _yes(v: str) -> Optional[bool]:
    return {"yes": True, "true": True, "on": True, "1": True, "no": False, "false": False, "off": False,
            "0": False}.get(v.strip().lower())

def check_journald(u: Unit) -> None:
    st, d, ln = jd(u, "Storage", "auto")
    s = st.lower()
    jdir = u.ctx.real("/var/log/journal")
    if s == "none":
        u.add("OSX-060", evidence="Storage=none (journal discarded)", file=d, line=ln, severity="high")
    elif s == "volatile":
        u.add("OSX-060", evidence="Storage=volatile", file=d, line=ln)
    elif s == "persistent":
        u.add("OSX-095", evidence="Storage=persistent", file=d, line=ln)
    elif s == "auto":
        if path_is_dir(jdir):
            u.add("OSX-095", evidence="Storage=auto with /var/log/journal present", file=d, line=ln)
        else:
            u.add("OSX-070", evidence="Storage=" + st + ("" if d else " (default)"), file=d, line=ln)
    fs, d, ln = jd(u, "ForwardToSyslog", "")
    js = u.ctx.shared
    if fs and _yes(fs) is False and js.get("rsyslog_present") and not js.get("rsyslog_imjournal"):
        u.add("OSX-061", evidence="ForwardToSyslog=" + fs + "; rsyslog uses imuxsock only", file=d, line=ln)
    seal, d, ln = jd(u, "Seal", "")
    if seal and _yes(seal) is False and path_is_dir(jdir):
        fss = []
        try:
            fss = [x for x in jdir.glob("*/fss")]
        except OSError:
            pass
        if fss:
            u.add("OSX-062", evidence="Seal=no; " + u.ctx.display(fss[0]) + " exists", file=d, line=ln)
    v, d, ln = jd(u, "SystemMaxUse", "")
    if v:
        b = size_bytes(v)
        lim = int(CONFIG.get("min_journal_mb", 64)) * 1024 * 1024
        if b is not None and b < lim:
            u.add("OSX-063", evidence="SystemMaxUse=" + v, file=d, line=ln,
                  severity="medium" if b < 16 * 1024 * 1024 else "low")
    v, d, ln = jd(u, "MaxRetentionSec", "")
    if v:
        secs = timespan_s(v)
        mind = int(CONFIG.get("min_retention_days", 7))
        if secs is not None and 0 < secs < mind * 86400:
            u.add("OSX-064", evidence="MaxRetentionSec=" + v + " (< " + str(mind) + " days)", file=d, line=ln,
                  severity="high" if secs < 86400 else "medium")
    v, d, ln = jd(u, "MaxLevelStore", "")
    if v:
        lv = v.strip().lower()
        idx = int(lv) if lv.isdigit() else (_JOURNALD_LEVELS.index(lv) if lv in _JOURNALD_LEVELS else 7)
        if idx < 6:
            u.add("OSX-065", evidence="MaxLevelStore=" + v, file=d, line=ln, severity="medium" if idx <= 4 else "low")
    for key in ("RateLimitIntervalSec", "RateLimitInterval", "RateLimitBurst"):
        v, d, ln = jd(u, key, "")
        if v and (v.strip() == "0" or timespan_s(v) == 0):
            u.add("OSX-066", evidence=key + "=" + v, file=d, line=ln)
    v, d, ln = jd(u, "ForwardToConsole", "")
    if v and _yes(v):
        tty, _d2, _l2 = jd(u, "TTYPath", "/dev/console")
        u.add("OSX-068", evidence="ForwardToConsole=" + v + " TTYPath=" + tty, file=d, line=ln)
def jd_summary(u: Unit) -> Dict[str, Any]:
    return {"role": "systemd-journald", "files": len(u.files),
            "Storage": jd(u, "Storage", "auto")[0], "SystemMaxUse": jd(u, "SystemMaxUse", "default")[0],
            "MaxRetentionSec": jd(u, "MaxRetentionSec", "0 (off)")[0],
            "ForwardToSyslog": jd(u, "ForwardToSyslog", "default")[0], "Seal": jd(u, "Seal", "yes")[0],
            "MaxLevelStore": jd(u, "MaxLevelStore", "debug")[0]}

def audit_journald(u: Unit) -> None:
    jd_load(u)
    _safe_check(u, check_journald)
