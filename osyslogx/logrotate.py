

from __future__ import annotations
from .presence import path_entries, path_exists, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, os, re, shlex, stat
from .config import CONFIG
from .knowledge import _AUTH_LOG_RE, _GENERAL_LOG_RE
from .paths import Ctx, Unit, file_mode, fmt_mode, gid_of, in_tmp, is_world_writable, lmode, mode_str, parse_mode, writable_chain
from .rsyslog_checks import _safe_check

# ═══════════════════════════════════════════════════════════════
# LOGROTATE
# ═══════════════════════════════════════════════════════════════

_LR_PERIOD = {"hourly": 1.0 / 24, "daily": 1, "weekly": 7, "monthly": 30, "yearly": 365}
_LR_SCRIPTS = ("postrotate", "prerotate", "firstaction", "lastaction", "preremove")
_LR_TABOO = (".rpmorig", ".rpmsave", ",v", ".swp", ".rpmnew", "~", ".cfsaved", ".rhn-cfg-tmp-*",
             ".dpkg-old", ".dpkg-dist", ".dpkg-new", ".disabled", ".bak", ".ucf-old")

def lr_load(u: Unit) -> None:
    M: Dict[str, Any] = {"globals": {}, "stanzas": []}
    u.model = M

    def apply(opts: Dict[str, Any], key: str, val: str) -> None:
        if key in _LR_PERIOD:
            opts["period"] = key
        elif key == "nocreate":
            opts.pop("create", None)
            opts["nocreate"] = True
        elif key == "create":
            opts["create"] = val
            opts.pop("nocreate", None)
        elif key == "nocopytruncate":
            opts.pop("copytruncate", None)
        elif key == "nomissingok":
            opts.pop("missingok", None)
        elif key == "noolddir":
            opts.pop("olddir", None)
        else:
            opts[key] = val if val else True

    def process(p: Path, depth: int = 0) -> None:
        if depth > 6:
            return
        if path_is_dir(p):
            for x in sorted(path_entries(p)):
                if path_is_file(x) and not x.name.startswith(".") and not x.name.endswith(_LR_TABOO):
                    process(x, depth + 1)
            return
        txt = u.read(p)
        if txt is None:
            return
        disp = u.ctx.display(p)
        cur: Optional[Dict[str, Any]] = None
        script: Optional[Dict[str, Any]] = None
        pending: List[str] = []
        for n, raw in enumerate(txt.splitlines(), 1):
            if script is not None:
                if raw.strip() == "endscript":
                    script = None
                else:
                    script["lines"].append((n, raw))
                continue
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.endswith("{") or (line == "{" and pending):
                head = line[:-1].strip()
                try:
                    paths = shlex.split(head) if head else list(pending)
                except ValueError:
                    paths = head.split()
                pending = []
                cur = {"paths": paths, "opts": dict(M["globals"]), "scripts": [], "file": disp, "line": n}
                M["stanzas"].append(cur)
                continue
            if line == "}":
                cur = None
                continue
            parts = line.split(None, 1)
            key = parts[0].lower()
            val = parts[1].strip() if len(parts) > 1 else ""
            if key.startswith("/") or key.startswith("\""):
                pending.extend(shlex.split(line) if "\"" in line else line.split())
                continue
            if key in _LR_SCRIPTS:
                script = {"kind": key, "lines": [], "line": n}
                if cur is not None:
                    cur["scripts"].append(script)
                else:
                    M.setdefault("global_scripts", []).append(script)
                continue
            if key == "include" and cur is None:
                inc = u.ctx.real(val.strip("\"'"), p.parent)
                u.include_dirs.append((inc, disp, n))
                process(inc, depth + 1)
                continue
            target = cur["opts"] if cur is not None else M["globals"]
            apply(target, key, val)
            if cur is not None:
                cur.setdefault("lines", {})[key] = n

    for p in u.paths:
        process(p)

def lr_is_auth(paths: List[str]) -> bool:
    return any(_AUTH_LOG_RE.search(x.rstrip("*").rstrip(".")) or _AUTH_LOG_RE.search(x.replace("*", ""))
               for x in paths)

def check_logrotate(u: Unit) -> None:
    M = u.model
    min_days = int(CONFIG.get("min_auth_retention_d", 30))
    checked_dirs: Set[str] = set()
    for sz in M["stanzas"]:
        o = sz["opts"]
        f, ln = sz["file"], sz["line"]
        lines = sz.get("lines", {})
        ev_paths = " ".join(sz["paths"])[:80]
        auth = lr_is_auth(sz["paths"])
        rot_raw = str(o.get("rotate", "0"))
        try:
            rot = int(rot_raw)
        except ValueError:
            rot = 0
        if auth:
            if rot <= 0:
                u.add("OSX-071", evidence=ev_paths + " rotate " + rot_raw + ("" if "rotate" in o else " (default)"),
                      file=f, line=lines.get("rotate", ln))
            else:
                per = _LR_PERIOD.get(str(o.get("period", "")), None)
                days: Optional[float] = None
                if per is not None:
                    days = rot * per
                elif "size" not in o and "maxsize" not in o:
                    days = rot * 7
                if o.get("maxage") and str(o["maxage"]).isdigit():
                    ma = int(o["maxage"])
                    days = ma if days is None else min(days, ma)
                if days is not None and days < min_days:
                    u.add("OSX-072", evidence=ev_paths + " ≈ " + str(round(days, 1)) + " days (rotate " + rot_raw +
                          " " + str(o.get("period", "weekly?")) + (", maxage " + str(o["maxage"]) if o.get("maxage") else "")
                          + ")", file=f, line=lines.get("rotate", ln))
                elif days is not None:
                    u.add("OSX-098", evidence=ev_paths + " ≈ " + str(round(days)) + " days", file=f, line=ln)
            if o.get("copytruncate"):
                u.add("OSX-076", evidence=ev_paths, file=f, line=lines.get("copytruncate", ln))
            if "create" not in o and not o.get("nocreate"):
                u.add("OSX-077", evidence=ev_paths, file=f, line=ln)
        cv = o.get("create")
        if isinstance(cv, str) and cv:
            cm = parse_mode(cv.split()[0])
            if cm is not None and cm & 0o002:
                u.add("OSX-073", evidence=ev_paths + " create " + cv, file=f, line=lines.get("create", ln))
            elif cm is not None and cm & 0o004 and auth:
                u.add("OSX-073", evidence=ev_paths + " create " + cv, file=f, line=lines.get("create", ln),
                      severity="medium")
        # su / directory safety
        if not o.get("su") and CONFIG.get("check_perms", True):
            for pth in sz["paths"]:
                par = u.ctx.real(pth).parent
                key = str(par)
                if key in checked_dirs or not path_is_dir(par):
                    continue
                checked_dirs.add(key)
                m, gid = file_mode(par) or 0, gid_of(par)
                if m & 0o002:
                    u.add("OSX-074", evidence=u.ctx.display(par) + " " + fmt_mode(m) + " (world-writable), no su",
                          file=f, line=ln)
                elif m & 0o020 and gid != 0:
                    u.add("OSX-074", evidence=u.ctx.display(par) + " " + fmt_mode(m) + " (group-writable), no su",
                          file=f, line=ln, severity="medium")
        # scripts
        for sc in sz["scripts"]:
            _lr_check_script(u, sc, sz["paths"], f)
        od = o.get("olddir")
        if isinstance(od, str) and od:
            odp = u.ctx.real(od.split()[0], u.ctx.real(sz["paths"][0]).parent if sz["paths"] else None)
            if (path_is_dir(odp) and is_world_writable(odp)) or in_tmp(od):
                u.add("OSX-079", evidence="olddir " + od + " " + (mode_str(odp) if path_exists(odp) else ""), file=f,
                      line=lines.get("olddir", ln))
    for sc in M.get("global_scripts", []):
        _lr_check_script(u, sc, [], u.display)

def _lr_check_script(u: Unit, sc: Dict[str, Any], logpaths: List[str], disp: str) -> None:
    for n, raw in sc["lines"]:
        cmd = raw.strip()
        if not cmd or cmd.startswith("#"):
            continue
        for tok in re.findall(r"(?<![\w$.])(/[\w.+\-/]+)", cmd):
            if tok.startswith(("/dev/", "/proc/", "/sys/")) or tok in logpaths:
                continue
            if in_tmp(tok):
                u.add("OSX-075", evidence=sc["kind"] + ": " + cmd[:80] + " (temp dir)", file=disp, line=n)
                continue
            rp = u.ctx.real(tok)
            if not path_is_file(rp):
                continue
            wc = writable_chain(rp, u.ctx)
            if wc:
                u.add("OSX-075", evidence=sc["kind"] + ": " + tok + " — " + wc, file=disp, line=n)

def lr_summary(u: Unit) -> Dict[str, Any]:
    M = u.model
    g = M["globals"]
    return {"role": "logrotate", "files": len(u.files), "stanzas": len(M["stanzas"]),
            "global rotate": g.get("rotate", "0 (default)"), "global period": g.get("period", "-"),
            "global create": g.get("create", "-") if not g.get("nocreate") else "nocreate",
            "auth stanzas": sum(1 for s in M["stanzas"] if lr_is_auth(s["paths"]))}

def audit_logrotate(u: Unit) -> None:
    lr_load(u)
    _safe_check(u, check_logrotate)

# ═══════════════════════════════════════════════════════════════
# /var/log PERMISSION WALK
# ═══════════════════════════════════════════════════════════════

def audit_varlog(u: Unit) -> None:
    base = u.paths[0]
    M: Dict[str, Any] = {"dirs": 0, "files": 0, "symlinks": 0, "truncated": False}
    u.model = M
    m = lmode(base)
    if m is None:
        u.read_errors.append((u.display, "not accessible"))
        return
    if m & 0o002:
        u.add("OSX-081", evidence=u.display + " " + fmt_mode(m) + (" (sticky)" if m & stat.S_ISVTX else ""),
              file=u.display, severity="medium" if m & stat.S_ISVTX else None)
    max_files = int(CONFIG.get("max_files", 5000))
    max_depth = int(CONFIG.get("max_depth", 6))
    base_s = os.path.abspath(base)
    for dp, dns, fns in os.walk(base, followlinks=False):
        depth = dp[len(base_s):].count(os.sep)
        if depth >= max_depth:
            dns[:] = []
        for dn in list(dns):
            p = Path(dp) / dn
            M["dirs"] += 1
            if p.is_symlink():
                fns.append(dn)
                continue
            dm = lmode(p) or 0
            if dm & 0o002 and not dm & stat.S_ISVTX:
                u.add("OSX-087", evidence=u.ctx.display(p) + " " + fmt_mode(dm), file=u.ctx.display(p))
        for fn in fns:
            M["files"] += 1
            if M["files"] > max_files:
                M["truncated"] = True
                dns[:] = []
                break
            p = Path(dp) / fn
            disp = u.ctx.display(p)
            if p.is_symlink():
                M["symlinks"] += 1
                try:
                    tgt = os.readlink(p)
                except OSError:
                    continue
                abs_t = tgt if tgt.startswith("/") else os.path.normpath(os.path.join(dp, tgt))
                if tgt.startswith("/") and u.ctx.root:
                    abs_t = str(u.ctx.real(tgt))
                if tgt == "/dev/null" or fn == "README" and abs_t.endswith("/doc/systemd/README.logs"):
                    continue            # the second one comes with systemd itself
                if not (abs_t == base_s or abs_t.startswith(base_s + os.sep)):
                    u.add("OSX-088", evidence=disp + " → " + tgt, file=disp)
                continue
            fm = lmode(p)
            if fm is None or not stat.S_ISREG(p.lstat().st_mode):
                continue
            name = fn.lower()
            rel = disp.lower()
            ev = disp + " " + fmt_mode(fm)
            if re.match(r"^wtmp(\.\d+|\.gz|-\d{8})?$", name) or name == "utmp":
                if fm & 0o002:
                    u.add("OSX-083", evidence=ev, file=disp)
                continue
            if re.match(r"^btmp(\.\d+|\.gz|-\d{8})?$", name):
                if fm & 0o002:
                    u.add("OSX-084", evidence=ev + " (world-writable)", file=disp, severity="high")
                elif fm & 0o004:
                    u.add("OSX-084", evidence=ev, file=disp)
                continue
            if name in ("lastlog", "faillog", "tallylog"):
                if fm & 0o002:
                    u.add("OSX-085", evidence=ev, file=disp)
                continue
            if fm & 0o002:
                u.add("OSX-086", evidence=ev, file=disp)
                continue
            if name.endswith((".journal", ".journal~")):
                if fm & 0o004:
                    u.add("OSX-067", evidence=ev, file=disp)
                continue
            if fm & 0o004:
                if _AUTH_LOG_RE.search(rel) or "/audit/" in rel or "/sudo" in rel:
                    u.add("OSX-082", evidence=ev, file=disp)
                elif _GENERAL_LOG_RE.search(rel):
                    u.add("OSX-089", evidence=ev, file=disp)

def varlog_summary(u: Unit) -> Dict[str, Any]:
    M = u.model
    return {"role": "/var/log walk", "mode": mode_str(u.paths[0]), "directories": M.get("dirs", 0),
            "files": M.get("files", 0), "symlinks": M.get("symlinks", 0),
            "truncated": "yes (max_files)" if M.get("truncated") else "no"}

# ── configuration file integrity (all daemons) ──

def check_config_perms(u: Unit) -> None:
    if not CONFIG.get("check_perms", True) or u.product == "varlog":
        return
    for p in u.files:
        disp = u.ctx.display(p)
        m = file_mode(p)
        if m is None:
            continue
        if m & 0o002:
            u.add("OSX-032", evidence=disp + " " + fmt_mode(m), file=disp)
        elif m & 0o020 and gid_of(p) != 0:
            u.add("OSX-033", evidence=disp + " " + fmt_mode(m), file=disp)
        if disp in u.secret_files and m & 0o004:
            u.add("OSX-034", evidence=disp + " " + fmt_mode(m), file=disp)
    seen: Set[str] = set()
    for d, disp, ln in u.include_dirs:
        if str(d) in seen or not path_is_dir(d):
            continue
        seen.add(str(d))
        m = file_mode(d) or 0
        if m & 0o002 and not m & stat.S_ISVTX:
            u.add("OSX-039", evidence=u.ctx.display(d) + " " + fmt_mode(m), file=disp, line=ln)

# ── discovery ──

_DISCOVER_PATHS: Dict[str, Tuple[str, ...]] = {
    "rsyslog": ("/etc/rsyslog.conf", "/usr/local/etc/rsyslog.conf", "/etc/rsyslog.d"),
    "syslogng": ("/etc/syslog-ng/syslog-ng.conf", "/etc/syslog-ng.conf", "/usr/local/etc/syslog-ng.conf",
                 "/opt/syslog-ng/etc/syslog-ng.conf"),
    "journald": ("/etc/systemd/journald.conf", "/etc/systemd/journald.conf.d"),
    "logrotate": ("/etc/logrotate.conf", "/etc/logrotate.d"), "varlog": ("/var/log",),
}

def _safe_is(p: Path, kind: str) -> bool:
    """Path.is_file()/is_dir() that treat unreadable paths as absent instead of raising."""
    try:
        return path_is_file(p) if kind == "f" else path_is_dir(p)
    except OSError:
        return False


def discover(ctx: Ctx) -> Dict[str, List[Path]]:
    out: Dict[str, List[Path]] = {k: [] for k in _DISCOVER_PATHS}
    for prod, cands in _DISCOVER_PATHS.items():
        for c in cands:
            rp = ctx.real(c)
            if _safe_is(rp, "f") or (_safe_is(rp, "d") and (prod == "varlog" or not out[prod])):
                out[prod].append(rp)
                break
    return out

_VERSION_PKG = {"rsyslog": ("rsyslog", "rsyslog-gnutls", "rsyslog-openssl", "rsyslog-relp"),
                "syslogng": ("syslog-ng-core", "syslog-ng"), "journald": ("systemd",), "logrotate": ("logrotate",)}
