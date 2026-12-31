

from __future__ import annotations
from .presence import path_exists, path_is_dir
from .deps import Any, Dict, List, Optional, Set, Tuple, re, stat
from .config import CONFIG
from .knowledge import _AUTH_PROGRAMS, _RAW_RS, _REMOTE_PROPS_RS, _SECRET_KEYS_RS, _TLS_DRIVERS, _TMP_DIRS
from .paths import Unit, addr_is_any, file_mode, fmt_mode, gid_of, host_is_local, in_tmp, is_group_readable, is_reference, is_world_readable, is_world_writable, mask_secret, mode_str, parse_mode, size_bytes, writable_chain
from .rsyslog_parser import rs_load, rs_parse_selector, rs_selector_auth

# ═══════════════════════════════════════════════════════════════
# RSYSLOG CHECKS
# ═══════════════════════════════════════════════════════════════

def rs_get(u: Unit, legacy: str, glob_key: str = "", mod: str = "", mod_key: str = "") -> Tuple[Optional[str], str, int]:
    """Effective value of a setting from legacy, global() or module() (later RainerScript wins)."""
    M = u.model
    if mod and mod in M["modules"]:
        params, disp, ln = M["modules"][mod]
        if mod_key.lower() in params:
            return params[mod_key.lower()], disp, ln
    if glob_key and glob_key.lower() in M["globals"]:
        disp, ln = M["global_lines"][glob_key.lower()]
        return M["globals"][glob_key.lower()], disp, ln
    if legacy in M["legacy"]:
        disp, ln = M["legacy_lines"][legacy]
        return M["legacy"][legacy], disp, ln
    return None, "", 0

def rs_has_module(u: Unit, name: str) -> bool:
    return any(k == name or k.endswith(":" + name) or k.endswith("/" + name) for k in u.model["modules"])

def rs_umask(u: Unit) -> Optional[int]:
    v, _d, _l = rs_get(u, "umask", "umask")
    return parse_mode(v)

def rs_effective_mode(u: Unit, act: Optional[Dict[str, Any]]) -> Tuple[int, bool]:
    """(mode, explicit) for files created by omfile, honouring per-action, module and legacy settings."""
    explicit = False
    mode = 0o644
    v, _d, _l = rs_get(u, "filecreatemode", "", "builtin:omfile", "filecreatemode")
    if act is not None:
        st = act.get("state", {})
        if "filecreatemode" in st:
            v = st["filecreatemode"]
        pv = act["params"].get("filecreatemode")
        if pv:
            v = pv
    pm = parse_mode(v)
    if pm is not None:
        mode, explicit = pm, True
    um = rs_umask(u)
    if um is not None:
        mode &= ~um
        explicit = True
    return mode, explicit

_RS_TLS_KEYS = {"defaultnetstreamdrivercafile": "ca", "defaultnetstreamdrivercertfile": "cert",
                "defaultnetstreamdriverkeyfile": "key", "streamdriver.cafile": "ca", "streamdriver.certfile": "cert",
                "streamdriver.keyfile": "key", "tls.cacert": "ca", "tls.mycert": "cert", "tls.myprivkey": "key"}

def _rs_tls_files(u: Unit) -> List[Tuple[str, str, str, int]]:
    """Every CA / certificate / key path referenced globally, legacy-style or on actions, inputs and modules."""
    M = u.model
    out = []
    srcs = [(x["params"], x["file"], x["line"]) for x in M["actions"] + M["inputs"]]
    srcs += [(p, d, ln) for p, d, ln in M["modules"].values()]
    for k, kind in _RS_TLS_KEYS.items():
        v, d, ln = rs_get(u, k, k)
        if v:
            out.append((v, kind, d, ln))
        out += [(params[k], kind, d2, l2) for params, d2, l2 in srcs if params.get(k)]
    return out

def check_tls_files(u: Unit, refs: List[Tuple[str, str, str, int]]) -> None:
    seen: Set[str] = set()
    for path, kind, disp, ln in refs:
        if path in seen or is_reference(path):
            continue
        seen.add(path)
        rp = u.ctx.real(path)
        if not path_exists(rp):
            u.add("OSX-028", evidence=kind + " file " + path + " does not exist", file=disp, line=ln)
            continue
        if kind == "key" and CONFIG.get("check_perms", True):
            if is_world_readable(rp):
                u.add("OSX-029", evidence=path + " mode " + mode_str(rp), file=disp, line=ln)
            elif is_group_readable(rp) and gid_of(rp) != 0:
                u.add("OSX-029", evidence=path + " mode " + mode_str(rp) + " (group-readable)", file=disp, line=ln,
                      severity="medium")

def check_rs_forwarding(u: Unit) -> None:
    M = u.model
    fwd_total = fwd_secure = 0
    gdriver = (rs_get(u, "defaultnetstreamdriver", "defaultnetstreamdriver")[0] or "").lower().strip("\"'")
    for a in M["actions"]:
        t = a["type"]
        p = a["params"]
        loc = (a["file"], a["line"])
        if t in ("legacy-fwd", "omfwd"):
            host = p.get("target", "")
            if host_is_local(host):
                continue
            fwd_total += 1
            proto = p.get("protocol", "udp").lower()
            st = a["state"]
            if t == "legacy-fwd":
                driver = (st.get("defaultnetstreamdriver") or gdriver).lower()
                dmode = st.get("actionsendstreamdrivermode", "0").strip()
                amode = st.get("actionsendstreamdriverauthmode", "").strip().lower()
                peers = st.get("actionsendstreamdriverpermittedpeer", "")
                qfile = st.get("actionqueuefilename", "")
            else:
                driver = (p.get("streamdriver") or p.get("streamdriver.name") or gdriver).lower()
                dmode = (p.get("streamdrivermode") or p.get("streamdriver.mode") or "0").strip()
                amode = (p.get("streamdriverauthmode") or p.get("streamdriver.authmode") or "").lower()
                peers = p.get("streamdriverpermittedpeers") or p.get("streamdriver.permittedpeers") or ""
                qfile = p.get("queue.filename", "")
            ev = a["raw"][:110]
            if proto == "udp":
                u.add("OSX-001", evidence=ev, file=loc[0], line=loc[1])
                continue
            tls = driver in _TLS_DRIVERS and dmode == "1"
            if not tls:
                u.add("OSX-002" if t == "legacy-fwd" else "OSX-003", evidence=ev, file=loc[0], line=loc[1])
            elif amode in ("", "anon"):
                u.add("OSX-004", evidence=ev + ("  (AuthMode unset → anon)" if not amode else ""), file=loc[0],
                      line=loc[1])
            else:
                fwd_secure += 1
                if amode == "x509/name" and not peers:
                    u.add("OSX-005", evidence=ev, file=loc[0], line=loc[1])
            if not qfile:
                u.add("OSX-024", evidence="target " + host, file=loc[0], line=loc[1])
        elif t == "omrelp":
            if host_is_local(p.get("target", "")):
                continue
            fwd_total += 1
            if p.get("tls", "off").lower() != "on":
                u.add("OSX-035", evidence=a["raw"][:110], file=loc[0], line=loc[1])
            elif p.get("tls.authmode", "").lower() in ("", "anon"):
                u.add("OSX-004", evidence=a["raw"][:90] + "  (tls.authMode anon)", file=loc[0], line=loc[1])
            else:
                fwd_secure += 1
    prio = " ".join([rs_get(u, "", "gnutlsprioritystring")[0] or ""] +
                    [x.get("gnutlsprioritystring", "") for x in [a["params"] for a in M["actions"]] +
                     [pm for pm, _d, _l in M["modules"].values()]])
    mweak = re.search(r"(\+VERS-TLS1\.[01]|MinProtocol\s*=\s*TLSv1(\.1)?\b|\+VERS-SSL3|NORMAL(?!.*-VERS-TLS1\.[01]))",
                      prio, re.I)
    if mweak and prio.strip():
        u.add("OSX-055", evidence="priority string: " + mweak.group(0))
    if fwd_total and fwd_total == fwd_secure:
        u.add("OSX-094", evidence=str(fwd_total) + " remote action(s), all TLS + x509")

def check_rs_inputs(u: Unit) -> None:
    M = u.model
    remote = False
    imtcp_mod = M["modules"].get("imtcp", ({}, "", 0))[0]
    gdriver = (rs_get(u, "defaultnetstreamdriver", "defaultnetstreamdriver")[0] or "").lower()
    legacy = M["legacy"]
    peers_acl = bool(imtcp_mod.get("permittedpeer")) or bool(legacy.get("inputtcpserverstreamdriverpermittedpeer"))
    # UDP
    udp_inputs = [i for i in M["inputs"] if i["type"] == "imudp"]
    if "udpserverrun" in legacy and rs_has_module(u, "imudp"):
        d, ln = M["legacy_lines"]["udpserverrun"]
        udp_inputs.append({"type": "imudp", "params": {"port": legacy["udpserverrun"],
                                                       "address": legacy.get("udpserveraddress")},
                           "file": d, "line": ln})
    for i in udp_inputs:
        remote = True
        addr = i["params"].get("address")
        if addr_is_any(addr) and not (addr and host_is_local(addr)):
            u.add("OSX-006", evidence="imudp port " + str(i["params"].get("port", "514")) + " address " +
                  str(addr or "*"), file=i["file"], line=i["line"])
    # TCP
    tcp_inputs = [i for i in M["inputs"] if i["type"] == "imtcp"]
    if "inputtcpserverrun" in legacy:
        d, ln = M["legacy_lines"]["inputtcpserverrun"]
        tcp_inputs.append({"type": "imtcp", "params": {"port": legacy["inputtcpserverrun"]}, "file": d, "line": ln})
    for i in tcp_inputs:
        if host_is_local(i["params"].get("address", "") or "x"):
            continue
        remote = True
        drv = (i["params"].get("streamdriver.name") or imtcp_mod.get("streamdriver.name") or gdriver).lower()
        mode = (i["params"].get("streamdriver.mode") or imtcp_mod.get("streamdriver.mode") or
                legacy.get("inputtcpserverstreamdrivermode", "0")).strip()
        amode = (i["params"].get("streamdriver.authmode") or imtcp_mod.get("streamdriver.authmode") or
                 legacy.get("inputtcpserverstreamdriverauthmode", "")).lower()
        if i["params"].get("permittedpeer"):
            peers_acl = True
        ev = "imtcp port " + str(i["params"].get("port", "?"))
        if not (drv in _TLS_DRIVERS and mode == "1"):
            u.add("OSX-007", evidence=ev + " (no TLS stream driver)", file=i["file"], line=i["line"])
        elif amode in ("", "anon"):
            u.add("OSX-009", evidence=ev + " AuthMode " + (amode or "unset → anon"), file=i["file"], line=i["line"])
            peers_acl = False
    for i in M["inputs"]:
        if i["type"] == "imrelp":
            remote = True
            if i["params"].get("tls", "off").lower() != "on":
                u.add("OSX-035", evidence="imrelp port " + str(i["params"].get("port", "?")), file=i["file"],
                      line=i["line"])
            elif i["params"].get("tls.permittedpeer"):
                peers_acl = True
    allowed = M["allowed"]
    for val, d, ln in allowed:
        if re.search(r"(^|[,\s])(\*|0\.0\.0\.0/0|::/0)(\s|,|$)", val):
            u.add("OSX-026", evidence="$AllowedSender " + val, file=d, line=ln)
    if remote and not allowed and not peers_acl:
        u.add("OSX-008", evidence="remote input loaded; no $AllowedSender or PermittedPeer")

def check_rs_privileges(u: Unit) -> None:
    v, d, ln = rs_get(u, "systemlogratelimitinterval", "", "imuxsock", "syssock.ratelimit.interval")
    if v is not None and v.strip() == "0":
        u.add("OSX-010", evidence="rate-limit interval 0", file=d, line=ln)
    v, d, ln = rs_get(u, "imjournalratelimitinterval", "", "imjournal", "ratelimit.interval")
    if v is not None and v.strip() == "0":
        u.add("OSX-011", evidence="imjournal ratelimit.interval 0", file=d, line=ln)
    v, d, ln = rs_get(u, "filecreatemode", "", "builtin:omfile", "filecreatemode")
    um = rs_umask(u)
    mode, explicit = rs_effective_mode(u, None)
    if mode & 0o002:
        u.add("OSX-012", evidence="default file mode " + fmt_mode(mode), file=d, line=ln, severity="high")
    elif mode & 0o004:
        u.add("OSX-012", evidence="default file mode " + fmt_mode(mode) + ("" if explicit else " (rsyslog default)"),
              file=d, line=ln, severity="medium" if explicit else "low")
    if um is not None and um == 0:
        uv, ud, ul = rs_get(u, "umask", "umask")
        u.add("OSX-013", evidence="umask " + str(uv), file=ud, line=ul)
    dv, dd, dl = rs_get(u, "dircreatemode", "", "builtin:omfile", "dircreatemode")
    dm = parse_mode(dv)
    if dm is not None and dm & 0o002:
        u.add("OSX-014", evidence="DirCreateMode " + fmt_mode(dm), file=dd, line=dl)
    pv, pd, pl = rs_get(u, "privdroptouser", "privilege.droptouser")
    if pv is None:
        pv, pd, pl = rs_get(u, "privdroptouserid", "privilege.droptouserid")
    if pv is None:
        u.add("OSX-015", evidence="no $PrivDropToUser / privilege.dropToUser")
    elif pv.strip().strip("\"'") in ("root", "0"):
        u.add("OSX-015", evidence="drops to " + pv, file=pd, line=pl)
    else:
        u.add("OSX-097", evidence="runs as " + pv.strip("\"'"), file=pd, line=pl)
    ev, ed, el = rs_get(u, "escapecontrolcharactersonreceive", "parser.escapecontrolcharactersonreceive")
    if ev is not None and ev.strip().lower() in ("off", "0"):
        u.add("OSX-025", evidence="EscapeControlCharactersOnReceive off", file=ed, line=el)
    wv, wd, wl = rs_get(u, "workdirectory", "workdirectory")
    if wv and CONFIG.get("check_perms", True):
        rp = u.ctx.real(wv.strip("\"'"))
        if path_is_dir(rp) and is_world_writable(rp) and not (file_mode(rp) or 0) & stat.S_ISVTX:
            u.add("OSX-030", evidence=wv + " mode " + mode_str(rp), file=wd, line=wl)
        elif wv.strip("\"'") in _TMP_DIRS:
            u.add("OSX-030", evidence=wv + " (shared temp dir)", file=wd, line=wl)
    off = False
    od, ol = "", 0
    if u.model["legacy"].get("omitlocallogging", "").lower() == "on":
        off = True
        od, ol = u.model["legacy_lines"]["omitlocallogging"]
    imux = u.model["modules"].get("imuxsock")
    if imux and imux[0].get("syssock.use", "").lower() in ("off", "0"):
        off, od, ol = True, imux[1], imux[2]
    if off and not rs_has_module(u, "imjournal"):
        u.add("OSX-036", evidence="local socket off, imjournal not loaded", file=od, line=ol)
    mv, md, ml = rs_get(u, "maxmessagesize", "maxmessagesize")
    if mv:
        sb = size_bytes(mv.strip("\"'"))
        if sb is not None and sb < 2048:
            u.add("OSX-037", evidence="MaxMessageSize " + mv, file=md, line=ml)
    u.model["remote_input"] = any(f["rule"] in ("OSX-006", "OSX-007", "OSX-008", "OSX-009") for f in u.findings)

def _rs_action_file(a: Dict[str, Any], u: Unit) -> Tuple[str, bool]:
    """(path or template text, dynamic?) for an omfile action."""
    p = a["params"]
    if p.get("dynafile"):
        t = u.model["templates"].get(p["dynafile"].lower())
        return (t[0] if t else "%" + p["dynafile"] + "%"), True
    return p.get("file", ""), False

def check_rs_coverage(u: Unit) -> None:
    M = u.model
    dedicated = False
    for a in M["actions"]:
        if a["type"] != "omfile":
            if a["type"] == "omusrmsg" and "emerg" in (a.get("selector") or a.get("cond") or ""):
                users = a["params"].get("users", "")
                if users.strip() in ("*", ""):
                    u.add("OSX-019", evidence=(a.get("selector") or "") + " " + a["raw"], file=a["file"], line=a["line"])
            continue
        sel = a.get("selector") or ""
        cond = (a.get("cond") or "").lower()
        path, _dyn = _rs_action_file(a, u)
        if sel:
            covers, ded, excl = rs_selector_auth(sel)
            if ded:
                dedicated = True
                mode, explicit = rs_effective_mode(u, a)
                if mode & 0o002:
                    u.add("OSX-012", evidence=path + " created " + fmt_mode(mode), file=a["file"], line=a["line"],
                          severity="high")
                elif mode & 0o004 and explicit:
                    u.add("OSX-012", evidence=path + " (auth log) created " + fmt_mode(mode), file=a["file"],
                          line=a["line"], severity="medium")
            elif covers and not excl and any("*" in f for f, pr in rs_parse_selector(sel) if pr != "none"):
                u.add("OSX-018", evidence=sel + " " + path, file=a["file"], line=a["line"])
        elif re.search(r"(authpriv|auth)\b", cond) and ("facility" in cond or "prifilt" in cond):
            dedicated = True
    if dedicated:
        u.add("OSX-096", evidence="auth/authpriv → dedicated file")
    else:
        u.add("OSX-017", evidence="no selector writes auth/authpriv to its own file")
    # discards
    for d in M["discards"]:
        cond = (d.get("cond") or "")
        sel = d.get("selector") or ""
        hit = ""
        if sel:
            covers, ded, _ex = rs_selector_auth(sel)
            if covers and (ded or "*" in sel.split(".")[0]):
                hit = sel
        if not hit:
            cl = cond.lower()
            for prog in _AUTH_PROGRAMS:
                if re.search(r"(programname|syslogtag|app-name)[^&|]*" + re.escape(prog) + r"\b", cl):
                    hit = cond
                    break
            if not hit and re.search(r"facility[^&|]*\bauth(priv)?\b", cl):
                hit = cond
        if hit:
            u.add("OSX-038", evidence="discard: " + hit[:100], file=d["file"], line=d["line"])

def check_rs_exec_templates(u: Unit) -> None:
    M = u.model
    for a in M["actions"]:
        p = a["params"]
        if a["type"] == "omprog":
            binary = (p.get("binary") or "").strip().strip("\"'")
            exe = binary.split()[0] if binary else ""
            if not exe.startswith("/"):
                u.add("OSX-021", evidence="relative program: " + exe, file=a["file"], line=a["line"])
            else:
                rp = u.ctx.real(exe)
                if not path_exists(rp):
                    u.add("OSX-021", evidence=exe + " does not exist", file=a["file"], line=a["line"])
                else:
                    wc = writable_chain(rp, u.ctx)
                    if wc or in_tmp(exe):
                        u.add("OSX-020", evidence=exe + " — " + (wc or "in temp dir"), file=a["file"], line=a["line"])
        if a["type"] == "omfile":
            path, dyn = _rs_action_file(a, u)
            if dyn and any(x in path.lower() for x in _REMOTE_PROPS_RS):
                u.add("OSX-023", evidence="dynaFile " + path[:90], file=a["file"], line=a["line"])
            if not dyn and path and in_tmp(path):
                u.add("OSX-027", evidence=path, file=a["file"], line=a["line"])
            elif not dyn and path and CONFIG.get("check_perms", True):
                par = u.ctx.real(path).parent
                if path_is_dir(par) and is_world_writable(par):
                    u.add("OSX-027", evidence=path + " (dir " + mode_str(par) + ")", file=a["file"], line=a["line"])
            tname = (p.get("template") or a["state"].get("actionfiledefaulttemplate", "")).lower()
            tm = M["templates"].get(tname)
            if tm and any(x in tm[0].lower() for x in _RAW_RS):
                mode, _e = rs_effective_mode(u, a)
                rp = u.ctx.real(path) if path and not dyn else None
                if mode & 0o004 or (rp is not None and path_exists(rp) and is_world_readable(rp)):
                    u.add("OSX-022", evidence="template " + tname + " → " + path + " (" + fmt_mode(mode) + ")",
                          file=a["file"], line=a["line"])
        # inline credentials
        for k, v in p.items():
            if k in _SECRET_KEYS_RS and v and not is_reference(v):
                u.add("OSX-031", evidence=a["type"] + " " + k + "=" + mask_secret(v), file=a["file"], line=a["line"])
                u.secret_files.add(a["file"])

def rs_summary(u: Unit) -> Dict[str, Any]:
    M = u.model
    fwd = [a for a in M["actions"] if a["type"] in ("legacy-fwd", "omfwd", "omrelp")]
    return {
        "role": "rsyslog " + ("collector" if M.get("remote_input") else "client"), "files": len(u.files),
        "modules": ", ".join(sorted(k for k in M["modules"] if k))[:70] or "-",
        "remote targets": ", ".join(sorted({str(a["params"].get("target", "?")) for a in fwd}))[:70] or "none",
        "actions": len(M["actions"]),
        "privdrop": rs_get(u, "privdroptouser", "privilege.droptouser")[0] or "root (none)",
        "file mode": fmt_mode(rs_effective_mode(u, None)[0]),
    }

def audit_rsyslog(u: Unit) -> None:
    rs_load(u)
    for fn in (check_rs_forwarding, check_rs_inputs, check_rs_privileges, check_rs_coverage, check_rs_exec_templates):
        _safe_check(u, fn)
    _safe_check(u, lambda x: check_tls_files(x, _rs_tls_files(x)))
    js = u.ctx.shared
    js["rsyslog_imjournal"] = js.get("rsyslog_imjournal", True) and rs_has_module(u, "imjournal")
    js["rsyslog_present"] = True

def _safe_check(u: Unit, fn: Any) -> None:
    try:
        fn(u)
    except Exception as e:  # never let one check kill the audit
        u.add("OSX-093", evidence=getattr(fn, "__name__", "check") + ": " + type(e).__name__ + ": " + str(e))
