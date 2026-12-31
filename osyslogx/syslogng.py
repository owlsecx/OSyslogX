

from __future__ import annotations
from .presence import path_exists
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .knowledge import _AUTH_PROGRAMS, _RAW_SN, _REMOTE_PROPS_SN, _SN_SECRET_FUNCS
from .paths import Unit, addr_is_any, fmt_mode, host_is_local, in_tmp, is_reference, is_world_readable, mask_secret, matching_paren, parse_mode, strip_hash_comment, writable_chain
from .rsyslog_checks import _safe_check, check_tls_files

# ═══════════════════════════════════════════════════════════════
# SYSLOG-NG PARSER & CHECKS
# ═══════════════════════════════════════════════════════════════

_SN_BLOCK_RE = re.compile(r"\b(source|destination|filter|log|options|template|parser|rewrite)\s*([\w\-]*)\s*\{")
_SN_NET_DRIVERS = ("network", "syslog", "tcp", "tcp6", "udp", "udp6")

def sn_drivers(body: str) -> List[Tuple[str, str, int]]:
    """Top-level driver calls name(...) in a block body → (name, inner, offset)."""
    out = []
    i = 0
    rx = re.compile(r"([a-z][\w\-]*)\s*\(")
    while True:
        m = rx.search(body, i)
        if not m:
            break
        st = body.index("(", m.start())
        end = matching_paren(body, st)
        if end < 0:
            break
        out.append((m.group(1), body[st + 1:end], m.start()))
        i = end + 1
    return out

def sn_opt(inner: str, name: str) -> Optional[str]:
    m = re.search(r"(?<![\w-])" + re.escape(name) + r"\s*\(\s*(\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^()\s]+))?\s*\)",
                  inner)
    if not m:
        return None
    return m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))

def sn_first_arg(inner: str) -> str:
    m = re.match(r"\s*(\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|([^\s()]+)(?!\s*\())", inner)
    if not m:
        return ""
    return m.group(2) if m.group(2) is not None else (m.group(3) if m.group(3) is not None else (m.group(4) or ""))

def _line_of(text: str, off: int) -> int:
    return text.count("\n", 0, off) + 1

def sn_strip_comments(text: str) -> str:
    return "\n".join(strip_hash_comment(l) for l in text.splitlines())

def sn_load(u: Unit) -> None:
    M: Dict[str, Any] = {"blocks": [], "version": None, "options": "", "templates": {}, "filters": {},
                         "destinations": {}, "sources": {}, "logs": []}
    u.model = M

    def process(p: Path, depth: int = 0) -> None:
        raw = u.read(p)
        if raw is None or depth > 8:
            return
        disp = u.ctx.display(p)
        text = sn_strip_comments(raw)
        for m in re.finditer(r"^\s*@version\s*:?\s*([\d.]+)", text, re.M):
            M["version"] = (m.group(1), disp, _line_of(text, m.start()))
        for m in re.finditer(r"^\s*@include\s+\"([^\"]+)\"", text, re.M):
            inc = m.group(1)
            if not inc.startswith("/") and not inc.startswith("."):
                base = p.parent
            else:
                base = p.parent
            rp = u.ctx.real(inc, base)
            u.include_dirs.append((rp.parent if any(c in inc for c in "*?[") else rp, disp, _line_of(text, m.start())))
            for f in u.ctx.glob(inc, base):
                if f.suffix in (".conf", "") or "*" in inc:
                    process(f, depth + 1)
        i = 0
        while True:
            m = _SN_BLOCK_RE.search(text, i)
            if not m:
                break
            st = text.index("{", m.start())
            end = matching_paren(text, st, "{", "}")
            if end < 0:
                break
            kind, name, body = m.group(1), m.group(2), text[st + 1:end]
            blk = {"kind": kind, "name": name, "body": body, "file": disp, "line": _line_of(text, m.start()),
                   "text": text, "off": st + 1}
            M["blocks"].append(blk)
            if kind == "options":
                M["options"] += "\n" + body
                M["options_loc"] = (disp, blk["line"])
            elif kind == "template":
                tv = sn_opt(body, "template") or ""
                M["templates"][name] = tv
            elif kind == "filter":
                M["filters"][name] = body
            elif kind == "destination":
                M["destinations"][name] = blk
            elif kind == "source":
                M["sources"][name] = blk
            elif kind == "log":
                M["logs"].append(blk)
            i = end + 1
        for m in re.finditer(r"^\s*template\s+([\w\-]+)\s+\"((?:[^\"\\]|\\.)*)\"\s*;", text, re.M):
            M["templates"][m.group(1)] = m.group(2)

    for p in u.paths:
        process(p)

def _sn_tls_checks(u: Unit, inner: str, disp: str, ln: int, ev: str) -> None:
    pv = sn_opt(inner, "peer-verify")
    if pv and pv.strip().lower() != "required-trusted":
        u.add("OSX-041", evidence=ev + " peer-verify(" + pv + ")", file=disp, line=ln,
              severity="high" if "untrusted" in pv else "medium")
    sv = sn_opt(inner, "ssl-version") or ""
    if re.search(r"tlsv1(_[01])?$|sslv3", sv.strip().lower()):
        u.add("OSX-055", evidence=ev + " ssl-version(" + sv + ")", file=disp, line=ln)
    refs = []
    for k, kind in (("key-file", "key"), ("cert-file", "cert"), ("ca-file", "ca"), ("ca-dir", "ca")):
        v = sn_opt(inner, k)
        if v:
            refs.append((v, kind, disp, ln))
    check_tls_files(u, refs)

def sn_file_perm(u: Unit, inner: str) -> Optional[int]:
    v = sn_opt(inner, "perm")
    if v is None:
        v = sn_opt(u.model["options"], "perm")
    return parse_mode(v) if v is not None else None

def check_sn_network(u: Unit) -> None:
    M = u.model
    fwd_total = fwd_secure = 0
    collector = False
    for kind in ("destination", "source"):
        for blk in [b for b in M["blocks"] if b["kind"] == kind]:
            for name, inner, off in sn_drivers(blk["body"]):
                if name not in _SN_NET_DRIVERS:
                    continue
                ln = _line_of(blk["text"], blk["off"] + off)
                transport = (sn_opt(inner, "transport") or "").lower()
                has_tls_block = bool(re.search(r"(?<![\w-])tls\s*\(", inner))
                if name.startswith("udp"):
                    tls = False
                elif name.startswith("tcp"):
                    tls = has_tls_block
                else:
                    tls = "tls" in transport
                    if name == "network" and transport in ("", "udp") and not has_tls_block:
                        tls = False
                ev = name + "(" + re.sub(r"\s+", " ", inner)[:70] + ")"
                if kind == "destination":
                    host = sn_first_arg(inner)
                    if host_is_local(host) or not host:
                        continue
                    fwd_total += 1
                    if not tls:
                        u.add("OSX-040", evidence="d_" + blk["name"] + ": " + ev, file=blk["file"], line=ln)
                    else:
                        before = len(u.findings)
                        _sn_tls_checks(u, inner, blk["file"], ln, "destination " + blk["name"])
                        if not any(f["rule"] == "OSX-041" for f in u.findings[before:]) and sn_opt(inner, "peer-verify") in (None, "required-trusted"):
                            fwd_secure += 1
                else:
                    collector = True
                    ip = sn_opt(inner, "ip") or sn_opt(inner, "localip")
                    if not tls and not host_is_local(ip or "x") and addr_is_any(ip):
                        u.add("OSX-042", evidence="s_" + blk["name"] + ": " + ev, file=blk["file"], line=ln)
                    if tls:
                        _sn_tls_checks(u, inner, blk["file"], ln, "source " + blk["name"])
                    kh = sn_opt(inner, "keep-hostname")
                    if kh and kh.lower() in ("yes", "1", "true"):
                        u.add("OSX-044", evidence="source " + blk["name"] + " keep-hostname(" + kh + ")",
                              file=blk["file"], line=ln)
    if collector:
        u.add("OSX-043", evidence="network source(s) defined")
        M["collector"] = True
    if fwd_total and fwd_total == fwd_secure:
        u.add("OSX-094", evidence=str(fwd_total) + " TLS destination(s) with required-trusted")

def check_sn_options(u: Unit) -> None:
    M = u.model
    opts = M["options"]
    disp, ln = M.get("options_loc", (u.display, 0))
    for k, rid in (("keep-hostname", "OSX-044"), ("keep_hostname", "OSX-044"), ("use-dns", "OSX-045"),
                   ("use_dns", "OSX-045")):
        v = sn_opt(opts, k)
        if v and v.lower() in ("yes", "1", "true"):
            u.add(rid, evidence="options " + k + "(" + v + ")", file=disp, line=ln)
    for k in ("perm", "dir-perm", "dir_perm"):
        v = sn_opt(opts, k)
        pm = parse_mode(v) if v else None
        if pm is not None and pm & 0o006:
            u.add("OSX-047", evidence="options " + k + "(" + str(v) + ")", file=disp, line=ln,
                  severity="high" if pm & 0o002 else "medium")
    if M.get("version"):
        ver, vd, vl = M["version"]
        if re.match(r"^([0-2]\.|3\.(\d|1\d|2[0-4])(\.|$))", ver):
            u.add("OSX-048", evidence="@version: " + ver, file=vd, line=vl)


def check_sn_destinations(u: Unit) -> None:
    M = u.model
    for blk in [b for b in M["blocks"] if b["kind"] == "destination"]:
        for name, inner, off in sn_drivers(blk["body"]):
            ln = _line_of(blk["text"], blk["off"] + off)
            if name == "program":
                cmd = sn_first_arg(inner).strip()
                exe = cmd.split()[0] if cmd else ""
                if not exe.startswith("/"):
                    u.add("OSX-021", evidence="program(" + cmd[:60] + ")", file=blk["file"], line=ln)
                else:
                    rp = u.ctx.real(exe)
                    if not path_exists(rp):
                        u.add("OSX-021", evidence=exe + " does not exist", file=blk["file"], line=ln)
                    else:
                        wc = writable_chain(rp, u.ctx)
                        if wc or in_tmp(exe):
                            u.add("OSX-020", evidence=exe + " — " + (wc or "in temp dir"), file=blk["file"], line=ln)
            elif name == "file":
                path = sn_first_arg(inner)
                pm = sn_file_perm(u, inner)
                if pm is not None and pm & 0o006:
                    u.add("OSX-047", evidence="file(\"" + path + "\" perm(" + fmt_mode(pm) + "))", file=blk["file"],
                          line=ln, severity="high" if pm & 0o002 else "medium")
                dp = sn_opt(inner, "dir-perm")
                dpm = parse_mode(dp) if dp else None
                if dpm is not None and dpm & 0o002:
                    u.add("OSX-047", evidence="dir-perm(" + str(dp) + ")", file=blk["file"], line=ln, severity="high")
                if any(x in path for x in _REMOTE_PROPS_SN):
                    u.add("OSX-023", evidence="file(\"" + path + "\")", file=blk["file"], line=ln)
                elif in_tmp(path):
                    u.add("OSX-027", evidence=path, file=blk["file"], line=ln)
                tref = sn_opt(inner, "template") or ""
                ttext = M["templates"].get(tref, tref)
                if any(x in ttext for x in _RAW_SN):
                    world = (pm is not None and pm & 0o004)
                    rp = u.ctx.real(path) if path.startswith("/") and "$" not in path else None
                    if world or (rp is not None and path_exists(rp) and is_world_readable(rp)):
                        u.add("OSX-022", evidence="template " + (tref or "inline") + " → " + path, file=blk["file"],
                              line=ln)
            for fn in _SN_SECRET_FUNCS:
                v = sn_opt(inner, fn)
                if v and not is_reference(v):
                    u.add("OSX-031", evidence=name + "() " + fn + "(" + mask_secret(v) + ")", file=blk["file"], line=ln)
                    u.secret_files.add(blk["file"])
            mu = re.search(r"\b\w+://([^:/@\s\"]+):([^@\s\"]+)@", inner)
            if mu and not is_reference(mu.group(2)):
                u.add("OSX-031", evidence=name + "() URL credential " + mu.group(1) + ":" + mask_secret(mu.group(2)),
                      file=blk["file"], line=ln)
                u.secret_files.add(blk["file"])

def check_sn_coverage(u: Unit) -> None:
    M = u.model
    auth_filters = {n for n, body in M["filters"].items()
                    if re.search(r"facility\s*\([^)]*\bauth(priv)?\b", body)
                    and not re.search(r"\bnot\s+facility\s*\([^)]*\bauth", body)}
    auth_progs = {n for n, body in M["filters"].items()
                  if re.search(r"program\s*\(\s*\"?(" + "|".join(_AUTH_PROGRAMS) + r")", body)}
    dedicated = False
    for lg in M["logs"]:
        body = lg["body"]
        fl = set(re.findall(r"filter\s*\(\s*([\w\-]+)\s*\)", body))
        dl = set(re.findall(r"destination\s*\(\s*([\w\-]+)\s*\)", body))
        inline_auth = bool(re.search(r"facility\s*\([^)]*\bauth", body))
        is_auth = bool(fl & auth_filters) or inline_auth
        file_dest = any("file(" in M["destinations"].get(d, {}).get("body", "").replace(" ", "") for d in dl)
        if is_auth and file_dest:
            dedicated = True
        if (is_auth or fl & auth_progs) and not dl and re.search(r"flags\s*\([^)]*final", body):
            u.add("OSX-038", evidence="log { filter(" + ",".join(sorted(fl)) + "); flags(final); } — no destination",
                  file=lg["file"], line=lg["line"])
    if dedicated:
        u.add("OSX-096", evidence="auth/authpriv → dedicated file()")
    else:
        u.add("OSX-017", evidence="no log path sends facility(auth, authpriv) to a file()")

def sn_summary(u: Unit) -> Dict[str, Any]:
    M = u.model
    return {
        "role": "syslog-ng " + ("collector" if M.get("collector") else "client"), "files": len(u.files),
        "@version": M["version"][0] if M.get("version") else "-",
        "sources": ", ".join(sorted(M["sources"]))[:70] or "-",
        "destinations": ", ".join(sorted(M["destinations"]))[:70] or "-", "log paths": len(M["logs"]),
    }

def audit_syslogng(u: Unit) -> None:
    sn_load(u)
    for fn in (check_sn_network, check_sn_options, check_sn_destinations, check_sn_coverage):
        _safe_check(u, fn)
