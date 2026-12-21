

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, re
from .paths import Unit, matching_paren, paren_balance, parse_params, strip_hash_comment

# ═══════════════════════════════════════════════════════════════
# RSYSLOG PARSER  (legacy $Directives, selectors, RainerScript objects)
# ═══════════════════════════════════════════════════════════════

_RS_OBJECTS = ("module", "input", "action", "global", "template", "ruleset", "main_queue", "include", "timezone",
               "parser", "lookup_table", "property", "constant", "set", "unset", "call", "dyn_stats", "ratelimit")
_RS_SELECTOR_RE = re.compile(r"^[\w*!=]+(?:,[\w*]+)*\.[!=<>]*[\w*]+(?:;[\w*!=]+(?:,[\w*]+)*\.[!=<>]*[\w*]+)*$")
_RS_PROPFILTER_RE = re.compile(r"^:\s*([\w\-$!]+)\s*,\s*(!?[\w\-]+)\s*,\s*\"((?:[^\"\\]|\\.)*)\"\s*(.*)$", re.S)
_RS_BLOCK_COMMENT_RE = re.compile(r"(?:(?<=\s)|^)/\*(?=\s|$).*?\*/", re.S | re.M)
_RS_SNAPSHOT_KEYS = ("defaultnetstreamdriver", "actionsendstreamdriver", "actionsendstreamdrivermode",
                     "actionsendstreamdriverauthmode", "actionsendstreamdriverpermittedpeer",
                     "actionqueuefilename", "actionqueuetype", "filecreatemode", "umask")

def _paren_only_balance(s: str) -> int:
    return paren_balance(re.sub(r"[{}]", "", s))

def rs_logical_lines(text: str) -> List[Tuple[int, str]]:
    """Comment-stripped logical statements with their starting line number."""
    text = _RS_BLOCK_COMMENT_RE.sub(lambda m: "\n" * m.group(0).count("\n"), text)
    out: List[Tuple[int, str]] = []
    buf = ""
    start = 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = strip_hash_comment(raw).rstrip()
        if line.endswith("\\") and not buf:
            buf, start = line[:-1] + " ", n
            continue
        if not buf:
            if not line.strip():
                continue
            buf, start = line.strip(), n
        else:
            buf += " " + line.strip()
        if buf.endswith("\\"):
            buf = buf[:-1]
            continue
        if _paren_only_balance(buf) > 0:
            continue
        out.append((start, buf.strip()))
        buf = ""
    if buf.strip():
        out.append((start, buf.strip()))
    return out

def rs_parse_selector(sel: str) -> List[Tuple[List[str], str]]:
    parts = []
    for part in sel.split(";"):
        if "." not in part:
            continue
        fac, _, pri = part.rpartition(".")
        parts.append(([f.strip().lower() for f in fac.split(",") if f.strip()], pri.strip().lower()))
    return parts

def rs_selector_auth(sel: str) -> Tuple[bool, bool, bool]:
    """Return (covers_auth, dedicated_to_auth, excludes_authpriv) for a selector string."""
    parts = rs_parse_selector(sel)
    covers = False
    dedicated = True
    excl = False
    any_part = False
    for facs, pri in parts:
        none = pri in ("none", "!*")
        if none:
            if "authpriv" in facs or "*" in facs:
                excl = True
            continue
        any_part = True
        if any(f in ("auth", "authpriv", "security") for f in facs):
            covers = True
        if any(f not in ("auth", "authpriv", "security") for f in facs):
            dedicated = False
        if "*" in facs:
            covers = True
    if covers and any("*" in f for f, _p in parts if _p not in ("none",)) and excl:
        covers = False
    return covers, (dedicated and covers and any_part), excl

def rs_parse_action(act: str) -> Dict[str, Any]:
    """Turn an rsyslog action text (legacy or action()) into a normalised dict."""
    a = act.strip()
    d: Dict[str, Any] = {"raw": a, "type": "?", "params": {}}
    m = re.match(r"^action\s*\(", a, re.I)
    if m:
        end = matching_paren(a, a.index("("))
        d["params"] = parse_params(a[a.index("(") + 1:end if end > 0 else len(a)])
        d["type"] = d["params"].get("type", "?").lower()
        return d
    if a in ("~", "stop") or a.startswith("stop"):
        d["type"] = "discard"
        return d
    if a.startswith("@"):
        tcp = a.startswith("@@")
        rest = a[2:] if tcp else a[1:]
        rest = re.sub(r"^\([^)]*\)", "", rest)
        tmpl = ""
        if ";" in rest:
            rest, tmpl = rest.split(";", 1)
        if rest.startswith("["):
            host = rest[1:rest.find("]")] if "]" in rest else rest[1:]
        else:
            host = rest.split(":")[0]
        d.update(type="legacy-fwd", params={"target": host, "protocol": "tcp" if tcp else "udp",
                                            "template": tmpl.strip()})
        return d
    if a.startswith(":omusrmsg:") or a == "*" or re.fullmatch(r"[\w,\-]+", a) and not a.startswith("/"):
        d.update(type="omusrmsg", params={"users": a.replace(":omusrmsg:", "")})
        return d
    if a.startswith(("^", ":omprog:")):
        d.update(type="omprog", params={"binary": a.lstrip("^").replace(":omprog:", "", 1).split(";")[0].strip()})
        return d
    mm = re.match(r"^:(om\w+):(.*)$", a)
    if mm:
        d.update(type=mm.group(1).lower(), params={"legacy": mm.group(2)})
        if mm.group(1).lower() in ("ommysql", "ompgsql"):
            parts = mm.group(2).split(";")[0].split(",")
            if len(parts) >= 4:
                d["params"]["pwd"] = parts[3]
        return d
    if a.startswith("|"):
        d.update(type="ompipe", params={"pipe": a[1:].split(";")[0]})
        return d
    if a.startswith("?"):
        nm = a[1:].split(";")[0].strip()
        d.update(type="omfile", params={"dynafile": nm, "template": a.split(";")[1].strip() if ";" in a else ""})
        return d
    if a.startswith("/") or a.startswith("-/"):
        path, _, tmpl = a.lstrip("-").partition(";")
        d.update(type="omfile", params={"file": path.strip(), "template": tmpl.strip()})
        return d
    return d

def rs_load(u: Unit) -> None:
    """Parse rsyslog configuration (following $IncludeConfig / include()) into u.model."""
    M: Dict[str, Any] = {"legacy": {}, "legacy_lines": {}, "modules": {}, "inputs": [], "actions": [],
                         "globals": {}, "templates": {}, "allowed": [], "discards": [], "global_lines": {}}
    u.model = M
    state: Dict[str, str] = {}
    cond_stack: List[str] = []

    def include(inc: str, p: Path, disp: str, ln: int, depth: int) -> None:
        rp = u.ctx.real(inc, p.parent)
        u.include_dirs.append((rp.parent if any(c in inc for c in "*?[") else rp, disp, ln))
        for f in u.ctx.glob(inc, p.parent):
            process_file(f, depth + 1)

    def process_file(p: Path, depth: int = 0) -> None:
        txt = u.read(p)
        if txt is None or depth > 8:
            return
        disp = u.ctx.display(p)
        last_sel: Optional[str] = None
        cur_tmpl: Optional[str] = None
        for ln, stmt in rs_logical_lines(txt):
            s = stmt
            while s.startswith("}"):
                if cur_tmpl:
                    cur_tmpl = None
                elif cond_stack:
                    cond_stack.pop()
                s = s[1:].strip()
            opens = s.endswith("{")
            if opens:
                s = s[:-1].strip()
            if not s:
                if opens:
                    cond_stack.append("")
                continue
            low = s.lower()
            # ── legacy $Directive ──
            if s.startswith("$"):
                mm = re.match(r"^\$(\w+)\s*(.*)$", s)
                if not mm:
                    continue
                name, val = mm.group(1).lower(), mm.group(2).strip()
                if name == "modload":
                    M["modules"].setdefault(val.split()[0].lower() if val else "", ({}, disp, ln))
                elif name == "includeconfig":
                    include(val.split()[0] if val else "", p, disp, ln, depth)
                elif name == "allowedsender":
                    M["allowed"].append((val, disp, ln))
                elif name == "template":
                    tn, _, tv = val.partition(",")
                    M["templates"][tn.strip().lower()] = (tv, disp, ln)
                else:
                    M["legacy"][name] = val
                    M["legacy_lines"][name] = (disp, ln)
                    if name in _RS_SNAPSHOT_KEYS:
                        state[name] = val
                continue
            # ── if / property filter / selector / & ──
            cond: Optional[str] = None
            action_txt: Optional[str] = None
            mif = re.match(r"^if\s+(.*?)\s+then\b\s*(.*)$", s, re.S | re.I)
            if mif:
                cond, action_txt = mif.group(1), mif.group(2).strip()
                if opens:
                    cond_stack.append(cond)
                    if not action_txt:
                        continue
            elif s.startswith(":"):
                mp = _RS_PROPFILTER_RE.match(s)
                if mp:
                    cond = mp.group(1) + " " + mp.group(2) + " " + mp.group(3)
                    action_txt = mp.group(4).strip()
            elif s.startswith("&"):
                cond = last_sel
                action_txt = s[1:].strip()
            elif low in ("stop", "~"):
                action_txt = s
            else:
                mo = re.match(r"^(\w+)\s*\(", s)
                if mo and mo.group(1).lower() in _RS_OBJECTS:
                    obj = mo.group(1).lower()
                    end = matching_paren(s, s.index("("))
                    params = parse_params(s[s.index("(") + 1:end if end > 0 else len(s)])
                    if obj == "module":
                        M["modules"][params.get("load", "").lower()] = (params, disp, ln)
                    elif obj == "input":
                        M["inputs"].append({"type": params.get("type", "").lower(), "params": params,
                                            "file": disp, "line": ln})
                    elif obj == "global":
                        M["globals"].update(params)
                        M["global_lines"].update({k: (disp, ln) for k in params})
                    elif obj == "template":
                        tn = params.get("name", "").lower()
                        M["templates"][tn] = (params.get("string", ""), disp, ln)
                        if opens:
                            cur_tmpl = tn
                    elif obj in ("property", "constant") and cur_tmpl:
                        t, tdisp, tln = M["templates"].get(cur_tmpl, ("", disp, ln))
                        add = ("%" + params.get("name", "") + "%") if obj == "property" else params.get("value", "")
                        M["templates"][cur_tmpl] = (t + add, tdisp, tln)
                    elif obj == "include":
                        if params.get("file"):
                            include(params["file"], p, disp, ln, depth)
                    elif obj == "action":
                        action_txt = s
                    elif opens:
                        cond_stack.append("")
                    if action_txt is None:
                        continue
                else:
                    parts = s.split(None, 1)
                    if len(parts) == 2 and _RS_SELECTOR_RE.match(parts[0]):
                        last_sel = cond = parts[0]
                        action_txt = parts[1]
                    else:
                        continue
            if action_txt is None:
                continue
            ctx_cond = " && ".join(c for c in cond_stack if c)
            full_cond = " && ".join(x for x in (ctx_cond, cond or "") if x)
            # one statement can hold several actions: "action(...) stop" / "{ action() stop }"
            for chunk in _split_actions(action_txt):
                act = rs_parse_action(chunk)
                act.update(cond=full_cond, selector=cond if cond and _RS_SELECTOR_RE.match(cond or "") else "",
                           file=disp, line=ln, state=dict(state))
                (M["discards"] if act["type"] == "discard" else M["actions"]).append(act)

    for p in u.paths:
        process_file(p)

def _split_actions(txt: str) -> List[str]:
    out: List[str] = []
    s = txt.strip().strip("{}").strip()
    while s:
        m = re.match(r"^action\s*\(", s, re.I)
        if m:
            end = matching_paren(s, s.index("("))
            if end < 0:
                out.append(s)
                break
            out.append(s[:end + 1])
            s = s[end + 1:].strip()
            continue
        m2 = re.match(r"^(stop|~)", s)
        if m2:
            out.append("stop")
            s = s[len(m2.group(1)):].strip()
            continue
        out.append(s)
        break
    return [x for x in out if x]
