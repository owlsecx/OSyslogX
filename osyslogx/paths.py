

from __future__ import annotations
from .presence import path_entries, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, ipaddress, os, re, stat
from .config import CONFIG
from .knowledge import _TMP_DIRS
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self.shared: Dict[str, Any] = {}

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the target system to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                try:
                    pp.relative_to(self.root)
                    return pp
                except ValueError:
                    return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(Path(os.path.abspath(real_path)).relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

    def glob(self, pattern: str, base: Optional[Path] = None) -> List[Path]:
        rp = self.real(pattern, base)
        if any(ch in str(rp) for ch in "*?["):
            par = rp.parent
            try:
                return sorted(x for x in par.glob(rp.name) if path_is_file(x))
            except OSError:
                return []
        if path_is_dir(rp):
            try:
                return sorted(x for x in path_entries(rp) if path_is_file(x) and not x.name.startswith("."))
            except OSError:
                return []
        return [rp] if path_is_file(rp) else []

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def lmode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.lstat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else "0" + format(m, "o").zfill(3)

def parse_mode(v: Any) -> Optional[int]:
    s = str(v or "").strip().strip("\"'")
    if not re.fullmatch(r"0?[0-7]{3,4}", s):
        return None
    return int(s, 8)

def fmt_mode(m: int) -> str:
    return "0" + format(m & 0o7777, "o").zfill(3)

def gid_of(p: Path) -> int:
    try:
        return p.stat().st_gid
    except OSError:
        return 0

def writable_chain(p: Path, ctx: Ctx) -> Optional[str]:
    """Describe p or the first parent (inside root) writable by other / a non-root group, ignoring sticky dirs."""
    cur, stop = p, (ctx.root if ctx.root else Path("/"))
    for _ in range(12):
        m = file_mode(cur)
        if m is not None and not (cur != p and m & stat.S_ISVTX):
            if m & stat.S_IWOTH:
                return ctx.display(cur) + " is world-writable (" + fmt_mode(m) + ")"
            if m & stat.S_IWGRP and gid_of(cur) != 0:
                return ctx.display(cur) + " is group-writable (" + fmt_mode(m) + ")"
        if cur == stop or cur.parent == cur:
            break
        cur = cur.parent
    return None

def in_tmp(path_str: str) -> bool:
    s = path_str.strip().lstrip("-")
    return any(s == d or s.startswith(d + "/") for d in _TMP_DIRS)

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

_SCRUB_KV_RE = re.compile(r"((?:pwd|password|passwd|token|apikey|api-key|api_key|secret)\s*[=(]\s*[\"']?)"
                          r"([^\"')\s,;]+)", re.I)
_SCRUB_URL_RE = re.compile(r"(://[^:/@\s\"]+:)([^@\s\"]+)(@)")

def scrub(text: str) -> str:
    """Mask credentials that may appear inside raw configuration snippets used as evidence."""
    if CONFIG.get("show_secrets") or not text:
        return text
    t = _SCRUB_KV_RE.sub(lambda m: m.group(1) + (m.group(2) if "*" in m.group(2) else mask_secret(m.group(2))), text)
    return _SCRUB_URL_RE.sub(lambda m: m.group(1) + mask_secret(m.group(2)) + m.group(3), t)

def is_reference(v: Any) -> bool:
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|`|env\(|file\(|@|<)", s)) or s == ""

def host_is_local(h: str) -> bool:
    h = h.strip().strip("[]").lower()
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", ""):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False

def addr_is_any(a: Optional[str]) -> bool:
    return a is None or str(a).strip().strip("\"'") in ("", "0.0.0.0", "::", "*", "[::]", "0")

def size_bytes(v: str) -> Optional[int]:
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMGTPE]?)i?B?\s*", str(v), re.I)
    if not m:
        return None
    mult = {"": 1, "K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4, "P": 1024 ** 5, "E": 1024 ** 6}
    return int(float(m.group(1)) * mult[m.group(2).upper()])

_TIME_UNITS: Dict[str, float] = {u: float(m) for m, us in (
    (1e-6, "us usec"), (1e-3, "ms msec"), (1, "s sec second seconds"), (60, "m min minute minutes"),
    (3600, "h hr hour hours"), (86400, "d day days"), (604800, "w week weeks"), (2629800, "M month months"),
    (31557600, "y year years")) for u in us.split()}

def timespan_s(v: str) -> Optional[float]:
    s = str(v).strip()
    if not s:
        return None
    if re.fullmatch(r"\d+(\.\d+)?", s):
        return float(s)
    tot = 0.0
    found = False
    for num, unit in re.findall(r"(\d+(?:\.\d+)?)\s*([a-zA-Z]+)", s):
        mult = _TIME_UNITS.get(unit) or _TIME_UNITS.get(unit.lower())
        if mult is None:
            return None
        tot += float(num) * mult
        found = True
    return tot if found else None

def read_text(p: Path) -> Tuple[Optional[str], str]:
    try:
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            return f.read(), ""
    except OSError as e:
        return None, type(e).__name__ + ": " + str(e.strerror or e)

def strip_hash_comment(line: str) -> str:
    """Remove a # comment that is not inside quotes."""
    q = ""
    for i, ch in enumerate(line):
        if q:
            if ch == "\\":
                continue
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch == "#":
            return line[:i]
    return line

def paren_balance(s: str) -> int:
    q = ""
    bal = 0
    esc = False
    for ch in s:
        if esc:
            esc = False
            continue
        if ch == "\\":
            esc = True
            continue
        if q:
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch in "([{":
            bal += 1
        elif ch in ")]}":
            bal -= 1
    return bal

def matching_paren(s: str, start: int, op: str = "(", cl: str = ")") -> int:
    """Index of the closer that matches the opener at s[start]; -1 if unbalanced."""
    depth = 0
    q = ""
    i = start
    while i < len(s):
        ch = s[i]
        if q:
            if ch == "\\":
                i += 2
                continue
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch == op:
            depth += 1
        elif ch == cl:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1

_KV_RE = re.compile(r"([A-Za-z_][\w.\-]*)\s*=\s*(\"((?:[^\"\\]|\\.)*)\"|'([^']*)'|\[([^\]]*)\]|([^\s)\"']+))", re.S)

def parse_params(body: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in _KV_RE.finditer(body):
        k = m.group(1).lower()
        if m.group(3) is not None:
            v = m.group(3)
        elif m.group(4) is not None:
            v = m.group(4)
        elif m.group(5) is not None:
            v = m.group(5)
        else:
            v = m.group(6) or ""
        out[k] = v
    return out

def dpkg_versions(ctx: Ctx) -> Dict[str, str]:
    """Read package versions offline from /var/lib/dpkg/status (no command execution)."""
    want = {"rsyslog", "syslog-ng-core", "syslog-ng", "systemd", "logrotate", "rsyslog-gnutls",
            "rsyslog-openssl", "rsyslog-relp"}
    out: Dict[str, str] = {}
    p = ctx.real("/var/lib/dpkg/status")
    if not path_is_file(p):
        return out
    txt, _e = read_text(p)
    if not txt:
        return out
    for block in txt.split("\n\n"):
        pk = re.search(r"^Package:\s*(\S+)", block, re.M)
        if not pk or pk.group(1) not in want:
            continue
        st = re.search(r"^Status:\s*(.+)$", block, re.M)
        if st and "installed" not in st.group(1):
            continue
        ver = re.search(r"^Version:\s*(\S+)", block, re.M)
        if ver:
            out[pk.group(1)] = ver.group(1)
    return out


# ── audit unit: one daemon configuration set ──

class Unit:
    """A configuration set for one product: the entry files plus everything they include."""

    def __init__(self, product: str, paths: List[Path], ctx: Ctx, display: str) -> None:
        self.product = product
        self.paths = paths
        self.ctx = ctx
        self.display = display
        self.files: List[Path] = []
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.include_dirs: List[Tuple[Path, str, int]] = []
        self.secret_files: Set[str] = set()
        self.findings: List[Dict[str, Any]] = []
        self.model: Dict[str, Any] = {}

    def add(self, rule: str, evidence: str = "", file: str = "", line: int = 0,
            severity: Optional[str] = None, title: Optional[str] = None) -> None:
        self.findings.append(finding(rule, evidence=scrub(evidence), file=file or self.display, line=line,
                                     severity=severity, title=title))

    def read(self, p: Path) -> Optional[str]:
        disp = self.ctx.display(p)
        if disp in self.texts:
            return None  # already processed (include loop protection)
        txt, e = read_text(p)
        if txt is None:
            self.read_errors.append((disp, e))
            return None
        self.files.append(p)
        self.texts[disp] = txt
        return txt

def expand_dir(p: Path, product: str) -> List[Path]:
    """Expand a directory given on the command line into the product's entry files."""
    if not path_is_dir(p):
        return [p]
    main = p / {"rsyslog": "rsyslog.conf", "syslogng": "syslog-ng.conf", "journald": "journald.conf",
                "logrotate": "logrotate.conf"}.get(product, "-")
    if path_is_file(main):
        return [main]
    try:
        return sorted(x for x in path_entries(p) if path_is_file(x) and not x.name.startswith(".") and
                      (x.suffix == ".conf" or (product != "journald" and x.suffix == "")))
    except OSError:
        return []
