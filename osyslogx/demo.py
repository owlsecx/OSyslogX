

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, shutil, tempfile
from .audit import audit_targets
from .config import CONFIG
from .export import EXPORTERS
from .paths import Ctx, mask_secret
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = ["S3cr3tDbPassw0rd!", "Ela5ticPassw0rdDemo", "HttpT0kenDemo998877"]

_DEMO_RSYSLOG_WEAK = """# OSyslogX demo — deliberately insecure rsyslog (legacy syntax)
$ModLoad imuxsock
$ModLoad imudp
$UDPServerRun 514
$ModLoad imtcp
$InputTCPServerRun 514
$OmitLocalLogging on
$SystemLogRateLimitInterval 0
$FileCreateMode 0644
$Umask 0000
$DirCreateMode 0777
$RepeatedMsgReduction on
$EscapeControlCharactersOnReceive off
$MaxMessageSize 1k
$AlowedSender UDP, 10.0.0.0/8
$WorkDirectory /var/spool/rsyslog
$IncludeConfig /etc/rsyslog.d/*.conf
$template RawFmt,"%rawmsg%\\n"
$template PerHost,"/var/log/remote/%HOSTNAME%/%programname%.log"

*.*                             /var/log/syslog
*.emerg                         :omusrmsg:*
*.*                             @logs.example.net:514
*.*                             @@collector.example.net:514
mail.*                          /tmp/mail.log
local0.*                        ?PerHost
local1.*                        /var/log/raw.log;RawFmt
authpriv.*                      stop
"""

_DEMO_RSYSLOG_D = """# dropped into a world-writable include dir
local7.*    ^/tmp/handler.sh
"""

_DEMO_RSYSLOG_COLLECTOR = """# OSyslogX demo — insecure rsyslog collector (RainerScript)
global(workDirectory="/tmp" privilege.dropToUser="root"
       DefaultNetstreamDriver="gtls"
       DefaultNetstreamDriverCAFile="/etc/pki/rsyslog/ca-missing.pem"
       DefaultNetstreamDriverKeyFile="/etc/pki/rsyslog/key.pem"
       gnutlsPriorityString="NORMAL:+VERS-TLS1.0")
module(load="imjournal" ratelimit.interval="0")
module(load="imtcp" StreamDriver.Name="gtls" StreamDriver.Mode="1" StreamDriver.AuthMode="anon")
input(type="imtcp" port="6514")
module(load="imrelp")
input(type="imrelp" port="2514")
$AllowedSender TCP, *
module(load="omprog")
action(type="omprog" binary="/opt/hooks/alert.sh")
action(type="omprog" binary="notify.sh --now")
action(type="omfwd" target="siem.example.net" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="anon")
action(type="omfwd" target="10.9.9.9" port="514" protocol="tcp")
action(type="omfwd" target="tls.example.net" port="6514" protocol="tcp" StreamDriver="gtls"
       StreamDriverMode="1" StreamDriverAuthMode="x509/name" queue.filename="q1")
module(load="omrelp")
action(type="omrelp" target="relp.example.net" port="2514")
module(load="ommysql")
action(type="ommysql" server="db.example.net" db="Syslog" uid="rsyslog" pwd="S3cr3tDbPassw0rd!")
action(type="omhttp" server="api.example.net" httpheaderkey="X-Token" token="HttpT0kenDemo998877")
if $programname == 'sshd' then stop
template(name="DynHost" type="string" string="/var/log/hosts/%hostname%/messages")
action(type="omfile" dynaFile="DynHost")
authpriv.*                      /var/log/secure
"""

_DEMO_SYSLOGNG_WEAK = """# OSyslogX demo — deliberately insecure syslog-ng
@version: 3.13
options { keep-hostname(yes); use-dns(yes); perm(0644); dir-perm(0777); create-dirs(yes); chain-hostnames(no); };

source s_sys { system(); internal(); };
source s_net { network(transport("tcp") port(514)); udp(); };
source s_tls { network(port(6514) transport("tls")
    tls(key-file("/etc/syslog-ng/key.d/server.key") cert-file("/etc/syslog-ng/cert.d/server.crt")
        peer-verify(optional-untrusted))); };

destination d_remote  { network("siem.example.net" port(514) transport("udp")); };
destination d_tcp     { syslog("10.1.1.1" transport("tcp") port(601)); };
destination d_tlsweak { network("tls.example.net" port(6514) transport("tls")
    tls(ca-dir("/etc/syslog-ng/ca.d") peer-verify(required-untrusted) ssl-version("tlsv1"))); };
destination d_prog    { program("/opt/hooks/sng-alert.sh"); };
destination d_hosts   { file("/var/log/hosts/$HOST/$PROGRAM.log" perm(0666)); };
template t_raw { template("$RAWMSG\\n"); };
destination d_raw     { file("/var/log/raw-sng.log" template(t_raw)); };
destination d_es      { elasticsearch-http(url("https://es.example.net:9200/_bulk") user("elastic")
                        password("Ela5ticPassw0rdDemo")); };

filter f_ssh { program("sshd"); };
log { source(s_sys); filter(f_ssh); flags(final); };
log { source(s_sys); destination(d_remote); destination(d_tcp); destination(d_tlsweak);
      destination(d_prog); destination(d_raw); destination(d_es); };
log { source(s_net); destination(d_hosts); };
"""

_DEMO_JOURNALD_WEAK = """# OSyslogX demo — journald that forgets everything
[Journal]
Storage=none
ForwardToSyslog=no
Seal=no
Compress=no
SystemMaxUse=8M
SystemMaxFiles=2
MaxRetentionSec=2h
MaxLevelStore=warning
RateLimitIntervalSec=0
ForwardToConsole=yes
Storag=persistent
"""

_DEMO_LOGROTATE_WEAK = """# OSyslogX demo — insecure logrotate.conf
weekly
rotate 1
create 0666
include /etc/logrotate.d
"""

_DEMO_LOGROTATE_D_WEAK = """/var/log/auth.log {
    rotate 0
    copytruncate
}

/var/log/secure {
    daily
    rotate 3
    maxage 3
    create 0644 root root
    missingok
    postrotate
        /opt/hooks/rotate-hook.sh
        /tmp/cleanup.sh
    endscript
}

/var/log/app/*.log {
    olddir /var/log/app/old
    missingok
}

/var/log/notthere.log {
    weekly
}

/var/log/syslog {
    compres
    missingok
}
"""

_DEMO_DPKG = """Package: rsyslog
Status: install ok installed
Version: 8.2102.0-2+deb11u1

Package: systemd
Status: install ok installed
Version: 247.3-7
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "rsyslog.conf": [('OSX-001', '@host UDP'), ('OSX-002', '@@host without TLS'), ('OSX-006', 'imudp on *'),
        ('OSX-007', 'imtcp plaintext'), ('OSX-008', 'no AllowedSender'), ('OSX-010', 'rate limit 0'),
        ('OSX-012', 'FileCreateMode 0644 + umask 0'), ('OSX-013', 'umask 0000'), ('OSX-014', 'DirCreateMode 0777'),
        ('OSX-015', 'no PrivDropToUser'), ('OSX-017', 'no auth file'),
        ('OSX-018', '*.* without authpriv.none'), ('OSX-019', '*.emerg :omusrmsg:*'), ('OSX-020', '^/tmp/handler.sh'),
        ('OSX-022', 'rawmsg to world-readable file'), ('OSX-023', '%HOSTNAME% dynaFile'), ('OSX-024', 'no queue'),
        ('OSX-025', 'control chars'), ('OSX-027', '/tmp/mail.log'), ('OSX-030', 'world-writable WorkDirectory'),
        ('OSX-032', 'world-writable include'), ('OSX-036', 'OmitLocalLogging'), ('OSX-037', 'MaxMessageSize 1k'),
        ('OSX-038', 'authpriv.* stop'), ('OSX-039', 'world-writable rsyslog.d'), ('OSX-090', 'dpkg version')],
    "rsyslog-collector.conf": [('OSX-003', 'omfwd tcp plain'), ('OSX-004', 'AuthMode anon'),
        ('OSX-005', 'x509/name without peers'), ('OSX-009', 'imtcp TLS anon'), ('OSX-011', 'imjournal ratelimit 0'),
        ('OSX-015', 'dropToUser root'), ('OSX-020', 'world-writable omprog'), ('OSX-021', 'relative omprog'),
        ('OSX-023', '%hostname% dynaFile'), ('OSX-026', 'AllowedSender *'), ('OSX-028', 'missing CA file'),
        ('OSX-029', 'world-readable key'), ('OSX-030', 'workDirectory /tmp'), ('OSX-031', 'ommysql pwd'),
        ('OSX-034', 'secret config world-readable'), ('OSX-035', 'RELP without TLS'), ('OSX-038', 'sshd stop'),
        ('OSX-055', '+VERS-TLS1.0'), ('OSX-096', 'authpriv → /var/log/secure')],
    "syslog-ng.conf": [('OSX-040', 'plain network destination'), ('OSX-041', 'peer-verify untrusted'),
        ('OSX-042', 'plaintext network source'), ('OSX-043', 'collector'), ('OSX-044', 'keep-hostname(yes)'),
        ('OSX-045', 'use-dns(yes)'), ('OSX-047', 'perm 0644 / 0666'), ('OSX-048', '@version 3.13'),
        ('OSX-055', 'ssl-version tlsv1'), ('OSX-020', 'world-writable program()'), ('OSX-023', '$HOST in path'),
        ('OSX-022', '$RAWMSG world-readable'), ('OSX-031', 'elasticsearch password'), ('OSX-038', 'sshd final'),
        ('OSX-017', 'no auth file'), ('OSX-028', 'missing ca-dir'), ('OSX-029', 'world-readable key')],
    "journald.conf": [('OSX-060', 'Storage=none'), ('OSX-061', 'ForwardToSyslog=no'), ('OSX-062', 'Seal=no + fss'),
        ('OSX-063', 'SystemMaxUse 8M'), ('OSX-064', 'MaxRetentionSec 2h'), ('OSX-065', 'MaxLevelStore warning'),
        ('OSX-066', 'RateLimit 0'), ('OSX-068', 'ForwardToConsole'),
        ('OSX-090', 'systemd version')],
    "logrotate.conf": [('OSX-071', 'rotate 0 auth.log'), ('OSX-072', 'secure 3 days'), ('OSX-073', 'create 0666 / 0644'),
        ('OSX-074', 'no su, world-writable dir'), ('OSX-075', 'writable postrotate'), ('OSX-076', 'copytruncate'),
        ('OSX-079', 'world-writable olddir')],
    "log": [('OSX-081', '/var/log 0777'), ('OSX-082', 'auth.log 0644'), ('OSX-083', 'wtmp 0666'),
        ('OSX-084', 'btmp 0644'), ('OSX-085', 'lastlog 0666'), ('OSX-086', 'world-writable log'),
        ('OSX-087', 'world-writable subdir'), ('OSX-088', 'symlink outside'), ('OSX-089', 'syslog 0644'),
        ('OSX-067', 'journal 0644')],
}

_DEMO_EXPECT_PASS: Dict[str, List[str]] = {
    "rsyslog": ["OSX-094", "OSX-096", "OSX-097"], "syslogng": ["OSX-094", "OSX-096"],
    "journald": ["OSX-095"], "logrotate": ["OSX-098"],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_mkdir(p: Path, mode: int) -> Path:
    p.mkdir(parents=True, exist_ok=True)
    os.chmod(p, mode)
    return p

_K, _SH, _LG = "DEMO PRIVATE KEY PLACEHOLDER\n", "#!/bin/sh\n", "DEMO LOG\n"

def _demo_tree(r: Path, dirs: List[Tuple[str, int]], files: List[Tuple[str, str, int]]) -> None:
    for rel, mode in dirs:
        _demo_mkdir(r / rel, mode)
    for rel, text, mode in files:
        _demo_write(r / rel, text, mode)

def _demo_build_weak(r: Path) -> Dict[str, List[Path]]:
    _demo_tree(r, [("var/log", 0o777), ("var/spool/rsyslog", 0o777), ("etc/rsyslog.d", 0o777), ("opt/hooks", 0o755),
                   ("var/log/audit", 0o755), ("var/log/app/old", 0o777), ("var/log/app", 0o777)], [
        ("etc/rsyslog.conf", _DEMO_RSYSLOG_WEAK, 0o644), ("etc/rsyslog.d/50-local.conf", _DEMO_RSYSLOG_D, 0o666),
        ("etc/rsyslog-collector.conf", _DEMO_RSYSLOG_COLLECTOR, 0o644), ("etc/pki/rsyslog/key.pem", _K, 0o644),
        ("tmp/handler.sh", _SH, 0o755), ("opt/hooks/alert.sh", _SH, 0o777), ("opt/hooks/sng-alert.sh", _SH, 0o766),
        ("opt/hooks/rotate-hook.sh", _SH, 0o777), ("etc/syslog-ng/syslog-ng.conf", _DEMO_SYSLOGNG_WEAK, 0o644),
        ("etc/syslog-ng/key.d/server.key", _K, 0o644), ("etc/syslog-ng/cert.d/server.crt", "DEMO CERT\n", 0o644),
        ("etc/systemd/journald.conf", _DEMO_JOURNALD_WEAK, 0o644), ("etc/logrotate.conf", _DEMO_LOGROTATE_WEAK, 0o644),
        ("var/log/journal/0123456789abcdef/fss", "DEMO FSS\n", 0o600), ("var/lib/dpkg/status", _DEMO_DPKG, 0o644),
        ("var/log/journal/0123456789abcdef/system.journal", _LG, 0o644), ("var/log/audit/audit.log", _LG, 0o644),
        ("etc/logrotate.d/rsyslog", _DEMO_LOGROTATE_D_WEAK, 0o644), ("etc/shadow-demo", _LG, 0o600)] +
        [("var/log/" + n, _LG, m) for n, m in (("auth.log", 0o644), ("secure", 0o644), ("syslog", 0o644),
         ("wtmp", 0o666), ("btmp", 0o644), ("lastlog", 0o666), ("app.log", 0o666), ("raw.log", 0o644))])
    os.symlink(str(r / "etc/shadow-demo"), str(r / "var/log/evil.log"))
    e = r / "etc"
    return {"rsyslog": [e / "rsyslog.conf", e / "rsyslog-collector.conf"],
            "syslogng": [e / "syslog-ng/syslog-ng.conf"], "journald": [e / "systemd/journald.conf"],
            "logrotate": [e / "logrotate.conf"], "varlog": [r / "var/log"]}

def _demo_build_hard(r: Path) -> Dict[str, List[Path]]:
    T = HARDENED_TEMPLATES
    _demo_tree(r, [("var/log", 0o755), ("var/spool/rsyslog", 0o700), ("etc/rsyslog.d/tls", 0o755),
                   ("etc/syslog-ng/ca.d", 0o755), ("var/log/journal/0123456789abcdef", 0o2755),
                   ("var/log/audit", 0o700)], [
        ("etc/rsyslog.conf", T["rsyslog"][1], 0o644), ("etc/rsyslog.d/tls/ca.pem", "DEMO CA\n", 0o644),
        ("etc/rsyslog.d/tls/client.pem", "DEMO CERT\n", 0o644), ("etc/rsyslog.d/tls/client-key.pem", _K, 0o600),
        ("etc/syslog-ng/syslog-ng.conf", T["syslogng"][1], 0o644), ("etc/syslog-ng/key.d/client.key", _K, 0o600),
        ("etc/syslog-ng/cert.d/client.crt", "DEMO CERT\n", 0o644), ("etc/systemd/journald.conf", "[Journal]\n", 0o644),
        ("etc/systemd/journald.conf.d/50-osyslogx.conf", T["journald"][1], 0o644),
        ("var/log/journal/0123456789abcdef/system.journal", _LG, 0o640), ("var/log/audit/audit.log", _LG, 0o600),
        ("etc/logrotate.conf", T["logrotate"][1], 0o644), ("etc/logrotate.d/rsyslog", T["logrotate.d"][1], 0o644)] +
        [("var/log/" + n, _LG, m) for n, m in (("auth.log", 0o640), ("syslog", 0o640), ("wtmp", 0o664),
                                               ("btmp", 0o600), ("lastlog", 0o664))])
    e = r / "etc"
    return {"rsyslog": [e / "rsyslog.conf"], "syslogng": [e / "syslog-ng/syslog-ng.conf"],
            "journald": [e / "systemd/journald.conf"], "logrotate": [e / "logrotate.conf"], "varlog": [r / "var/log"]}

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="osyslogx-demo-"))
    rc = 0
    try:
        os.chmod(tmp, 0o700)
        wroot, hroot = tmp / "weak", tmp / "hard"
        wt = _demo_build_weak(wroot)
        ht = _demo_build_hard(hroot)
        wctx, hctx = Ctx(str(wroot)), Ctx(str(hroot))
        res_w = audit_targets(wt, wctx)
        res_h = audit_targets(ht, hctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        by: Dict[str, Dict[str, Any]] = {Path(r["path"]).name: r for r in res_w["reports"]}
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(by.get(key), exp, missed)
            r = by.get(key)
            if r and key != "log" and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (rsyslog + syslog-ng + journald + logrotate + /var/log)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(9) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                if rid in got:
                    ok(rid + "  recognised — " + RULES[rid]["title"])
                else:
                    err(rid + "  not recognised — " + RULES[rid]["title"]); missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened set clean.")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
