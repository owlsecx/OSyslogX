

from __future__ import annotations
from .deps import Dict, Optional, Tuple, re, textwrap
from .finding_model import CATEGORIES, PRODUCTS
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "rsyslog": ("rsyslog-hardened.conf", """# ── OSyslogX hardened baseline — rsyslog 8.2x client (/etc/rsyslog.conf) ──
global(
  workDirectory="/var/spool/rsyslog"          # chmod 0700, owned by the run user
  privilege.dropToUser="syslog"
  privilege.dropToGroup="adm"
  umask="0027"
  maxMessageSize="64k"
  DefaultNetstreamDriver="gtls"
  DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.pem"
  DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/client.pem"
  DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/client-key.pem"   # 0600
)

module(load="imuxsock")                       # default rate limiting kept
module(load="imjournal" StateFile="imjournal.state")
module(load="builtin:omfile" fileCreateMode="0640" dirCreateMode="0750" fileOwner="root" fileGroup="adm")

# authentication events in their own restricted file, never in the catch-all
auth,authpriv.*                 /var/log/auth.log
*.*;auth,authpriv.none          -/var/log/syslog
*.emerg                         :omusrmsg:root

# central forwarding — TCP + TLS, server certificate verified by name, disk-assisted queue
action(type="omfwd" target="loghost.example.org" port="6514" protocol="tcp"
       StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/name"
       StreamDriverPermittedPeers="loghost.example.org"
       queue.type="LinkedList" queue.filename="fwd_loghost" queue.saveOnShutdown="on"
       action.resumeRetryCount="-1")
# no imudp / imtcp: this host is not a collector
"""),
    "syslogng": ("syslog-ng-hardened.conf", """# ── OSyslogX hardened baseline — syslog-ng 4.x client ──
@version: 4.2
options {
  keep-hostname(no); use-dns(no); create-dirs(no);
  perm(0640); dir-perm(0750); owner("root"); group("adm");
};

source s_sys { system(); internal(); };

filter f_auth   { facility(auth, authpriv); };
filter f_noauth { not facility(auth, authpriv); };

destination d_auth   { file("/var/log/auth.log" perm(0600)); };
destination d_syslog { file("/var/log/syslog"); };
destination d_central {
  network("loghost.example.org" port(6514) transport("tls")
    tls(ca-dir("/etc/syslog-ng/ca.d")
        key-file("/etc/syslog-ng/key.d/client.key")
        cert-file("/etc/syslog-ng/cert.d/client.crt")
        peer-verify(required-trusted)
        ssl-options(no-sslv2, no-sslv3, no-tlsv1, no-tlsv11)));
};

log { source(s_sys); filter(f_auth);   destination(d_auth); };
log { source(s_sys); filter(f_noauth); destination(d_syslog); };
log { source(s_sys); destination(d_central); };
"""),
    "journald": ("journald-hardened.conf", """# ── OSyslogX hardened baseline — /etc/systemd/journald.conf.d/50-osyslogx.conf ──
[Journal]
Storage=persistent
Compress=yes
Seal=yes
SystemMaxUse=2G
SystemKeepFree=1G
SystemMaxFiles=100
MaxRetentionSec=1y
MaxLevelStore=debug
ForwardToSyslog=yes
RateLimitIntervalSec=30s
RateLimitBurst=10000
ForwardToConsole=no
"""),
    "logrotate": ("logrotate-hardened.conf", """# ── OSyslogX hardened baseline — /etc/logrotate.conf ──
weekly
rotate 13
create 0640 root adm
compress
include /etc/logrotate.d

/var/log/wtmp {
    missingok
    monthly
    create 0664 root utmp
    minsize 1M
    rotate 1
}
"""),
    "logrotate.d": ("logrotate.d-rsyslog-hardened", """# ── OSyslogX hardened baseline — /etc/logrotate.d/rsyslog ──
/var/log/auth.log
/var/log/syslog
{
    weekly
    rotate 13
    missingok
    notifempty
    compress
    delaycompress
    create 0640 root adm
    sharedscripts
    postrotate
        /usr/lib/rsyslog/rsyslog-rotate
    endscript
}
"""),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OSX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"], "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + {"all": "rsyslog / syslog-ng / journald / logrotate"}.get(
             r["product"], PRODUCTS.get(r["product"], r["product"])), "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
