

from __future__ import annotations
from .deps import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

# Deliberately skipped: journald Compress=no, syslog-ng chain-hostnames() (no security impact);
# auditd rules / log content / Graylog / cron are covered by OAuditd, OLogX, OGraylogX, OCronAudit.

_AUTH_LOG_RE = re.compile(r"(^|/)(auth\.log|authlog|secure|sudo(\.log)?|audit(\.log)?|su\.log|sshd?\.log)"
                          r"([.\-_]\d+|\.gz|\.xz|\.bz2|\.zst|[.\-]\d{8})*$", re.I)
_GENERAL_LOG_RE = re.compile(r"(^|/)(syslog|messages|kern\.log|daemon\.log|user\.log|debug)"
                             r"([.\-_]\d+|\.gz|\.xz|\.bz2|\.zst|[.\-]\d{8})*$", re.I)
_AUTH_PROGRAMS = ("sshd", "sudo", "su", "login", "systemd-logind", "polkitd", "passwd", "useradd",
                  "usermod", "chpasswd", "gdm-password", "pam")
_TLS_DRIVERS = ("gtls", "ossl", "mbedtls")
_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")
_REMOTE_PROPS_RS = ("%hostname%", "%programname%", "%syslogtag%", "%app-name%", "%source%",
                    "$hostname", "$programname", "$syslogtag", "$app-name")
_REMOTE_PROPS_SN = ("$HOST", "${HOST}", "$PROGRAM", "${PROGRAM}", "$HOST_FROM", "${HOST_FROM}",
                    "$FULLHOST", "${FULLHOST}")
_RAW_RS = ("%rawmsg%", "%rawmsg-after-pri%", "$rawmsg")
_RAW_SN = ("$RAWMSG", "${RAWMSG}", "$MSGONLY", "${MSGONLY}")
_SECRET_KEYS_RS = ("pwd", "password", "passwd", "token", "apikey", "api_key", "httpheadervalue",
                   "tls.mykeypassword", "uid_password")
_SN_SECRET_FUNCS = ("password", "token", "api-key", "apikey", "auth-token")

_JOURNALD_LEVELS = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]
