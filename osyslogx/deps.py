

#!/usr/bin/env python3
# ============================================================
#   OSyslogX — System Log Daemon Configuration Hardening Auditor
#        rsyslog | syslog-ng | systemd-journald | logrotate
#    TLS Forwarding | Remote Input ACLs | Retention | /var/log
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 2.0.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  rsyslog legacy ($Directive / selector) + RainerScript
#          parser, $IncludeConfig / include() following
#   [NEW]  Forwarding over UDP / TCP / RELP without TLS, anon
#          StreamDriverAuthMode, imudp / imtcp without ACLs
#   [NEW]  syslog-ng network() / syslog() transport + peer-verify,
#          program() destinations, perm(), $HOST paths, $RAWMSG
#   [NEW]  journald Storage, retention, MaxLevelStore, Seal, limits
#   [NEW]  logrotate retention, create modes, su / logrotten,
#          writable postrotate scripts, olddir
#   [NEW]  /var/log walk — auth / audit / wtmp / btmp / lastlog
#   [NEW]  Masked secrets, --root, CWE + MITRE, TXT/MD/JSON/CSV/SARIF,
#          self-test --demo, CI gates --fail-on / --min-severity
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import io
import ipaddress
import json
import os
import re
import shlex
import shutil
import stat
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
