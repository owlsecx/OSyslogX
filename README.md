<h1 align="center">🦉 OSyslogX</h1>

<p align="center"><b>System Log Daemon Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OSyslogX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSyslogX is an offline, read-only auditor for system-log daemon configurations: rsyslog, syslog-ng, systemd-journald and logrotate. It parses legacy rsyslog directives and RainerScript, syslog-ng network transports, journald storage/retention and logrotate rules, flagging insecure forwarding, missing TLS and weak retention. Secrets are masked, findings are mapped to CWE and MITRE, and reports export to HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- rsyslog legacy ($directive/selector) and RainerScript parser with include() following
- Detects forwarding over UDP/TCP/RELP without TLS and imudp/imtcp inputs without ACLs
- syslog-ng network()/syslog() transport and peer-verify, program() destinations and path checks
- journald Storage/retention/Seal and logrotate retention, create modes, su and writable postrotate scripts
- /var/log permission walk (auth, audit, wtmp, btmp, lastlog) with masked secrets
- CWE+MITRE mapping, --root offline trees and HTML/TXT/MD/JSON/CSV/SARIF export with CI gates
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any log daemon setting is refused instead of graded

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSyslogX.git
cd OSyslogX
pip install .          # installs the `OSyslogX` command
# or run it without installing:
python3 -m osyslogx
```

## 🚀 Usage

```bash
OSyslogX                                 # interactive menu
OSyslogX --scan -f sarif -o syslog.sarif
OSyslogX --rsyslog /etc/rsyslog.conf --journald /etc/systemd/journald.conf
OSyslogX -r /mnt/image --fail-on high --json
OSyslogX --demo
OSyslogX --help

# without installing:
python3 -m osyslogx --help
OSyslogX --root ./image -o report.html            # the file name decides the format
OSyslogX --root ./image --accept accepted.json    # known exceptions, see below
OSyslogX --root ./image --baseline old.json       # new and resolved findings
OSyslogX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a log daemon configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OSX-004", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`osyslogx/`): `audit`, `cli`, `config`, `constants`, `demo`, `deps`, `entry_point`, `export`, `finding_model`, `interactive`, `journald`, `knowledge`, `logrotate`, `menu`, `paths`, `render`, `rsyslog_checks`, `rsyslog_parser`, `rules`, `save`, `syslogng`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSyslogX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
