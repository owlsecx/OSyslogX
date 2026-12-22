<h1 align="center">🦉 OSyslogX</h1>

<p align="center"><b>System Log Daemon Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OForensics"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSyslogX is an offline, read-only auditor for system-log daemon configurations: rsyslog, syslog-ng, systemd-journald and logrotate. It parses legacy rsyslog directives and RainerScript, syslog-ng network transports, journald storage/retention and logrotate rules, flagging insecure forwarding, missing TLS and weak retention. Secrets are masked, findings are mapped to CWE and MITRE, and reports export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- rsyslog legacy ($directive/selector) and RainerScript parser with include() following
- Detects forwarding over UDP/TCP/RELP without TLS and imudp/imtcp inputs without ACLs
- syslog-ng network()/syslog() transport and peer-verify, program() destinations and path checks
- journald Storage/retention/Seal and logrotate retention, create modes, su and writable postrotate scripts
- /var/log permission walk (auth, audit, wtmp, btmp, lastlog) with masked secrets
- CWE+MITRE mapping, --root offline trees and TXT/MD/JSON/CSV/SARIF export with CI gates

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
```

## 🗂️ Project layout

A Python package (`osyslogx/`): `audit`, `cli`, `config`, `constants`, `demo`, `deps`, `entry_point`, `export`, `finding_model`, `interactive`, `journald`, `knowledge`, `logrotate`, `menu`, `paths`, `render`, `rsyslog_checks`, `rsyslog_parser`, `rules`, `save`, `syslogng`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSyslogX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
