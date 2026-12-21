<h1 align="center">🦉 OSyslogX</h1>

<p align="center"><b>System Log Daemon Configuration Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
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

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
