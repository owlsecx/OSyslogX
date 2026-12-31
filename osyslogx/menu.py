

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import _module_audit_product, module_about, module_audit_root, module_demo, module_explain, module_hardening_template, module_rules, module_scan_local, module_settings
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit rsyslog",        "rsyslog.conf + rsyslog.d (legacy & RainerScript)"),
    ("2",  C.GREEN,   "Audit syslog-ng",      "syslog-ng.conf + conf.d"),
    ("3",  C.GREEN,   "Audit journald",       "journald.conf + journald.conf.d"),
    ("4",  C.GREEN,   "Audit logrotate",      "logrotate.conf + logrotate.d"),
    ("5",  C.GREEN,   "Audit /var/log Perms", "walk a log directory"),
    ("6",  C.GREEN,   "Audit Offline Root",   "discover & audit a mounted tree"),
    ("7",  C.GREEN,   "Scan This Host",       "everything above, read-only"),
    ("T",  C.MAGENTA, "Hardened Templates",   "secure rsyslog / syslog-ng / journald / logrotate"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("C",  C.CYAN,    "Compare Reports",      "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"), ("X",  C.RED,     "Exit",                 ""),
]

_DISPATCH = {
    "1": lambda: _module_audit_product("rsyslog"), "2": lambda: _module_audit_product("syslogng"),
    "3": lambda: _module_audit_product("journald"), "4": lambda: _module_audit_product("logrotate"),
    "5": lambda: _module_audit_product("varlog"), "6": module_audit_root, "7": module_scan_local,
    "T": module_hardening_template, "R": module_rules, "E": module_explain,
    "D": module_demo, "C": module_compare, "S": module_settings, "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
