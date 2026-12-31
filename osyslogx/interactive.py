

from __future__ import annotations
from .presence import denied_notes
from .compare import DIFF_FORMATS, compare_reports, load_report, render_diff
from .accepted import apply_accepted, load_accepted
from .presence import path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Tuple
from .audit import audit_targets, filter_min
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __version__, __website__
from .demo import run_demo
from .finding_model import PRODUCTS, SEVERITIES, _SEV_PENALTY, sev_label
from .logrotate import discover
from .paths import Ctx
from .render import render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_export, offer_save
from .templates import HARDENED_TEMPLATES, explain_rule
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, progress_bar, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not path_is_dir(p):
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (path_is_file(p) or (allow_dir and path_is_dir(p))):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    print(progress_bar(len(allp), len(allp), label=str(len(allp)) + " target(s) queued"))
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = _without_accepted(res)
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

_PRODUCT_HINTS: Dict[str, Tuple[str, str]] = {
    "rsyslog": ("/etc/rsyslog.conf — $IncludeConfig / include() followed", "Path to rsyslog.conf or directory"),
    "syslogng": ("/etc/syslog-ng/syslog-ng.conf — @include followed", "Path to syslog-ng.conf or directory"),
    "journald": ("/etc/systemd/journald.conf — journald.conf.d drop-ins merged", "Path to journald.conf or dir"),
    "logrotate": ("/etc/logrotate.conf — include /etc/logrotate.d followed", "Path to logrotate.conf or dir"),
    "varlog": ("Walks a log directory for permission problems (default /var/log).", "Log directory"),
}

def _module_audit_product(product: str) -> None:
    print_header("Audit " + PRODUCTS[product])
    h, prompt = _PRODUCT_HINTS[product]
    hint(h)
    p = _ask_path(prompt, must_dir=(product == "varlog"), allow_dir=True)
    if p:
        _run_and_show({product: [p]}, Ctx(None), _safe_name(str(p)))

def _discover_and_run(ctx: Ctx, label: str) -> None:
    base = ctx.root if ctx.root else Path("/")
    info("Discovering log daemon configuration under " + str(base) + " ...")
    found = spinner_run(lambda: discover(ctx), "discovering")
    n = sum(len(v) for v in found.values())
    if not n:
        warn("No rsyslog / syslog-ng / journald / logrotate configuration found under " + str(base))
        return
    for k, v in found.items():
        for f in v:
            ok(PRODUCTS[k].ljust(22) + " " + ctx.display(f))
    _run_and_show(found, ctx, label)

def module_audit_root() -> None:
    print_header("Audit an offline filesystem tree (--root)")
    hint("e.g. a mounted image, container export or backup — absolute paths resolve inside the root.")
    p = _ask_path("Root directory", must_dir=True)
    if not p:
        return
    _discover_and_run(Ctx(str(p)), _safe_name(str(p)))

def module_scan_local() -> None:
    print_header("Scan this host")
    hint("Reads /etc/rsyslog*, /etc/syslog-ng, /etc/systemd/journald*, /etc/logrotate*, walks /var/log.")
    hint("Read-only, no network, nothing executed. Run as root for complete /var/log visibility.")
    _discover_and_run(Ctx(None), "localhost")

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = []
    for rid, r in sorted(RULES.items()):
        rows.append([rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]])
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OSX-004 or 4)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    if rc == 0:
        ok("Demo exit code 0")
    else:
        err("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    keys = list(HARDENED_TEMPLATES)
    opts = {str(i): HARDENED_TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    fname, text = HARDENED_TEMPLATES[keys[int(ch) - 1]]
    print(color(text, C.GREEN))
    offer_save(text, fname)

def _without_accepted(res: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts, and say what could not be read."""
    if CONFIG.get("accept_file"):
        try:
            res = apply_accepted(res, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return dict(res, notes=(res.get("notes") or []) + denied_notes())


def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSyslogX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(load_report(old), load_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osyslogx-comparison.html")


def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<21} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000:
                        raise ValueError("value must be 1–1000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OSyslogX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline & read-only: rsyslog, syslog-ng, journald, logrotate configuration and /var/log permissions.")
    hint("Out of scope: auditd rules (OAuditd), log content forensics (OLogX), Graylog (OGraylogX), cron (OCronAudit).")
    hint("Credentials found in configuration are always masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
