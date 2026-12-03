"""Tkinter GUI for Table Maker."""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from tablemaker import APP_NAME, __version__
from tablemaker.config import (
    DEFAULT_GROQ_MODEL,
    _clean_key,
    ensure_config,
    get_api_key,
    get_display_timezone,
    groq_redact_enabled,
    load_config,
    mask_key,
    save_api_key,
    set_display_timezone,
    set_groq_model,
    set_groq_redact,
)
from tablemaker.enrichment import ABUSE_COL, enrich_abuseipdb, groq_summarize
from tablemaker.export import copy_html_windows, to_html_table, to_markdown, to_tsv, write_csv
from tablemaker.logutil import get_logger, log, log_exception
from tablemaker.parsers import ParseResult, apply_display_timezone, parse_file
from tablemaker.paths import config_path, log_path


def _ask_table_type(parent, options: list[str]) -> str | None:
    """Simple dropdown picker (avoids typing the type name by hand)."""
    win = tk.Toplevel(parent)
    win.title("Choose table type")
    win.transient(parent)
    win.grab_set()
    win.resizable(False, False)
    picked: dict[str, str | None] = {"value": None}
    ttk.Label(win, text="Select which table to build:", padding=10).pack(anchor="w")
    var = tk.StringVar(value=options[0])
    box = ttk.Combobox(win, textvariable=var, values=options, state="readonly", width=40)
    box.pack(padx=10, pady=(0, 10))
    box.focus_set()

    def ok():
        picked["value"] = var.get()
        win.destroy()

    def cancel():
        picked["value"] = None
        win.destroy()

    row = ttk.Frame(win, padding=10)
    row.pack(fill="x")
    ttk.Button(row, text="OK", command=ok).pack(side="right", padx=(4, 0))
    ttk.Button(row, text="Cancel", command=cancel).pack(side="right")
    win.bind("<Return>", lambda *_: ok())
    win.bind("<Escape>", lambda *_: cancel())
    parent.wait_window(win)
    return picked["value"]


def _enable_win_file_drop(window: tk.Misc, on_files) -> None:
    """Accept Explorer file drops via WM_DROPFILES (Windows only, no extra deps)."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        from ctypes import wintypes
    except ImportError:
        return

    hwnd = wintypes.HWND(window.winfo_id())
    shell32 = ctypes.windll.shell32
    shell32.DragAcceptFiles(hwnd, True)

    # Tk already processes messages; hook via bind to <<...>> is unreliable.
    # Use a lightweight poll of DropFiles through a ctypes callback window proc
    # is invasive — instead bind <Drop> isn't native. Use windll + after poll:
    # Actually DragAcceptFiles alone isn't enough without handling WM_DROPFILES.
    # Use a subclassed WndProc.

    GWL_WNDPROC = -4
    WM_DROPFILES = 0x0233
    prototype = ctypes.WINFUNCTYPE(
        ctypes.c_long, wintypes.HWND, ctypes.c_uint, wintypes.WPARAM, wintypes.LPARAM
    )
    user32 = ctypes.windll.user32
    GetWindowLongPtr = getattr(user32, "GetWindowLongPtrW", user32.GetWindowLongW)
    SetWindowLongPtr = getattr(user32, "SetWindowLongPtrW", user32.SetWindowLongW)

    old_proc = GetWindowLongPtr(hwnd, GWL_WNDPROC)

    def py_wnd_proc(h, msg, wparam, lparam):
        if msg == WM_DROPFILES:
            count = shell32.DragQueryFileW(wparam, 0xFFFFFFFF, None, 0)
            paths = []
            for i in range(count):
                n = shell32.DragQueryFileW(wparam, i, None, 0)
                buf = ctypes.create_unicode_buffer(n + 1)
                shell32.DragQueryFileW(wparam, i, buf, n + 1)
                paths.append(buf.value)
            shell32.DragFinish(wparam)
            window.after(0, lambda: on_files(paths))
            return 0
        return user32.CallWindowProcW(old_proc, h, msg, wparam, lparam)

    # Keep reference so it isn't GC'd
    window._drop_wndproc = prototype(py_wnd_proc)  # type: ignore[attr-defined]
    SetWindowLongPtr(hwnd, GWL_WNDPROC, window._drop_wndproc)


def run_gui(initial_file=None):
    ensure_config()
    get_logger()

    root = tk.Tk()
    root.title(f"{APP_NAME} v{__version__}")
    root.geometry("1180x620")
    root.minsize(900, 420)

    style = ttk.Style(root)
    try:
        style.theme_use("vista" if "vista" in style.theme_names() else style.theme_use())
    except tk.TclError:
        pass
    style.configure("Treeview", rowheight=24, font=("Segoe UI", 9))
    style.configure("Treeview.Heading", font=("Segoe UI Semibold", 9))
    style.configure("TButton", padding=(8, 4))
    style.configure("Status.TLabel", foreground="#334155")
    style.configure("Hint.TLabel", foreground="#64748b")
    style.configure("risk.Treeview", foreground="#b91c1c")

    state = {"result": ParseResult(None, [], []), "source": None}
    status = tk.StringVar(
        value=f"Open a Rapid7 CSV export (or drag a CSV onto this window / the EXE).  v{__version__}"
    )
    filter_var = tk.StringVar()
    abuse_min_var = tk.StringVar(value="")
    sort_state = {"col": None, "rev": False}
    filter_after = {"id": None}

    top = ttk.Frame(root, padding=(10, 8, 10, 4))
    top.pack(fill="x")
    ttk.Label(top, text=APP_NAME, font=("Segoe UI Semibold", 14)).pack(side="left")
    ttk.Label(
        top,
        text=f"Rapid7 → clean SOC tables · v{__version__}",
        style="Hint.TLabel",
        padding=(10, 0, 0, 0),
    ).pack(side="left")

    bar = ttk.Frame(root, padding=(10, 4, 10, 6))
    bar.pack(fill="x")

    frame = ttk.Frame(root, padding=(10, 0, 10, 0))
    frame.pack(fill="both", expand=True)
    tree = ttk.Treeview(frame, show="headings")
    vsb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    hsb = ttk.Scrollbar(frame, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
    tree.tag_configure("odd", background="#f8fafc")
    tree.tag_configure("even", background="#ffffff")
    tree.tag_configure("risk", background="#fef2f2")
    tree.grid(row=0, column=0, sticky="nsew")
    vsb.grid(row=0, column=1, sticky="ns")
    hsb.grid(row=1, column=0, sticky="ew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)

    WIDTHS = {
        "Time (UTC)": 150,
        "Time (Asia/Jerusalem)": 160,
        "Source IP": 130,
        "Country": 70,
        ABUSE_COL: 80,
        "Error": 280,
        "Added By": 160,
        "Added Member": 200,
        "Group": 200,
        "Operation": 130,
        "File": 260,
        "Site": 220,
        "User": 180,
    }

    def headers():
        return [h for h in state["result"].headers if not h.startswith("_")]

    def _abuse_min() -> int | None:
        raw = abuse_min_var.get().strip()
        if not raw:
            return None
        try:
            return max(0, min(100, int(raw)))
        except ValueError:
            return None

    def visible_records():
        q = filter_var.get().strip().lower()
        amin = _abuse_min()
        out = []
        for r in state["result"].records:
            if amin is not None and ABUSE_COL in state["result"].headers:
                score = r.get(ABUSE_COL, "")
                try:
                    if int(score) < amin:
                        continue
                except (TypeError, ValueError):
                    continue
            if q:
                vals = [str(v) for k, v in r.items() if not str(k).startswith("_")]
                if not any(q in v.lower() for v in vals):
                    continue
            out.append(r)
        return out

    def setup_columns():
        hs = headers()
        tree["columns"] = hs
        for h in hs:
            tree.heading(h, text=h, command=lambda c=h: sort_by(c))
            tree.column(h, width=WIDTHS.get(h, 220), anchor="w")

    def refresh():
        tree.delete(*tree.get_children())
        recs = visible_records()
        for i, r in enumerate(recs):
            tags = ["odd" if i % 2 else "even"]
            score = r.get(ABUSE_COL, "")
            try:
                if int(score) >= 50:
                    tags = ["risk"]
            except (TypeError, ValueError):
                pass
            tree.insert(
                "",
                "end",
                values=[r.get(h, "") for h in headers()],
                tags=tuple(tags),
            )
        res = state["result"]
        src = os.path.basename(state["source"]) if state["source"] else ""
        extra = f"  ·  {res.duplicates} duplicates removed" if res.duplicates else ""
        tz = get_display_timezone()
        if res.kind:
            status.set(
                f"{res.kind}  ·  {src}  ·  showing {len(recs)} / {len(res.records)} rows"
                f"{extra}  ·  tz={tz}"
            )
        else:
            status.set(
                f"Open a Rapid7 CSV export (or drag a CSV onto this window).  v{__version__}"
            )
        root.title(f"{APP_NAME} v{__version__} — {res.kind}" if res.kind else f"{APP_NAME} v{__version__}")
        has_table = bool(res.kind and res.records)
        for btn in (export_btn, copy_btn, copy_excel_btn, md_btn):
            btn.state(["!disabled"] if has_table else ["disabled"])
        abuse_btn.state(["!disabled"] if "Source IP" in headers() else ["disabled"])
        ai_btn.state(["!disabled"] if has_table else ["disabled"])

    def sort_by(col):
        rev = sort_state["col"] == col and not sort_state["rev"]

        def key(r):
            val = r.get(col, "")
            return (0, int(val)) if str(val).isdigit() else (1, str(val).lower())

        state["result"].records.sort(key=key, reverse=rev)
        sort_state.update(col=col, rev=rev)
        refresh()

    def load(path, preferred_kind=None):
        try:
            res = parse_file(path, preferred_kind=preferred_kind)
        except OSError as e:
            log_exception("Failed to read file", e)
            messagebox.showerror(
                "Error", f"Failed to read file:\n{e}\n\nSee log:\n{log_path()}"
            )
            return
        except Exception as e:  # noqa: BLE001
            log_exception("Failed to parse file", e)
            messagebox.showerror(
                "Error", f"Failed to parse file:\n{e}\n\nSee log:\n{log_path()}"
            )
            return
        if not res.kind:
            log("GUI load: unknown export %s", path, level=logging.WARNING)
            messagebox.showwarning(
                "Unknown export",
                "No supported events found.\n\nSupported:\n"
                "• AD group additions (4728 / 4732 / 4756)\n"
                "• M365 failed logins\n"
                "• FortiGate VPN failed logins\n"
                "• SharePoint / OneDrive file activity",
            )
            return
        if res.runners_up and preferred_kind is None:
            others = ", ".join(f"{k} ({n})" for k, n in res.runners_up)
            choice = messagebox.askyesnocancel(
                "Multiple export types",
                f"Best match: {res.kind} ({len(res.records)} rows).\n"
                f"Also matched: {others}.\n\n"
                f"Yes = keep {res.kind}\n"
                f"No = pick another type\n"
                f"Cancel = abort",
            )
            if choice is None:
                return
            if choice is False:
                options = [res.kind] + [k for k, _ in res.runners_up]
                pick = _ask_table_type(root, options)
                if not pick:
                    return
                if pick != res.kind:
                    load(path, preferred_kind=pick)
                    return
        state["result"], state["source"] = res, path
        log("GUI loaded %s as %s (%d rows)", path, res.kind, len(res.records))
        sort_state.update(col=None, rev=False)
        setup_columns()
        refresh()

    def open_file():
        path = filedialog.askopenfilename(
            title="Select CSV export",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if path:
            load(path)

    def on_drop(paths: list[str]):
        csvs = [p for p in paths if p.lower().endswith(".csv")]
        if not csvs:
            messagebox.showinfo("Drop", "Drop a .csv Rapid7 export onto the window.")
            return
        load(csvs[0])

    def export_csv():
        recs = visible_records()
        if not recs:
            messagebox.showinfo("Nothing to export", "The table is empty.")
            return
        default = "table.csv"
        if state["source"]:
            default = os.path.splitext(os.path.basename(state["source"]))[0] + "_table.csv"
        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            initialfile=default,
            filetypes=[("CSV files", "*.csv")],
        )
        if path:
            write_csv(headers(), recs, path)
            status.set(f"Exported {len(recs)} rows to {path}")

    def export_markdown():
        recs = visible_records()
        if not recs:
            messagebox.showinfo("Nothing to export", "The table is empty.")
            return
        default = "table.md"
        if state["source"]:
            default = os.path.splitext(os.path.basename(state["source"]))[0] + "_table.md"
        path = filedialog.asksaveasfilename(
            defaultextension=".md",
            initialfile=default,
            filetypes=[("Markdown", "*.md"), ("All files", "*.*")],
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(to_markdown(headers(), recs))
            status.set(f"Exported {len(recs)} rows to {path}")

    def copy_table():
        recs = visible_records()
        if sys.platform != "win32":
            copy_excel()
            status.set("HTML copy is Windows-only — copied as tab-separated text instead")
            return
        try:
            copy_html_windows(to_html_table(headers(), recs), to_tsv(headers(), recs))
        except OSError as e:
            messagebox.showerror("Clipboard error", str(e))
            return
        status.set(f"Copied {len(recs)} rows as a table (paste into Word / Outlook / Teams)")

    def copy_excel():
        recs = visible_records()
        root.clipboard_clear()
        root.clipboard_append(to_tsv(headers(), recs))
        status.set(f"Copied {len(recs)} rows for Excel")

    def ask_and_save_key(name: str, title: str, prompt: str) -> str:
        key = get_api_key(name)
        if key:
            status.set(
                f"Using {name} key {mask_key(key)} from {os.path.basename(config_path())}"
            )
            return key
        key = simpledialog.askstring(
            title,
            f"{prompt}\n\nExpected file:\n{config_path()}",
            parent=root,
            show="*",
        )
        if not key:
            return ""
        save_api_key(name, key)
        return _clean_key(key)

    def run_abuseipdb():
        if "Source IP" not in headers():
            messagebox.showinfo(
                "AbuseIPDB",
                "AbuseIPDB works on failed-login tables that have a Source IP column.",
            )
            return
        key = ask_and_save_key(
            "abuseipdb",
            "AbuseIPDB API key",
            "Enter your AbuseIPDB API key.\nIt will be saved in config.ini next to the EXE.",
        )
        if not key:
            return
        abuse_btn.state(["disabled"])
        ai_btn.state(["disabled"])
        status.set(f"AbuseIPDB lookup with key {mask_key(key)}...")

        def progress(done, total):
            root.after(0, lambda: status.set(f"AbuseIPDB: {done}/{total} IPs checked..."))

        def worker():
            try:
                errors = enrich_abuseipdb(state["result"], key, progress)
                err = None
            except Exception as e:  # noqa: BLE001
                errors, err = 0, e
            root.after(0, lambda: done(errors, err))

        def done(errors, err):
            if err:
                messagebox.showerror(
                    "AbuseIPDB error",
                    f"Lookup failed:\n{err}\n\nConfig file:\n{config_path()}",
                )
                refresh()
                return
            setup_columns()
            refresh()
            if errors:
                messagebox.showwarning(
                    "AbuseIPDB",
                    f"{errors} IP(s) could not be checked (shown as 'error').",
                )
            else:
                status.set(
                    f"AbuseIPDB enrichment done ({len(state['result'].records)} rows)"
                )

        threading.Thread(target=worker, daemon=True).start()

    def show_summary_window(text: str):
        win = tk.Toplevel(root)
        win.title("AI Summary — one paragraph")
        win.geometry("720x320")
        note = "Identifiers redacted before upload." if groq_redact_enabled() else "Raw table sent to Groq."
        ttk.Label(
            win,
            text=f"Paste-ready SOC note (single paragraph). {note}",
            style="Hint.TLabel",
            padding=(10, 8, 10, 0),
        ).pack(anchor="w")
        txt = tk.Text(win, wrap="word", font=("Segoe UI", 11), padx=6, pady=6)
        txt.pack(fill="both", expand=True, padx=10, pady=8)
        txt.insert("1.0", text)
        txt.focus_set()

        def copy_summary():
            body = txt.get("1.0", "end-1c")
            root.clipboard_clear()
            root.clipboard_append(body)
            status.set("AI summary copied to clipboard")

        btn_row = ttk.Frame(win, padding=(10, 0, 10, 10))
        btn_row.pack(fill="x")
        ttk.Button(btn_row, text="Copy summary", command=copy_summary).pack(side="left")
        ttk.Button(btn_row, text="Close", command=win.destroy).pack(side="right")

    def run_ai_summary():
        if not state["result"].records:
            messagebox.showinfo("Nothing to summarize", "Load a table first.")
            return
        if groq_redact_enabled():
            ok = messagebox.askokcancel(
                "AI Summary",
                "A redacted copy of the visible table will be sent to Groq.\n"
                "Emails, IPs, and DOMAIN\\user are masked.\n\nContinue?",
            )
        else:
            ok = messagebox.askokcancel(
                "AI Summary",
                "WARNING: Redaction is OFF. Raw table rows (including IPs/emails) "
                "will be sent to Groq.\n\nContinue?",
            )
        if not ok:
            return
        key = ask_and_save_key(
            "groq",
            "Groq API key",
            "Enter your Groq API key.\nIt will be saved in config.ini next to the EXE.",
        )
        if not key:
            return
        abuse_btn.state(["disabled"])
        ai_btn.state(["disabled"])
        status.set(f"Groq summary with key {mask_key(key)}...")

        snapshot = ParseResult(
            state["result"].kind,
            list(state["result"].headers),
            list(visible_records()),
            state["result"].duplicates,
        )

        def worker():
            try:
                text = groq_summarize(snapshot, key)
                err = None
            except Exception as e:  # noqa: BLE001
                text, err = "", e
            root.after(0, lambda: done(text, err))

        def done(text, err):
            refresh()
            if err:
                messagebox.showerror(
                    "Groq error",
                    f"Summary failed:\n{err}\n\nConfig file:\n{config_path()}",
                )
                return
            status.set("AI summary ready")
            show_summary_window(text)

        threading.Thread(target=worker, daemon=True).start()

    def open_settings():
        win = tk.Toplevel(root)
        win.title("Settings")
        win.transient(root)
        win.grab_set()
        win.resizable(False, False)
        cfg = load_config()
        pad = {"padx": 10, "pady": 4}

        ttk.Label(win, text=f"Config: {config_path()}", style="Hint.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", **pad
        )

        ttk.Label(win, text="AbuseIPDB key").grid(row=1, column=0, sticky="w", **pad)
        abuse_var = tk.StringVar(value=cfg.get("api_keys", "abuseipdb", fallback="") or "")
        ttk.Entry(win, textvariable=abuse_var, width=42, show="*").grid(row=1, column=1, **pad)

        ttk.Label(win, text="Groq key").grid(row=2, column=0, sticky="w", **pad)
        groq_var = tk.StringVar(value=cfg.get("api_keys", "groq", fallback="") or "")
        ttk.Entry(win, textvariable=groq_var, width=42, show="*").grid(row=2, column=1, **pad)

        ttk.Label(win, text="Groq model").grid(row=3, column=0, sticky="w", **pad)
        model_var = tk.StringVar(
            value=cfg.get("groq", "model", fallback=DEFAULT_GROQ_MODEL) or DEFAULT_GROQ_MODEL
        )
        ttk.Entry(win, textvariable=model_var, width=42).grid(row=3, column=1, **pad)

        redact_var = tk.BooleanVar(value=groq_redact_enabled())
        ttk.Checkbutton(
            win, text="Redact emails / IPs / accounts before Groq", variable=redact_var
        ).grid(row=4, column=0, columnspan=2, sticky="w", **pad)

        ttk.Label(win, text="Display timezone").grid(row=5, column=0, sticky="w", **pad)
        tz_var = tk.StringVar(value=get_display_timezone())
        tz_box = ttk.Combobox(
            win,
            textvariable=tz_var,
            values=["UTC", "Asia/Jerusalem", "Europe/London", "America/New_York"],
            width=40,
        )
        tz_box.grid(row=5, column=1, **pad)

        def save():
            if abuse_var.get().strip():
                save_api_key("abuseipdb", abuse_var.get())
            if groq_var.get().strip():
                save_api_key("groq", groq_var.get())
            set_groq_model(model_var.get())
            set_groq_redact(redact_var.get())
            set_display_timezone(tz_var.get().strip() or "UTC")
            if state["result"].kind:
                apply_display_timezone(state["result"])
                setup_columns()
                refresh()
            status.set("Settings saved")
            win.destroy()

        btns = ttk.Frame(win, padding=10)
        btns.grid(row=6, column=0, columnspan=2, sticky="e")
        ttk.Button(btns, text="Cancel", command=win.destroy).pack(side="right")
        ttk.Button(btns, text="Save", command=save).pack(side="right", padx=(0, 6))

    def on_filter_change(*_):
        aid = filter_after.get("id")
        if aid is not None:
            root.after_cancel(aid)
        filter_after["id"] = root.after(200, refresh)

    def clear_filter():
        filter_var.set("")
        abuse_min_var.set("")

    def open_log():
        path = log_path()
        get_logger()
        try:
            if sys.platform == "win32":
                os.startfile(path)  # type: ignore[attr-defined]
            else:
                subprocess.Popen(["xdg-open", path])
        except OSError as e:
            messagebox.showerror("Log", f"Could not open log:\n{path}\n\n{e}")

    def _toolbar_sep(parent):
        ttk.Separator(parent, orient="vertical").pack(side="left", fill="y", padx=8, pady=2)

    ttk.Button(bar, text="Open CSV…", command=open_file).pack(side="left")
    export_btn = ttk.Button(bar, text="Export CSV…", command=export_csv)
    export_btn.pack(side="left", padx=(4, 0))
    md_btn = ttk.Button(bar, text="Export MD…", command=export_markdown)
    md_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    copy_btn = ttk.Button(bar, text="Copy for Word", command=copy_table)
    copy_btn.pack(side="left")
    copy_excel_btn = ttk.Button(bar, text="Copy for Excel", command=copy_excel)
    copy_excel_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    abuse_btn = ttk.Button(bar, text="AbuseIPDB", command=run_abuseipdb)
    abuse_btn.pack(side="left")
    ai_btn = ttk.Button(bar, text="AI Summary", command=run_ai_summary)
    ai_btn.pack(side="left", padx=(4, 0))
    _toolbar_sep(bar)
    ttk.Label(bar, text="Filter").pack(side="left")
    ttk.Entry(bar, textvariable=filter_var, width=18).pack(side="left", padx=(4, 0))
    ttk.Label(bar, text="Abuse≥").pack(side="left", padx=(8, 0))
    ttk.Entry(bar, textvariable=abuse_min_var, width=4).pack(side="left", padx=(4, 0))
    ttk.Button(bar, text="Clear", command=clear_filter, width=6).pack(side="left", padx=(4, 0))
    ttk.Button(bar, text="Settings", command=open_settings).pack(side="right")
    ttk.Button(bar, text="Open log", command=open_log).pack(side="right", padx=(0, 4))
    filter_var.trace_add("write", on_filter_change)
    abuse_min_var.trace_add("write", on_filter_change)
    for btn in (export_btn, md_btn, copy_btn, copy_excel_btn, abuse_btn, ai_btn):
        btn.state(["disabled"])

    status_bar = ttk.Frame(root, padding=(10, 6, 10, 8))
    status_bar.pack(fill="x")
    ttk.Label(status_bar, textvariable=status, style="Status.TLabel", anchor="w").pack(fill="x")

    root.update_idletasks()
    try:
        _enable_win_file_drop(root, on_drop)
    except Exception as e:  # noqa: BLE001
        log("Drag-drop hook unavailable: %s", e, level=logging.DEBUG)

    if initial_file:
        root.after(100, lambda: load(initial_file))
    root.mainloop()
