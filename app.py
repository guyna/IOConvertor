#!/usr/bin/env python3
"""TITAN IOC Converter — generic edition (choose CS / S1 / R7 outputs)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox

from converter import (
    S1_SCOPE_PATH,
    SUPPORTED_SUFFIXES,
    allocate_stamp,
    collect_titan_paths,
    convert_files,
    write_outputs,
)

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD

    HAS_DND = True
except ImportError:  # optional — app still works with Add files / Add folder
    DND_FILES = None  # type: ignore[assignment]
    TkinterDnD = None  # type: ignore[assignment]
    HAS_DND = False

_TkBase = TkinterDnD.Tk if HAS_DND else tk.Tk

# Neutral slate / indigo palette
BG = "#0f1115"
BG_2 = "#15181e"
CARD = "#1b1f27"
CARD_LINE = "#2a303b"
ACCENT = "#7c8cff"
ACCENT_HOVER = "#9aa6ff"
ACCENT_SOFT = "#262c45"
WHITE = "#eef0f4"
MUTED = "#8b93a3"
DIM = "#4a5160"
CS_RED = "#ef4b5f"
S1_GREEN = "#3ad07a"
R7_ORANGE = "#f7b13d"

APP_TITLE = "TITAN IOC Converter"
SETTINGS_NAME = "ioc_converter_settings.json"

VENDORS = [
    # key, short, full name, color
    ("cs", "CS", "CrowdStrike", CS_RED),
    ("s1", "S1", "SentinelOne", S1_GREEN),
    ("r7", "R7", "Rapid7 InsightIDR", R7_ORANGE),
]


def app_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def settings_path() -> Path:
    return app_dir() / SETTINGS_NAME


def open_in_file_manager(path: Path) -> None:
    path = path.resolve()
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
    if sys.platform.startswith("win"):
        os.startfile(str(path))  # type: ignore[attr-defined]
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


class VendorToggle(tk.Frame):
    """Clickable card that turns a vendor output on/off."""

    def __init__(self, master, short: str, name: str, color: str, var: tk.BooleanVar, on_change) -> None:
        super().__init__(master, bg=CARD_LINE, padx=1, pady=1, cursor="hand2")
        self.color = color
        self.var = var
        self.on_change = on_change
        self.inner = tk.Frame(self, bg=CARD, padx=14, pady=10)
        self.inner.pack(fill="both", expand=True)
        self.box = tk.Label(self.inner, text="", width=2, font=("Segoe UI", 10, "bold"))
        self.box.pack(side="left", padx=(0, 10))
        text = tk.Frame(self.inner, bg=CARD)
        text.pack(side="left", fill="x")
        self.short = tk.Label(text, text=short, font=("Segoe UI", 13, "bold"), bg=CARD, anchor="w")
        self.short.pack(anchor="w")
        self.name = tk.Label(text, text=name, font=("Segoe UI", 9), bg=CARD, anchor="w")
        self.name.pack(anchor="w")
        self._text = text
        for w in (self, self.inner, self.box, text, self.short, self.name):
            w.bind("<Button-1>", self._toggle)
        var.trace_add("write", lambda *_: self.render())
        self.render()

    def _toggle(self, _event=None) -> None:
        self.var.set(not self.var.get())
        self.on_change()

    def render(self) -> None:
        on = self.var.get()
        self.configure(bg=self.color if on else CARD_LINE)
        self.box.configure(
            text="✓" if on else "",
            bg=self.color if on else BG_2,
            fg=BG,
        )
        self.short.configure(fg=self.color if on else DIM)
        self.name.configure(fg=WHITE if on else DIM)


class App(_TkBase):
    def __init__(self) -> None:
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("920x780")
        self.minsize(820, 680)
        self.configure(bg=BG)
        self.files: list[Path] = []
        self._busy = False
        self._last_input_dir = str(Path.home())
        self.selected = {key: tk.BooleanVar(value=True) for key, *_ in VENDORS}
        self.scope_var = tk.StringVar(value=S1_SCOPE_PATH)
        self.out_dir_var = tk.StringVar(value=str(app_dir()))
        self._load_settings()
        self._build()
        self._on_selection_change()
        self._enable_drag_drop()
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---------- settings ----------
    def _load_settings(self) -> None:
        path = settings_path()
        if not path.is_file():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        vendors = data.get("vendors") or {}
        for key, *_ in VENDORS:
            if key in vendors:
                self.selected[key].set(bool(vendors[key]))
        scope = (data.get("s1_scope_path") or "").strip()
        if scope:
            self.scope_var.set(scope)
        out = (data.get("output_dir") or "").strip()
        if out:
            self.out_dir_var.set(out)
        last_in = (data.get("last_input_dir") or "").strip()
        if last_in:
            self._last_input_dir = last_in

    def _save_settings(self) -> None:
        data = {
            "vendors": {key: self.selected[key].get() for key, *_ in VENDORS},
            "s1_scope_path": self.scope_var.get().strip() or S1_SCOPE_PATH,
            "output_dir": self.out_dir_var.get().strip() or str(app_dir()),
            "last_input_dir": self._last_input_dir,
        }
        try:
            settings_path().write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError as exc:
            self._log(f"Could not save settings: {exc}")

    def _on_close(self) -> None:
        self._save_settings()
        self.destroy()

    # ---------- layout ----------
    def _build(self) -> None:
        header = tk.Frame(self, bg=BG)
        header.pack(fill="x", padx=22, pady=(18, 4))
        tk.Label(header, text="TITAN IOC Converter", bg=BG, fg=WHITE, font=("Segoe UI", 17, "bold")).pack(anchor="w")
        tk.Label(
            header, text="Turn TITAN exports into EDR / SIEM import files",
            bg=BG, fg=MUTED, font=("Segoe UI", 10),
        ).pack(anchor="w")
        tk.Frame(self, bg=CARD_LINE, height=1).pack(fill="x", padx=22, pady=(10, 0))

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=22, pady=14)

        # Step 1 — output formats
        self._section(body, "1", "Output formats")
        vendors = tk.Frame(body, bg=BG)
        vendors.pack(fill="x", pady=(0, 6))
        for i, (key, short, name, color) in enumerate(VENDORS):
            vendors.columnconfigure(i, weight=1, uniform="v")
            VendorToggle(vendors, short, name, color, self.selected[key], self._on_selection_change).grid(
                row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0)
            )

        self.scope_row = tk.Frame(body, bg=BG)
        tk.Label(self.scope_row, text="S1 Scope Path", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 10))
        scope_wrap = tk.Frame(self.scope_row, bg=CARD_LINE, padx=1, pady=1)
        scope_wrap.pack(side="left", fill="x", expand=True)
        tk.Entry(
            scope_wrap, textvariable=self.scope_var, bg=CARD, fg=WHITE, insertbackground=ACCENT,
            relief="flat", font=("Segoe UI", 10), highlightthickness=0,
        ).pack(fill="x", ipady=5, padx=6)
        self._scope_anchor = tk.Frame(body, bg=BG, height=0)
        self._scope_anchor.pack(fill="x")

        # Step 2 — input files (buttons + drag-and-drop onto the list)
        self._section(body, "2", "TITAN files", top=12)
        actions = tk.Frame(body, bg=BG)
        actions.pack(fill="x", pady=(0, 8))
        self._btn(actions, "Add files", self.add_files).pack(side="left", padx=(0, 8))
        self._btn(actions, "Add folder", self.add_folder).pack(side="left", padx=(0, 8))
        self._btn(actions, "Remove", self.remove_selected).pack(side="left", padx=(0, 8))
        self._btn(actions, "Clear", self.clear_list).pack(side="left")
        self.status = tk.Label(actions, text="", bg=BG, fg=MUTED, font=("Segoe UI", 9))
        self.status.pack(side="right")

        self.list_wrap = tk.Frame(body, bg=CARD_LINE, padx=1, pady=1)
        self.list_wrap.pack(fill="both", expand=True)
        inner = tk.Frame(self.list_wrap, bg=CARD)
        inner.pack(fill="both", expand=True)
        self.listbox = tk.Listbox(
            inner, bg=CARD, fg=WHITE, selectbackground=ACCENT_SOFT, selectforeground=WHITE,
            activestyle="none", highlightthickness=0, bd=0, font=("Segoe UI", 10), relief="flat",
            selectmode="extended",
        )
        sb = tk.Scrollbar(inner, command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=sb.set)
        self.listbox.pack(side="left", fill="both", expand=True, padx=8, pady=8)
        sb.pack(side="right", fill="y")
        self._list_inner = inner

        # Step 3 — output folder + generate
        self._section(body, "3", "Output", top=12)
        out_row = tk.Frame(body, bg=BG)
        out_row.pack(fill="x", pady=(0, 8))
        tk.Label(out_row, text="Folder", bg=BG, fg=MUTED, font=("Segoe UI", 9)).pack(side="left", padx=(0, 10))
        out_wrap = tk.Frame(out_row, bg=CARD_LINE, padx=1, pady=1)
        out_wrap.pack(side="left", fill="x", expand=True, padx=(0, 8))
        tk.Entry(
            out_wrap, textvariable=self.out_dir_var, bg=CARD, fg=WHITE, insertbackground=ACCENT,
            relief="flat", font=("Segoe UI", 10), highlightthickness=0,
        ).pack(fill="x", ipady=5, padx=6)
        self._btn(out_row, "Browse…", self.choose_out_dir).pack(side="left", padx=(0, 8))
        self._btn(out_row, "Open", self.open_out_dir).pack(side="left")

        self.gen_btn = tk.Button(
            body, text="Generate", command=self.generate,
            bg=ACCENT, fg=BG, activebackground=ACCENT_HOVER, activeforeground=BG,
            disabledforeground=DIM, font=("Segoe UI", 12, "bold"), relief="flat", cursor="hand2", pady=10,
        )
        self.gen_btn.pack(fill="x", pady=(4, 0))

        log_wrap = tk.Frame(body, bg=CARD_LINE, padx=1, pady=1)
        log_wrap.pack(fill="x", pady=(12, 0))
        self.log = tk.Text(
            log_wrap, height=8, bg=BG_2, fg="#c3c9d4", insertbackground=ACCENT,
            relief="flat", font=("Consolas", 9), wrap="word", highlightthickness=0, padx=10, pady=8,
        )
        self.log.pack(fill="x")
        self._log(f"Output folder: {self.out_dir_var.get()}")
        if HAS_DND:
            self._log("Drop TITAN CSV / XLSX / XLSB files (or folders) onto the list, or use Add files / Add folder.")
        else:
            self._log("Pick the output formats, add TITAN CSV / XLSX / XLSB files, then Generate.")
            self._log("(Install tkinterdnd2 to enable drag-and-drop.)")
        self._refresh()

    def _section(self, parent, num: str, title: str, top: int = 0) -> None:
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=(top, 8))
        tk.Label(row, text=num, bg=ACCENT_SOFT, fg=ACCENT, font=("Segoe UI", 9, "bold"), width=2).pack(side="left")
        tk.Label(row, text=title, bg=BG, fg=WHITE, font=("Segoe UI", 11, "bold")).pack(side="left", padx=(8, 0))

    def _btn(self, parent, text, cmd) -> tk.Button:
        return tk.Button(
            parent, text=text, command=cmd, bg=CARD, fg=WHITE,
            activebackground=ACCENT_SOFT, activeforeground=WHITE,
            font=("Segoe UI", 9), relief="flat", cursor="hand2", padx=14, pady=6,
        )

    # ---------- state ----------
    def _targets(self) -> list[str]:
        return [key for key, *_ in VENDORS if self.selected[key].get()]

    def _gen_label(self) -> str:
        shorts = [short for key, short, *_ in VENDORS if self.selected[key].get()]
        return "Generate  " + "  +  ".join(shorts) if shorts else "Select at least one format"

    def _on_selection_change(self) -> None:
        if self.selected["s1"].get():
            self.scope_row.pack(fill="x", pady=(4, 0), before=self._scope_anchor)
        else:
            self.scope_row.pack_forget()
        if not self._busy:
            self.gen_btn.configure(
                text=self._gen_label(),
                state="normal" if self._targets() else "disabled",
                bg=ACCENT if self._targets() else CARD,
            )

    def _log(self, msg: str) -> None:
        self.log.insert("end", msg + "\n")
        self.log.see("end")

    def _refresh(self) -> None:
        self.listbox.delete(0, "end")
        for p in self.files:
            self.listbox.insert("end", f"  {p.name}")
        n = len(self.files)
        if n:
            self.status.configure(text=f"{n} file{'s' if n != 1 else ''} selected")
        elif HAS_DND:
            self.status.configure(text="Drop files here, or Add files / folder")
        else:
            self.status.configure(text="No files yet")

    def _resolved_out_dir(self) -> Path:
        raw = self.out_dir_var.get().strip() or str(app_dir())
        return Path(raw).expanduser().resolve()

    # ---------- drag and drop ----------
    def _enable_drag_drop(self) -> None:
        if not HAS_DND:
            return
        for widget in (self, self.list_wrap, self._list_inner, self.listbox):
            widget.drop_target_register(DND_FILES)
            widget.dnd_bind("<<Drop>>", self._on_drop)

    def _parse_drop_paths(self, data: str) -> list[Path]:
        """Parse Tcl-style drop payloads, including paths with spaces."""
        if not data:
            return []
        try:
            items = self.tk.splitlist(data)
        except tk.TclError:
            items = data.split()
        return [Path(item) for item in items if item]

    def _on_drop(self, event) -> str:
        dropped = self._parse_drop_paths(getattr(event, "data", "") or "")
        titan = collect_titan_paths(dropped)
        if not titan:
            self._log("Drop ignored — no CSV / XLSX / XLSB files found.")
            return event.action if hasattr(event, "action") else "copy"
        if titan[0].parent.is_dir():
            self._last_input_dir = str(titan[0].parent)
        self._add(titan)
        return event.action if hasattr(event, "action") else "copy"

    # ---------- file list ----------
    def add_files(self) -> None:
        paths = filedialog.askopenfilenames(
            title="Select TITAN files",
            initialdir=self._last_input_dir,
            filetypes=[
                ("TITAN exports", "*.csv *.xlsx *.xlsb"),
                ("CSV", "*.csv"),
                ("Excel", "*.xlsx *.xlsb"),
                ("All files", "*.*"),
            ],
        )
        if paths:
            self._last_input_dir = str(Path(paths[0]).parent)
        self._add([Path(p) for p in paths])

    def add_folder(self) -> None:
        folder = filedialog.askdirectory(title="Select folder with TITAN files", initialdir=self._last_input_dir)
        if not folder:
            return
        root = Path(folder)
        self._last_input_dir = str(root)
        found = collect_titan_paths([root])
        if not found:
            messagebox.showinfo(APP_TITLE, "No CSV / XLSX / XLSB files in that folder.")
            return
        self._add(found)

    def _add(self, paths: list[Path]) -> None:
        existing = {p.resolve() for p in self.files}
        added = 0
        for p in paths:
            rp = p.resolve()
            if rp.suffix.lower() not in SUPPORTED_SUFFIXES or rp in existing:
                continue
            self.files.append(rp)
            existing.add(rp)
            added += 1
        self._refresh()
        if added:
            self._log(f"Added {added} file(s).")

    def remove_selected(self) -> None:
        for i in reversed(list(self.listbox.curselection())):
            del self.files[i]
        self._refresh()

    def clear_list(self) -> None:
        self.files.clear()
        self._refresh()

    def choose_out_dir(self) -> None:
        folder = filedialog.askdirectory(
            title="Select output folder",
            initialdir=self.out_dir_var.get() or str(app_dir()),
        )
        if not folder:
            return
        self.out_dir_var.set(folder)
        self._log(f"Output folder: {folder}")
        self._save_settings()

    def open_out_dir(self) -> None:
        try:
            open_in_file_manager(self._resolved_out_dir())
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Could not open folder:\n{exc}")

    # ---------- conversion ----------
    def generate(self) -> None:
        if self._busy:
            return
        targets = self._targets()
        if not targets:
            messagebox.showwarning(APP_TITLE, "Select at least one output format.")
            return
        if not self.files:
            messagebox.showwarning(APP_TITLE, "Add at least one TITAN file.")
            return
        try:
            out_dir = self._resolved_out_dir()
            out_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            messagebox.showerror(APP_TITLE, f"Cannot use output folder:\n{exc}")
            return
        self._busy = True
        self.gen_btn.configure(state="disabled", text="Generating…")
        self._log("Converting...")
        scope = self.scope_var.get()
        self._save_settings()
        threading.Thread(
            target=self._run_convert, args=(targets, scope, out_dir), daemon=True
        ).start()

    def _run_convert(self, targets: list[str], scope: str, out_dir: Path) -> None:
        try:
            result = convert_files(list(self.files))
            stamp, bumped = allocate_stamp(out_dir, targets)
            out = write_outputs(
                result,
                out_dir,
                stamp=stamp,
                targets=targets,
                s1_scope_path=scope,
                avoid_overwrite=False,  # stamp already unique
            )
            lines = ["Done.", f"  Files read: {result.files_ok}"]
            if bumped:
                lines.append(f"  Stamp adjusted to avoid overwrite: {stamp}")
            if "cs" in out:
                lines.append(f"  CS rows: {len(result.cs)}")
            if "s1" in out:
                n = len(result.s1_sha256) + len(result.s1_sha1)
                parts = len(out["s1"])
                part_note = f", {parts} files" if parts > 1 else ""
                lines.append(
                    f"  S1 hashes: {len(result.s1_sha256)} SHA256 + {len(result.s1_sha1)} SHA1 "
                    f"({n * 3} rows{part_note})"
                )
            if "r7" in out:
                lines.append(f"  R7 values: {len(result.r7)}")
            lines.append(f"  Skipped rows: {result.skipped}")
            for reason_line in result.skip_summary():
                lines.append(f"    · {reason_line}")
            lines.append(f"  Output folder: {out_dir}")
            for key, paths in out.items():
                for path in paths:
                    lines.append(f"  {key.upper()} : {path.name}")
            summary = "\n".join(lines)
            if result.files_fail:
                summary += "\n  Failed:\n    " + "\n    ".join(result.files_fail)

            def done() -> None:
                self._log(summary)
                self._busy = False
                self._on_selection_change()
                messagebox.showinfo(APP_TITLE, summary)

            self.after(0, done)
        except Exception as exc:
            def fail() -> None:
                self._busy = False
                self._on_selection_change()
                self._log(f"ERROR: {exc}")
                messagebox.showerror(APP_TITLE, str(exc))
            self.after(0, fail)


def main() -> None:
    app = App()
    app.mainloop()


if __name__ == "__main__":
    main()
