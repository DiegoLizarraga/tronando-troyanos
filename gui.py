import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from scanner import Scanner, ScanResult


# ── colour palette ──────────────────────────────────────────────────────────
BG        = "#1a1a2e"
PANEL     = "#16213e"
ACCENT    = "#0f3460"
GREEN     = "#4ecca3"
YELLOW    = "#e2b04a"
RED       = "#e94560"
WHITE     = "#eaeaea"
GRAY      = "#888888"
FONT      = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_BIG  = ("Segoe UI", 14, "bold")


STATUS_COLORS = {
    "clean":      GREEN,
    "suspicious": YELLOW,
    "threat":     RED,
    "error":      GRAY,
}

STATUS_LABELS = {
    "clean":      "Limpio",
    "suspicious": "Sospechoso",
    "threat":     "Amenaza",
    "error":      "Error",
}


class AntivirusGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.scanner = Scanner()
        self._scan_thread: threading.Thread | None = None
        self._totals = {"clean": 0, "suspicious": 0, "threat": 0}
        self._build_ui()

    # ── UI construction ──────────────────────────────────────────────────────

    def _build_ui(self):
        self.root.title("Tronando virus")
        self.root.configure(bg=BG)
        self.root.geometry("900x640")
        self.root.resizable(True, True)

        self._header()
        self._toolbar()
        self._results_table()
        self._status_bar()

    def _header(self):
        frame = tk.Frame(self.root, bg=ACCENT, pady=12)
        frame.pack(fill="x")
        tk.Label(frame, text="Tronando virus", font=FONT_BIG,
                 bg=ACCENT, fg=GREEN).pack()
        tk.Label(frame, text="Detección por firmas + heurística",
                 font=FONT, bg=ACCENT, fg=WHITE).pack()

    def _toolbar(self):
        bar = tk.Frame(self.root, bg=PANEL, pady=8)
        bar.pack(fill="x", padx=10, pady=(8, 0))

        btn_style = {"font": FONT_BOLD, "bg": ACCENT, "fg": WHITE,
                     "relief": "flat", "cursor": "hand2",
                     "padx": 14, "pady": 6}

        self.btn_file = tk.Button(bar, text="Escanear archivo",
                                  command=self._scan_file, **btn_style)
        self.btn_file.pack(side="left", padx=4)

        self.btn_dir = tk.Button(bar, text="Escanear carpeta",
                                 command=self._scan_dir, **btn_style)
        self.btn_dir.pack(side="left", padx=4)

        self.btn_stop = tk.Button(bar, text="Detener",
                                  command=self._stop_scan,
                                  state="disabled",
                                  font=FONT_BOLD, bg="#5a1a1a",
                                  fg=WHITE, relief="flat",
                                  cursor="hand2", padx=14, pady=6)
        self.btn_stop.pack(side="left", padx=4)

        self.btn_clear = tk.Button(bar, text="Limpiar resultados",
                                   command=self._clear_results, **btn_style)
        self.btn_clear.pack(side="left", padx=4)

        # counters on the right
        counter_frame = tk.Frame(bar, bg=PANEL)
        counter_frame.pack(side="right", padx=8)

        self.lbl_clean = self._counter_label(counter_frame, "Limpios", GREEN)
        self.lbl_susp  = self._counter_label(counter_frame, "Sospechosos", YELLOW)
        self.lbl_threat = self._counter_label(counter_frame, "Amenazas", RED)

    def _counter_label(self, parent, text, color):
        f = tk.Frame(parent, bg=PANEL)
        f.pack(side="left", padx=6)
        val = tk.Label(f, text="0", font=("Segoe UI", 16, "bold"),
                       bg=PANEL, fg=color)
        val.pack()
        tk.Label(f, text=text, font=("Segoe UI", 8),
                 bg=PANEL, fg=GRAY).pack()
        return val

    def _results_table(self):
        frame = tk.Frame(self.root, bg=BG)
        frame.pack(fill="both", expand=True, padx=10, pady=8)

        columns = ("estado", "archivo", "razones")
        self.tree = ttk.Treeview(frame, columns=columns,
                                 show="headings", selectmode="browse")

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview",
                         background=PANEL, foreground=WHITE,
                         fieldbackground=PANEL, rowheight=24,
                         font=FONT)
        style.configure("Treeview.Heading",
                         background=ACCENT, foreground=WHITE,
                         font=FONT_BOLD, relief="flat")
        style.map("Treeview",
                  background=[("selected", ACCENT)],
                  foreground=[("selected", WHITE)])

        self.tree.heading("estado",  text="Estado")
        self.tree.heading("archivo", text="Archivo")
        self.tree.heading("razones", text="Razones detectadas")

        self.tree.column("estado",  width=110, anchor="center", stretch=False)
        self.tree.column("archivo", width=320, anchor="w")
        self.tree.column("razones", width=420, anchor="w")

        # tag colours
        for status, color in STATUS_COLORS.items():
            self.tree.tag_configure(status, foreground=color)

        scroll_y = ttk.Scrollbar(frame, orient="vertical",
                                  command=self.tree.yview)
        scroll_x = ttk.Scrollbar(frame, orient="horizontal",
                                  command=self.tree.xview)
        self.tree.configure(yscrollcommand=scroll_y.set,
                            xscrollcommand=scroll_x.set)

        scroll_y.pack(side="right", fill="y")
        scroll_x.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)

        self.tree.bind("<Double-1>", self._on_double_click)

    def _status_bar(self):
        bar = tk.Frame(self.root, bg=ACCENT, pady=4)
        bar.pack(fill="x", side="bottom")

        self.progress = ttk.Progressbar(bar, mode="determinate",
                                         length=200)
        self.progress.pack(side="left", padx=8)

        self.lbl_status = tk.Label(bar, text="Listo",
                                    font=FONT, bg=ACCENT, fg=WHITE)
        self.lbl_status.pack(side="left")

    # ── actions ──────────────────────────────────────────────────────────────

    def _scan_file(self):
        path = filedialog.askopenfilename(title="Seleccionar archivo")
        if not path:
            return
        self._set_scanning(True)
        self._scan_thread = threading.Thread(
            target=self._run_file_scan, args=(path,), daemon=True)
        self._scan_thread.start()

    def _run_file_scan(self, path: str):
        self._set_status(f"Escaneando: {Path(path).name}")
        result = self.scanner.scan_file(path)
        self.root.after(0, self._add_result, result)
        self.root.after(0, self._set_scanning, False)
        self.root.after(0, self._set_status, "Escaneo completado")

    def _scan_dir(self):
        directory = filedialog.askdirectory(title="Seleccionar carpeta")
        if not directory:
            return
        self._set_scanning(True)
        self._scan_thread = threading.Thread(
            target=self._run_dir_scan, args=(directory,), daemon=True)
        self._scan_thread.start()

    def _run_dir_scan(self, directory: str):
        total_files = sum(1 for p in Path(directory).rglob("*") if p.is_file())
        self.root.after(0, self.progress.configure, {"maximum": max(total_files, 1)})

        def on_result(r: ScanResult):
            self.root.after(0, self._add_result, r)

        def on_progress(done: int, total: int):
            self.root.after(0, self._update_progress, done, total)

        self.scanner.scan_directory(directory,
                                    callback=on_result,
                                    progress=on_progress)
        self.root.after(0, self._set_scanning, False)
        self.root.after(0, self._set_status,
                        f"Escaneo completado — {total_files} archivos")

    def _stop_scan(self):
        self.scanner.stop()
        self._set_status("Deteniendo escaneo...")

    def _clear_results(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        self._totals = {"clean": 0, "suspicious": 0, "threat": 0}
        self._update_counters()
        self.progress["value"] = 0
        self._set_status("Resultados borrados")

    # ── helpers ──────────────────────────────────────────────────────────────

    def _add_result(self, result: ScanResult):
        label   = STATUS_LABELS.get(result.status, result.status.upper())
        reasons = " | ".join(result.reasons) if result.reasons else "—"
        fname   = Path(result.path).name
        self.tree.insert("", "end",
                         values=(label, fname, reasons),
                         tags=(result.status,))
        # scroll to last
        children = self.tree.get_children()
        if children:
            self.tree.see(children[-1])

        if result.status in self._totals:
            self._totals[result.status] += 1
            self._update_counters()

    def _update_counters(self):
        self.lbl_clean.config(text=str(self._totals["clean"]))
        self.lbl_susp.config(text=str(self._totals["suspicious"]))
        self.lbl_threat.config(text=str(self._totals["threat"]))

    def _update_progress(self, done: int, total: int):
        self.progress["maximum"] = total
        self.progress["value"]   = done
        self._set_status(f"Escaneando… {done}/{total}")

    def _set_status(self, msg: str):
        self.lbl_status.config(text=msg)

    def _set_scanning(self, scanning: bool):
        state = "disabled" if scanning else "normal"
        stop_state = "normal" if scanning else "disabled"
        self.btn_file.config(state=state)
        self.btn_dir.config(state=state)
        self.btn_clear.config(state=state)
        self.btn_stop.config(state=stop_state)
        if not scanning:
            self.progress["value"] = 0

    def _on_double_click(self, _event):
        sel = self.tree.selection()
        if not sel:
            return
        item = self.tree.item(sel[0])
        vals = item["values"]
        if vals:
            detail = f"Estado: {vals[0]}\nArchivo: {vals[1]}\n\nRazones:\n{vals[2]}"
            messagebox.showinfo("Detalle del archivo", detail)
