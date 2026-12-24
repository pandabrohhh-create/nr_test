"""图表快览面板：支持多模块图表切换与 DU 全终端分类（掉线/非掉线）按需即时绘图。"""
import queue, threading, tkinter as tk
from pathlib import Path
from tkinter import ttk
from report.html_exporter import SOURCES
from .standalone_tools import Preview


class ChartPanel(tk.Frame):
    def __init__(self, parent, on_open, font="Microsoft YaHei UI",
                 bg="#f4f6f9", white="#ffffff", ink="#172d49", blue="#2563eb", muted="#526580"):
        super().__init__(parent, bg=white)
        self._on_open, self.entries, self.current_path, self.output_dir = on_open, [], None, None
        self._du_meta, self._du_idx, self._render_gen, self._poll_id = None, 0, 0, None
        self._active_cands: list[dict] = []
        self._group_key, self._group_labels = "all", {}
        self._queue: queue.Queue = queue.Queue()
        left = tk.Frame(self, bg=white); left.pack(side="left", fill="y", padx=(0, 14))
        self.large = ttk.Button(left, text="外部看大图", command=self.open_chart, state="disabled")
        self.large.pack(side="bottom", fill="x", pady=5)
        self.listing = tk.Listbox(left, width=30, height=3, relief="flat", bg=bg, fg=ink,
                                  exportselection=False, selectbackground=blue, activestyle="none")
        self.listing.pack(fill="y", expand=True)
        right = tk.Frame(self, bg=white); right.pack(side="left", fill="both", expand=True)
        self.du_bar = tk.Frame(right, bg=white)
        self.du_bar.columnconfigure(2, weight=1)
        self.group_var = tk.StringVar()
        self.group_combo = ttk.Combobox(self.du_bar, textvariable=self.group_var, state="readonly", width=13)
        self.group_combo.grid(row=0, column=0, padx=(0, 6), sticky="w")
        tk.Label(self.du_bar, text="终端：", bg=white, fg=ink, font=(font, -13, "bold")).grid(row=0, column=1, sticky="w")
        self.rnti_var = tk.StringVar()
        self.combo = ttk.Combobox(self.du_bar, textvariable=self.rnti_var, width=18)
        self.combo.grid(row=0, column=2, padx=(4, 6), sticky="ew")
        self.prev_btn = ttk.Button(self.du_bar, text="◀ 上一个", command=lambda: self.step(-1), style="Small.TButton", width=0)
        self.next_btn = ttk.Button(self.du_bar, text="下一个 ▶", command=lambda: self.step(1), style="Small.TButton", width=0)
        self.prev_btn.grid(row=0, column=3, padx=2); self.next_btn.grid(row=0, column=4, padx=2)
        self.count_label = tk.Label(self.du_bar, text="", bg=white, fg=muted, font=(font, -12), anchor="w")
        self.count_label.grid(row=1, column=0, columnspan=5, sticky="w", pady=(3, 0))
        self.canvas = Preview(right); self.canvas.pack(fill="both", expand=True)
        self.listing.bind("<<ListboxSelect>>", self.on_list_select)
        self.group_combo.bind("<<ComboboxSelected>>", self.on_select_group)
        for ev, fn in (("<<ComboboxSelected>>", self.on_select_label), ("<KeyRelease>", self.on_filter_text),
                       ("<Return>", self.on_enter_filter)):
            self.combo.bind(ev, fn)
        self.bind("<Destroy>", lambda e: self._stop_poll(True) if e.widget is self else None)
        self.canvas.bind("<Double-Button-1>", self.open_chart); self.listing.bind("<Double-Button-1>", self.open_chart)

    def _stop_poll(self, bump=False):
        if bump: self._render_gen += 1
        if self._poll_id is not None:
            try: self.after_cancel(self._poll_id)
            except tk.TclError: pass
            self._poll_id = None

    def _hide_du(self):
        self._du_meta, self._active_cands, self._group_key, self._group_labels = None, [], "all", {}
        if self.du_bar.winfo_manager(): self.du_bar.pack_forget()

    def clear(self):
        self._stop_poll(True)
        self.entries, self.current_path, self.output_dir = [], None, None
        self.listing.delete(0, "end"); self._hide_du()
        self.large.state(["disabled"]); self.canvas.show(None)

    def load(self, modules, output_dir=None):
        self.clear()
        self.output_dir = Path(output_dir) if output_dir else None
        for m in modules:
            sm = getattr(m, "summary_metrics", None) or {}
            cands, sfile = sm.get("plot_candidates") or [], sm.get("series_file")
            for idx, path in enumerate(m.chart_paths):
                du_meta = (dict(candidates=cands, series_file=sfile, default_path=path,
                                default_key=sm.get("default_key") or cands[0]["key"])
                           if m.source.value == "DU_DEBUG" and idx == 0 and len(cands) > 1 and sfile else None)
                title = SOURCES[m.source.value] + ("  " + sm.get("tdd_pattern", "") if sm.get("tdd_pattern") else "")
                self.entries.append(dict(path=path, title=title, du_meta=du_meta))
                self.listing.insert("end", title)
        self.large.state(["!disabled" if self.entries else "disabled"])
        if self.entries:
            self.listing.selection_set(0); self.on_list_select()

    def on_list_select(self, event=None):
        sel = self.listing.curselection(); self._stop_poll(True)
        if not sel:
            self._hide_du(); self.current_path = None
            return self.canvas.show(None)
        entry = self.entries[sel[0]]; meta = entry["du_meta"]
        if not meta:
            self._hide_du(); self.current_path = entry["path"]
            self.large.state(["!disabled" if self.current_path else "disabled"])
            return self.canvas.show(self.current_path)
        self._du_meta = meta
        all_cands = meta["candidates"]
        n_drop = sum(1 for c in all_cands if c.get("group") == "dropped")
        n_norm = len(all_cands) - n_drop
        self._group_labels = {"all": f"全部 ({len(all_cands)})", "dropped": f"掉线终端 ({n_drop})",
                              "normal": f"非掉线终端 ({n_norm})"}
        self.group_combo.configure(values=[self._group_labels[k] for k in ("all", "dropped", "normal")])
        if not self.du_bar.winfo_manager(): self.du_bar.pack(before=self.canvas, fill="x", pady=(0, 6))
        self.select_group("all", use_default=True)

    def on_select_group(self, event=None):
        if not self._du_meta: return
        chosen = self.group_var.get()
        key = next((k for k, lb in self._group_labels.items() if lb == chosen), "all")
        self.select_group(key, use_default=False)

    def select_group(self, group_key: str, use_default: bool = False):
        if not self._du_meta: return
        self._group_key = group_key if group_key in ("all", "dropped", "normal") else "all"
        self.group_var.set(self._group_labels.get(self._group_key, ""))
        all_cands = self._du_meta["candidates"]
        if self._group_key == "dropped":
            self._active_cands = [c for c in all_cands if c.get("group") == "dropped"]
        elif self._group_key == "normal":
            self._active_cands = [c for c in all_cands if c.get("group") != "dropped"]
        else:
            self._active_cands = list(all_cands)
        self.combo.configure(values=[c["label"] for c in self._active_cands])
        if not self._active_cands:
            self._stop_poll(True); self.rnti_var.set("")
            self.prev_btn.state(["disabled"]); self.next_btn.state(["disabled"])
            self.large.state(["disabled"]); self.current_path = None
            self.count_label.config(text="0 / 0（无终端）")
            return self.canvas.show(None)
        idx = (next((i for i, c in enumerate(self._active_cands) if c["key"] == self._du_meta["default_key"]), 0)
               if use_default else 0)
        self.select_index(idx)

    def on_filter_text(self, event=None):
        if not self._du_meta or (event and event.keysym in ("Up", "Down", "Return", "Escape", "Tab")): return
        kw = self.rnti_var.get().strip().lower()
        labels = [c["label"] for c in self._active_cands]
        self.combo.configure(values=([lb for lb in labels if kw in lb.lower()] or labels) if kw else labels)

    def _pick(self, pred):
        if not self._du_meta or not self._active_cands: return
        for i, c in enumerate(self._active_cands):
            if pred(c):
                self.combo.configure(values=[x["label"] for x in self._active_cands])
                return self.select_index(i)

    def on_enter_filter(self, event=None):
        kw = self.rnti_var.get().strip().lower()
        if kw: self._pick(lambda c: kw == c["label"].lower() or kw in str(c["rnti"]) or kw in c["label"].lower())

    def on_select_label(self, event=None):
        chosen = self.rnti_var.get()
        self._pick(lambda c: c["label"] == chosen)

    def step(self, delta: int):
        if self._du_meta and 0 <= self._du_idx + delta < len(self._active_cands):
            self.select_index(self._du_idx + delta)

    def _show_du(self, path: str, total: int):
        self.count_label.config(text=f"{self._du_idx + 1} / {total}")
        self.current_path = path; self.large.state(["!disabled"]); self.canvas.show(path)

    def select_index(self, idx: int):
        if not self._du_meta or not self._active_cands: return
        cands, total = self._active_cands, len(self._active_cands)
        self._du_idx = max(0, min(idx, total - 1)); cand = cands[self._du_idx]
        self.rnti_var.set(cand["label"])
        self.prev_btn.state(["disabled" if self._du_idx == 0 else "!disabled"])
        self.next_btn.state(["disabled" if self._du_idx >= total - 1 else "!disabled"])
        self._stop_poll(True); gen = self._render_gen
        if cand["key"] == self._du_meta["default_key"] and Path(self._du_meta["default_path"]).is_file():
            return self._show_du(self._du_meta["default_path"], total)
        fname = (f"du_rnti_{cand['rnti']}_online.png" if cand.get("kind") == "online"
                 else f"du_rnti_{cand['rnti']}_seq{cand['release_seq']}.png")
        target = (self.output_dir or Path(self._du_meta["series_file"]).parent) / "du_charts" / fname
        if target.is_file() and target.stat().st_size > 0: return self._show_du(str(target), total)
        self.current_path = None; self.large.state(["disabled"]); self.canvas.show(None)
        self.count_label.config(text=f"{self._du_idx + 1} / {total} · 绘图中…")
        sfile, key = self._du_meta["series_file"], cand["key"]
        def worker():
            try:
                from analyzers.du_drop_analyzer import render_du_release_chart
                self._queue.put((gen, str(render_du_release_chart(sfile, key, target)), None))
            except Exception as exc:
                self._queue.put((gen, None, str(exc)))
        threading.Thread(target=worker, daemon=True).start()
        self._poll_id = self.after(30, self._poll_render)

    def _poll_render(self):
        self._poll_id = None; matched = None
        while not self._queue.empty():
            item = self._queue.get_nowait()
            if item[0] == self._render_gen: matched = item
        if not self._du_meta: return
        if matched is None:
            self._poll_id = self.after(30, self._poll_render); return
        _, path, err = matched
        if err or not path:
            self.current_path = None; self.large.state(["disabled"])
            return self.count_label.config(text=f"{self._du_idx + 1} / {len(self._active_cands)} · 绘图失败")
        self._show_du(path, len(self._active_cands))

    def open_chart(self, event=None):
        if self.current_path: self._on_open(self.current_path)
