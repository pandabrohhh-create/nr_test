"""5G NR 桌面工作台。只负责输入、后台调度和结果展示。"""
import json, os, queue, threading, time, tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

from ai.qwen_client import CONFIG_DIR, AIError, load_config
from core.correlator import LOG_NAMES
from report.html_exporter import DOMAINS, LEVELS, SOURCES, anchors, finding_rows, verdict_text, shield, action_text, CITATION
from .chart_panel import ChartPanel
from .phy_tool_window import PhyWindow
from .standalone_tools import PingWindow, open_decoder

BG, WHITE, INK, MUTED = "#f4f6f9", "#ffffff", "#172d49", "#526580"
BLUE, GREEN, ORANGE, RED = "#2563eb", "#10b981", "#f59e0b", "#ef4444"
FONT = "Microsoft YaHei UI"
MODES = {"离线模式": "mock", "AI 分析": "api"}
SLOTS = {"pcap": (("SIGNALING",), "信令抓包", ".pcap / .pcapng"), "du": (("DU_DEBUG",), "DU 调测", "支持多选"),
         "cu": (("CU_DEBUG", "CU_STATS"), "CU 调测/统计", "支持多选"), "phy": (("PHY_FREQOFFSET",), "PHY 频偏", "支持多选")}
SCENES = {"access_drop": "接入与掉线定界", "scheduling_traffic": "调度与业务供给 · 无需信令",
          "standalone_check": "单模块专项体检", "general": "综合巡检"}


def _cu_kind(path):
    p = Path(path)
    if "yzb" in p.name.lower():
        return "cu_debug"
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            head = "".join(f.readline() for _ in range(40))
    except OSError:
        return "cu_stats"
    if "STATISTICS" in head.upper():
        return "cu_stats"
    return "cu_debug" if any(t in head for t in ("[DBG]", "[ERR]", "[WRN]", "hdlUeCloseEvt")) else "cu_stats"

def label(parent, text, size=13, color=INK, bold=False, **kw):
    return tk.Label(parent, text=text, bg=parent["bg"], fg=color, anchor="w",
                    font=(FONT, -size, "bold" if bold else "normal"), **kw)

def fill(box, text):
    box.config(state="normal"); box.delete("1.0", "end"); box.insert("1.0", text); box.config(state="disabled")

class Workbench:
    def __init__(self, root):
        self.root = root
        root.title("5G智能诊断聚合工作台"); root.geometry("1180x780"); root.minsize(1020, 690)
        root.configure(bg=BG); root.option_add("*Font", (FONT, -13))
        self.inputs, self.cards, self.locked, self.actions = {}, {}, [], []
        self.busy, self.output = False, None
        self.events, self.status, self.mode = queue.Queue(), tk.StringVar(), tk.StringVar(value="离线模式")
        self.mask, self.alerts = tk.BooleanVar(value=True), tk.BooleanVar(value=True)
        self.style(); self.toolbar(); self.slots()
        (strip := tk.Frame(root, bg=BG)).pack(fill="x", padx=23, pady=(3, 9))
        self.status_label = label(strip, "", color=MUTED, textvariable=self.status)
        self.status_label.pack(side="left")
        self.progress = ttk.Progressbar(strip, length=220, mode="indeterminate")
        self.tabs = ttk.Notebook(root)
        self.tabs.pack(fill="both", expand=True, padx=22, pady=(0, 18))
        for title, build in [("诊断总览", self.overview), ("证据溯源表", self.evidence),
                             ("图表快览", self.charts), ("AI 接口设置", self.settings)]:
            page = tk.Frame(self.tabs, bg=WHITE, padx=16, pady=12)
            self.tabs.add(page, text=title); build(page)
        self.reset()

    def style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.layout("Mask.TCheckbutton", [("Checkbutton.label", {"sticky": "w"})])
        s.configure("Mask.TCheckbutton", foreground=BLUE, font=(FONT, -14, "bold"))
        s.configure(".", font=(FONT, -13), background=WHITE, foreground=INK)
        s.configure("TButton", padding=(10, 6), borderwidth=1, bordercolor="#dbe3ee", focuscolor=WHITE)
        s.map("TButton", background=[("active", "#eaf1ff")])
        for name, color in (("Primary", BLUE), ("Run", "#067859")):
            s.configure(name+".TButton", background=color, foreground=WHITE, font=(FONT, -14, "bold"),
                        padding=(16, 9), borderwidth=0, focuscolor=color)
            s.map(name+".TButton", background=[("disabled", "#9baec4"), ("active", "#153f80")],
                  foreground=[("disabled", WHITE)])
        s.configure("Small.TButton", padding=(6, 3)); s.configure("Tool.TButton", padding=(4, 3))
        s.configure("TNotebook", background=BG, borderwidth=0)
        s.configure("TNotebook.Tab", padding=(18, 9), font=(FONT, -13), background=BG, foreground=MUTED)
        s.map("TNotebook.Tab", padding=[("selected", (18, 9))], expand=[("selected", [0, 0, 0, 0])],
              background=[("selected", WHITE)], foreground=[("selected", BLUE)])
        s.configure("Treeview", rowheight=33, fieldbackground=WHITE); s.configure("Treeview.Heading", background="#edf3fb", padding=6)
        s.configure("Horizontal.TProgressbar", background=BLUE, troughcolor="#e2e8f0", thickness=5)
    def button(self, parent, text, fn, style="TButton", side="left"):
        btn = ttk.Button(parent, text=text, command=fn, style=style, width=0)
        btn.pack(side=side, anchor="w", padx=(0, 7)); self.locked.append(btn)
        return btn
    def toolbar(self):
        (bar := tk.Frame(self.root, bg=WHITE, padx=22, pady=14)).pack(fill="x")
        tk.Label(bar, text="5G NR", font=(FONT, -15, "bold"), fg=WHITE, bg=BLUE, padx=10, pady=7).pack(side="left")
        self.nav_title = label(bar, "智能诊断工作台", 19, INK, True); self.nav_title.pack(side="left", padx=(10, 22))
        self.button(bar, "一键导入目录", self.import_dir, "Primary.TButton")
        self.button(bar, "清空槽位", self.reset)
        mode = ttk.Combobox(bar, values=list(MODES), textvariable=self.mode, state="readonly", width=12)
        mode.pack(side="left", padx=9, ipady=4)
        mask = ttk.Checkbutton(bar, style="Mask.TCheckbutton", variable=self.mask, text="✓  隐藏真实 IP")
        self.mask.trace_add("write", lambda *_: mask.config(text=("✓" if self.mask.get() else "□")+"  隐藏真实 IP"))
        mask.pack(side="left"); label(bar, "（AI 分析时隐藏内网 IP）", 12, MUTED).pack(side="left")
        self.locked.extend([mode, mask])
        self.start = ttk.Button(bar, text="开始智能诊断", style="Run.TButton", command=self.run); self.start.pack(side="right")
    def slots(self):
        (panel := tk.Frame(self.root, bg=BG)).pack(fill="x", padx=17, pady=(10, 0))
        panel.columnconfigure((0, 1, 2), weight=1, uniform="slots")
        panel.rowconfigure((0, 1), weight=1)
        for i, (key, (_, title, hint)) in enumerate(SLOTS.items()):
            card = tk.Frame(panel, bg=WHITE, padx=11, pady=8, highlightthickness=1)
            card.grid(row=i//2, column=i%2, sticky="nsew", padx=5, pady=4)
            (top := tk.Frame(card, bg=WHITE)).pack(fill="x")
            label(top, title, 15, INK, True).pack(side="left")
            label(top, hint, 12, MUTED).pack(side="left", padx=7)
            (badge := label(top, "", 12, bold=True, padx=7, pady=2)).pack(side="right")
            (row := tk.Frame(card, bg=WHITE)).pack(fill="x", pady=(5, 0))
            (name := label(row, "未选择", 12, MUTED, width=1)).pack(side="left", fill="x", expand=True)
            self.button(row, "选择", lambda k=key: self.pick(k), "Small.TButton")
            self.button(row, "清除", lambda k=key: self.assign(k, []), "Small.TButton")
            if key == "pcap":
                self.button(row, "详细解码", lambda: open_decoder(self.inputs["pcap"]), "Small.TButton")
            self.cards[key] = card, name, badge
        tools = tk.Frame(panel, bg=WHITE, padx=11, pady=8, highlightthickness=1, highlightbackground="#dce4ee")
        tools.grid(row=0, column=2, rowspan=2, sticky="nsew", padx=5, pady=4)
        label(tools, "专项独立工具", 15, INK, True).pack(anchor="w", pady=(0, 6))
        (bar := tk.Frame(tools, bg=WHITE)).pack(fill="both", expand=True)
        bar.rowconfigure((0, 1), weight=1)
        bar.columnconfigure((0, 1), weight=1, uniform="sub_tools")
        specs = [("信令解码", lambda: open_decoder(self.inputs["pcap"])),
                 ("频偏画图", lambda: PhyWindow(self.root, self.inputs["phy"][:1])),
                 ("Ping画图", lambda: PingWindow(self.root))]
        self.tool_buttons = [ttk.Button(bar, text=t, command=f, style="Tool.TButton", width=0) for t, f in specs]
        self.tool_buttons[0].grid(row=0, column=0, columnspan=2, sticky="nsew", padx=2, pady=(0, 4))
        self.tool_buttons[1].grid(row=1, column=0, sticky="nsew", padx=(2, 2), pady=(2, 0))
        self.tool_buttons[2].grid(row=1, column=1, sticky="nsew", padx=(2, 2), pady=(2, 0))
        self.locked.extend(self.tool_buttons)

    def _sync_slot(self, key, files):
        card, name, badge = self.cards[key]
        badge.config(text="已就绪" if files else "可选", fg="#05704e" if files else MUTED, bg="#e2f8ef" if files else BG)
        card.config(highlightbackground=GREEN if files else "#dce4ee")
        caption = Path(files[0]).name if files else "未选择"
        caption = caption if len(caption) <= 23 else caption[:10]+"…"+caption[-12:]
        name.config(text=(f"{len(files)} 份 · " if len(files) > 1 else "") + caption, fg=INK if files else MUTED)

    def assign(self, key, files):
        self.status_label.config(fg=MUTED)
        files = list(files)
        if key == "cu":
            self.inputs["cu_debug"] = [f for f in files if _cu_kind(f) == "cu_debug"]
            self.inputs["cu_stats"] = [f for f in files if _cu_kind(f) == "cu_stats"]
            self._sync_slot("cu", files)
        elif key in ("cu_debug", "cu_stats"):
            self.inputs[key] = files
            self._sync_slot("cu", self.inputs.get("cu_debug", []) + self.inputs.get("cu_stats", []))
        else:
            self.inputs[key] = files
            self._sync_slot(key, files)
        self.start.state(["!disabled" if any(self.inputs.values()) and not self.busy else "disabled"])
        self.status.set("输入已更新 · 下方为上次结果，请重新诊断" if self.output else "任选一类日志即可诊断")
    def pick(self, key):
        pattern = "*.pcap *.pcapng" if key == "pcap" else "*.log"
        files = filedialog.askopenfilenames(title="选择"+SLOTS[key][1], filetypes=[("日志文件", pattern), ("全部文件", "*")])
        if files:
            self.assign(key, list(files))
    def import_dir(self):
        folder = filedialog.askdirectory(title="选择日志目录（仅扫描当前层）")
        if folder:
            self.launch(folder=folder)

    def overview(self, page):
        (row := tk.Frame(page, bg=WHITE)).pack(fill="x")
        self.guard = tk.Canvas(row, width=152, height=32, highlightthickness=0)
        self.guard.pack(side="left")
        self.guard.create_polygon(11,8,20,5,29,8,28,19,20,27,12,19,fill=WHITE)
        self.guard.create_text(88,16, tags="state", fill=WHITE, font=(FONT,-13,"bold"))
        self.summary = label(row, "", 14, INK, True)
        self.summary.pack(side="left", padx=12)
        self.actions.append(self.button(row, "打开网页报告", lambda: self.open_file(self.output/"report.html")))
        self.actions.append(self.button(row, "打开输出目录", lambda: self.open_file(self.output)))
        box = self.notes = ScrolledText(page, relief="flat", font=(FONT, -14), fg=INK, wrap="char", height=4)
        box.pack(fill="both", expand=True, pady=(8, 0))
        box.tag_configure("title", font=(FONT, -15, "bold"), spacing1=9, spacing3=5)
        box.tag_configure("verdict", font=(FONT, -16, "bold"), foreground="#173e77", background="#eaf3ff",
                          spacing1=8, spacing3=8, lmargin1=10, lmargin2=10)
        for tag, color in (("urgent", "#b91c1c"), ("warning", "#a44900"), ("excluded", "#067859"),
                           ("neutral", INK), ("more", BLUE), ("detail", MUTED)):
            box.tag_configure(tag, foreground=color, lmargin1=12, lmargin2=26, spacing3=4)
        box.tag_configure("detail", font=(FONT, -12), lmargin1=30)

    def evidence(self, page):
        (bar := tk.Frame(page, bg=WHITE)).pack(fill="x", pady=(0, 8))
        for title, val in (("仅看异常（严重 / 警告）", True), ("全部证据", False)):
            ttk.Radiobutton(bar, text=title, value=val, variable=self.alerts, command=self.filter).pack(side="left", padx=6)
        cols = ("编号", "数据源", "级别", "本地时间", "摘要", "锚点")
        self.details = ScrolledText(page, height=4, wrap="char", bg="#eef4ff", fg=INK, relief="flat", padx=9, pady=6)
        self.details.pack(side="bottom", fill="x", pady=(6, 0))
        self.table = ttk.Treeview(page, columns=cols, show="headings", selectmode="browse")
        self.table.bind("<<TreeviewSelect>>", self.selected)
        for title, width in zip(cols, (55, 95, 65, 145, 330, 220)):
            self.table.heading(title, text=title)
            self.table.column(title, width=width, minwidth=width, stretch=title=="摘要", anchor="w")
        for axis, side, direction in (("x", "bottom", "horizontal"), ("y", "right", "vertical")):
            scroll = ttk.Scrollbar(page, orient=direction, command=getattr(self.table, axis+"view"))
            scroll.pack(side=side, fill=axis)
            self.table.configure(**{axis+"scrollcommand": scroll.set})
        self.table.pack(fill="both", expand=True)
        for level, color in {"CRITICAL": "#b91c1c", "WARN": "#a64b00", "NORMAL": "#067859", "INFO": BLUE}.items():
            self.table.tag_configure(level, foreground=color)
    def filter(self):
        self.table.delete(*self.table.get_children())
        fill(self.details, "选择一行查看完整摘要、文件及定位信息。")
        for e in self.items:
            if self.alerts.get() and e.severity.value not in ("WARN", "CRITICAL"):
                continue
            self.table.insert("", "end", iid=e.evidence_id, tags=(e.severity.value,), values=(e.evidence_id,
                SOURCES[e.source.value], LEVELS[e.severity.value], (e.timestamp_local or "")[5:19], e.summary, anchors(e.refs)))

    def selected(self, event):
        if self.table.selection():
            e = self.lookup[self.table.selection()[0]]
            fill(self.details, f"{e.evidence_id}　{e.summary}\n文件：{e.refs.get('file', '未记录')}\n{anchors(e.refs, True)}")

    def charts(self, page):
        self.chart_panel = ChartPanel(page, self.open_file, FONT, BG, WHITE, INK, BLUE, MUTED)
        self.chart_panel.pack(fill="both", expand=True)

    def settings(self, page):
        label(page, "OpenAI 兼容 AI 接口设置", 16, INK, True).pack(anchor="w")
        self.fields, self.config = {}, load_config()
        (row := tk.Frame(page, bg=WHITE)).pack(fill="x", pady=7)
        for key, title in (("base_url", "接口地址"), ("model", "模型 ID"), ("api_key", "接口密钥")):
            label(row, title).pack(side="left", padx=(0, 6))
            entry = ttk.Entry(row, width=35 if key == "base_url" else 14, show="*" if key == "api_key" else "", exportselection=False)
            entry.insert(0, self.config.get(key) or "")
            entry.pack(side="left", fill="x", expand=True, ipady=5, padx=(0, 16))
            self.fields[key] = entry
            self.locked.append(entry)
        for event in ("<<Copy>>", "<<Cut>>"):
            self.fields["api_key"].bind(event, lambda _: "break")
        label(page, "密钥以明文保存在本机，环境变量和 .env 优先。", color=MUTED).pack(anchor="w", pady=5)
        self.button(page, "保存至本地配置", self.save, "Primary.TButton", side="top")
        label(page, "最近一次 AI 原始回复", 15, INK, True).pack(anchor="w", pady=7)
        self.reply = ScrolledText(page, height=3, wrap="char", relief="flat", bg=BG, fg=INK, padx=10, pady=8)
        self.reply.pack(fill="both", expand=True)
    def values(self):
        return {k: entry.get().strip() for k, entry in self.fields.items()}
    def save(self):
        values = self.values()
        if not values["base_url"].startswith("https://") or not values["model"]:
            return messagebox.showwarning("请检查配置", "请填写 HTTPS 接口和模型 ID。")
        path = CONFIG_DIR / "settings.local.json"
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig")) if path.exists() else {}
            llm = data.setdefault("llm", {})
            llm.update({k: v for k, v in values.items() if v != (self.config.get(k) or "")})
            temp = path.with_suffix(".tmp")
            try:
                temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
                temp.replace(path)
            finally:
                temp.unlink(missing_ok=True)
            self.config = load_config()
        except (OSError, ValueError, AttributeError, TypeError):
            return messagebox.showerror("保存失败", "请检查本地配置格式与目录写入权限。")
        overridden = [k for k in values if values[k] != (self.config.get(k) or "")]
        for key in overridden:
            self.fields[key].delete(0, "end")
            self.fields[key].insert(0, self.config.get(key) or "")
        self.status.set("本地配置已保存")
        if overridden:
            messagebox.showinfo("已显示生效值", "环境变量或 .env 已覆盖：" + "、".join(overridden))

    def reset(self):
        self.output, self.items, self.lookup = None, [], {}
        for key in SLOTS:
            self.assign(key, [])
        self.guard.config(bg=MUTED); self.guard.itemconfigure("state", text="等待诊断")
        self.summary.config(text="所有日志均为可选项，可在首次分析后按需补充。")
        for btn in self.actions:
            btn.state(["disabled"])
        fill(self.notes, "导入目录或选择单个日志，点击「开始智能诊断」。")
        fill(self.reply, "尚未执行 AI 分析")
        self.filter(); self.chart_panel.clear(); self.tabs.select(0)
    def run(self):
        if self.busy or not any(self.inputs.values()):
            return
        mode = MODES[self.mode.get()]
        values = self.values()
        if mode == "api":
            if not values["api_key"] or values["api_key"] != (self.config["api_key"] or ""):
                self.tabs.select(3)
                return messagebox.showwarning("请检查配置", "请先在 AI 接口设置中保存密钥。")
            if not values["base_url"].startswith("https://"):
                return messagebox.showwarning("请检查配置", "请使用 HTTPS 接口。")
        self.launch(mode=mode, mask_ip=self.mask.get(), model=values["model"],
                    base_url=values["base_url"], **self.inputs)
    def launch(self, folder=None, **options):
        if self.busy:
            return
        self.busy, self.started = True, time.perf_counter()
        for widget in self.locked + [self.start]:
            widget.state(["disabled"])
        self.status_label.config(fg=MUTED)
        self.progress.pack(side="right")
        self.progress.start(12)
        def worker():
            try:
                import cli
                result = cli.classify_files(folder) if folder else cli.run_pipeline(**options)
                self.events.put(("folder" if folder else "result", result))
            except AIError as exc:
                self.events.put(("error", str(exc)))
            except OSError:
                self.events.put(("error", "无法读写文件，请检查路径和权限"))
            except ValueError:
                self.events.put(("error", "未能解析日志，请核对文件内容和接口配置"))
            except Exception:
                self.events.put(("error", "分析失败，请检查日志格式和解码工具"))
        threading.Thread(target=worker, daemon=True).start()
        self.poll()
    def poll(self):
        elapsed = time.perf_counter() - self.started
        try:
            kind, result = self.events.get_nowait()
        except queue.Empty:
            self.status.set(f"正在处理，请稍候   ·   {elapsed:.1f} 秒")
            self.root.after(100, self.poll)
            return
        self.busy = False; self.progress.stop(); self.progress.pack_forget()
        for widget in self.locked:
            widget.state(["!disabled"])
        self.start.state(["!disabled" if any(self.inputs.values()) else "disabled"])
        for btn in self.actions:
            btn.state(["!disabled" if self.output or kind == "result" else "disabled"])
        if kind == "error":
            self.status_label.config(fg=RED)
            self.status.set(result + (" 下方仍为上次结果。" if self.output else ""))
        elif kind == "folder":
            if not any(result.values()):
                return self.status.set("未找到 5G 日志，已保留原选择。请通过「Ping 时延画图」分析 Ping 日志。")
            self.reset()
            for key in ("pcap", "du", "phy"):
                self.assign(key, result[key])
            self.assign("cu", result["cu_debug"] + result["cu_stats"])
            self.status.set(f"已导入 {sum(map(len, result.values()))} 份日志 · 仅扫描目录第一层")
        else:
            self.show_result(*result, elapsed)

    def show_result(self, pack, diagnosis, guard, output, elapsed):
        self.output, self.items = output, pack.evidences
        for key in SLOTS:
            self._sync_slot(key, self.inputs["cu_debug"] + self.inputs["cu_stats"] if key == "cu" else self.inputs[key])
        state, message = shield(pack, diagnosis, guard)
        self.guard.config(bg={"NORMAL": "#067859", "WARN": "#b45309", "CRITICAL": "#b91c1c"}[state])
        self.guard.itemconfigure("state", text=message)
        meta, usage = diagnosis.api_meta, diagnosis.api_meta.get("usage", {})
        header = (f"请求 ID: {meta.get('request_id') or '—'} | 实际模型: {meta.get('response_model') or '—'} | "
                  f"Token 用量: 输入 {usage.get('prompt_tokens', '—')} / 输出 {usage.get('completion_tokens', '—')} / "
                  f"合计 {usage.get('total_tokens', '—')}")
        fill(self.reply, header+"\n\n"+diagnosis.raw_response if diagnosis.mode == "api" else "（离线模式，AI 暂不回复）")
        self.summary.config(text=f"{SCENES[pack.inferred_scenario]}    /    {DOMAINS.get(diagnosis.root_cause_domain, diagnosis.root_cause_domain)}    ·    {elapsed:.2f} 秒")
        self.lookup = {e.evidence_id: e for e in self.items}
        box = self.notes
        box.config(state="normal")
        box.delete("1.0", "end")
        def line(text, tag="neutral"):
            box.insert("end", text+"\n", tag)
        line("总体结论", "title")
        line(verdict_text(diagnosis), "verdict")
        if cited := CITATION.findall(diagnosis.overall_verdict):
            line("依据："+", ".join(cited), "detail")
        rows = list(finding_rows(diagnosis, self.lookup))
        for title, styles in [("发现的异常问题", ("urgent", "warning")), ("已自动排除的误报", ("excluded",)),
                              ("其他诊断依据", ("neutral",))]:
            selected = [r for kind in styles for r in rows if r[0] == kind]
            if not selected and "neutral" in styles:
                continue
            line(title, "title")
            for style, ids, text, detail in selected:
                line(f"●  {text}", style)
                if detail:
                    line(detail, "detail")
                if ids:
                    line("依据："+", ".join(ids), "detail")
            if not selected:
                line("暂无相关结论", "detail")
        line("建议补充的日志", "title")
        high_cards = set()
        for rec in pack.followup_recommendations:
            target = rec["target_source"]
            key = next((k for k, v in SLOTS.items() if target in v[0]), None)
            if key and (rec["priority"] == "HIGH" or key not in high_cards):
                card, _, badge = self.cards[key]
                high = rec["priority"] == "HIGH"
                if high:
                    high_cards.add(key)
                card.config(highlightbackground=RED if high else ORANGE)
                badge.config(text="建议补充", fg="#b91c1c" if high else "#92400e", bg="#ffe4e6" if high else "#fef3c7")
            line(f"•  {LOG_NAMES[target]}　{rec['reason']}", "more")
        if not pack.followup_recommendations:
            line("当前排查维度证据齐备，无需补传。", "excluded")
        line("下一步排查建议", "title")
        for m in pack.modules:
            if m.status != "ok":
                line("解析失败 · "+SOURCES[m.source.value], "urgent")
        for action in diagnosis.next_actions:
            line("•  "+action_text(action))
        box.configure(state="disabled")
        self.filter()
        self.chart_panel.load(pack.modules, output)
        self.tabs.select(0)
        self.status.set(f"诊断完成 · {len(pack.modules)} 个模块 · {len(self.items)} 条证据 · {len(self.chart_panel.entries)} 张图表")

    def open_file(self, path):
        try:
            os.startfile(path)
        except OSError:
            self.status.set("无法打开，请检查文件是否存在及系统默认程序。")


if __name__ == "__main__":
    window = tk.Tk()
    try:
        app = Workbench(window)
    except Exception:
        messagebox.showerror("无法启动", "请检查本地配置文件和运行环境。")
        raise SystemExit(1)
    window.mainloop()
