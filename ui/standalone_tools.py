"""独立解码器和 Ping 窗口，均不向主诊断写入数据。"""
import os
import queue
import shutil
import subprocess
import sys
import tempfile
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

DECODER = Path(__file__).resolve().parents[1] / "tools" / "cpcs_cdl" / "5G信令解码工具.py"
BOOT = """
import importlib.util, sys
spec = importlib.util.spec_from_file_location("signal_decoder", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)
app = module.Decoder()
if len(sys.argv) > 2:
    app.capture.set(sys.argv[2])
    app.status.set("已从工作台带入抓包文件，点击分析并提取信令")
app.mainloop()
"""


def open_decoder(files):
    if not DECODER.is_file():
        return messagebox.showerror("无法启动", "未找到内置信令解码工具，请检查 tools/cpcs_cdl 目录。")
    args = [sys.executable, "-B", "-c", BOOT, str(DECODER)]
    if files:
        args.append(str(Path(files[0]).resolve()))
    try:
        return subprocess.Popen(args, cwd=DECODER.parent, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        messagebox.showerror("启动失败", "请检查原信令解码器及其运行环境。")


class Preview(tk.Canvas):
    def __init__(self, parent):
        super().__init__(parent, bg="#f4f6f9", highlightthickness=0, width=1, height=1)
        self.path = self.timer = None
        self.bind("<Configure>", self.schedule)

    def show(self, path):
        self.path = path
        self.schedule()

    def schedule(self, event=None):
        if self.timer:
            self.after_cancel(self.timer)
        self.timer = self.after(80, self.draw)

    def draw(self):
        self.timer = None
        self.delete("all")
        w, h = max(1, self.winfo_width()-8), max(1, self.winfo_height()-8)
        msg = "暂无图表"
        if self.path:
            try:
                try:
                    from PIL import Image, ImageTk
                    with Image.open(self.path) as img:
                        img.thumbnail((w, h))
                        self.photo = ImageTk.PhotoImage(img)
                except ImportError:
                    img = tk.PhotoImage(file=str(self.path))
                    self.photo = img.subsample(max((img.width()+w-1)//w, (img.height()+h-1)//h))
                self.create_image(w//2+4, h//2+4, image=self.photo)
                return
            except (OSError, tk.TclError):
                msg = "图片不可用"
        self.create_text(w//2, h//2, text=msg, fill="#526580")


class PingWindow(tk.Toplevel):
    def __init__(self, parent):
        super().__init__(parent, bg="white", padx=16, pady=16)
        self.title("Ping 时延统计与 CDF 画图")
        self.geometry("940x600")
        self.minsize(720, 430)
        self.folder = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.results = queue.Queue()
        bar = tk.Frame(self, bg="white")
        bar.pack(fill="x")
        self.pick = ttk.Button(bar, text="选择 Ping 日志", command=self.select, style="Primary.TButton")
        self.pick.pack(side="left")
        self.buttons = []
        for title, fn in [("保存图片", self.save), ("外部看大图", self.open)]:
            button = ttk.Button(bar, text=title, command=fn, state="disabled")
            button.pack(side="right", padx=4)
            self.buttons.append(button)
        self.metrics = tk.Label(self, bg="#eef5ff", fg="#153d71", text="选择 .log 文件后自动生成统计图",
                                justify="left", anchor="w", padx=12, pady=10, font=("Microsoft YaHei UI", -14))
        self.metrics.pack(fill="x", pady=12)
        self.bind("<Configure>", lambda e: self.metrics.config(wraplength=e.width-66) if e.widget == self else None)
        self.preview = Preview(self)
        self.preview.pack(fill="both", expand=True)
        self.preview.bind("<Double-Button-1>", self.open)

    def select(self):
        path = filedialog.askopenfilename(parent=self, filetypes=[("Ping 日志", "*.log")])
        if path:
            self.analyze(path)

    def analyze(self, path):
        self.pick.state(["disabled"])
        for btn in self.buttons:
            btn.state(["disabled"])
        self.preview.show(None)
        self.metrics.config(text="正在分析时延与丢包…")
        folder, results = self.folder, self.results

        def worker():
            try:
                from analyzers.ping_cdf_adapter import analyze_ping_log
                results.put(analyze_ping_log(path, folder.name))
            except Exception:
                results.put(None)

        threading.Thread(target=worker, daemon=True).start()
        self.after(100, self.finish)

    def finish(self):
        if self.results.empty():
            return self.after(100, self.finish)
        result = self.results.get()
        self.pick.state(["!disabled"])
        if not result or result.status != "ok" or not result.chart_paths:
            self.metrics.config(text="未能生成统计图，请检查 Ping 日志。")
            return
        m = result.summary_metrics
        values = [("最小", "min"), ("均值", "mean"), ("中位", "median"), ("P90", "p90"), ("P95", "p95"), ("最大", "max")]
        times = "    ".join(name + (f" {m[k]:.2f}" if m[k] is not None else " —") for name, k in values)
        self.metrics.config(text=f"目标 {m['target'] or '未知'}    发送 {m['sent']}    接收 {m['received']}    "
                                 f"丢包率 {m['loss_pct']:.2f}%\n时延 (ms)    {times}")
        self.preview.show(result.chart_paths[0])
        for btn in self.buttons:
            btn.state(["!disabled"])

    def save(self):
        target = filedialog.asksaveasfilename(parent=self, defaultextension=".png", filetypes=[("PNG 图片", "*.png")])
        if target:
            try:
                shutil.copyfile(self.preview.path, target)
            except OSError:
                messagebox.showerror("保存失败", "请选择可写入的图片路径。", parent=self)

    def open(self, event=None):
        if self.preview.path:
            try:
                os.startfile(self.preview.path)
            except OSError:
                messagebox.showerror("打开失败", "请检查系统默认看图程序。", parent=self)
