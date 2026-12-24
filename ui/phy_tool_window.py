"""独立 PHY 频偏绘图窗口：无头隔离子进程复用原脚本内核与全部 6 份产物。"""
import json, os, queue, re, shutil, subprocess, sys, tempfile, threading, tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from .standalone_tools import Preview

SCRIPT = Path(__file__).resolve().parents[1] / "tools" / "freqoffset_handle_cpcs_u1632.py"
ARTIFACTS = ("流1_频偏分析图.png", "流2_频偏分析图.png", "流1_频偏分析图.pdf", "流2_频偏分析图.pdf", "频偏数据.csv", "统计信息.txt")
STAGES = {"launch": "启动", "load": "加载", "filter": "过滤", "save": "保存", "plot": "绘图", "verify": "核验", "timeout": "超时", "protocol": "协议", "cancelled": "取消"}
RUNNER = r"""
import contextlib, importlib.util, io, json, math, sys
from pathlib import Path
proto_out, artifacts, stage = sys.stdout, sys.argv[3:], "load"
def _plain(o):
    if o is None or isinstance(o, (bool, int, str)): return o
    if isinstance(o, float): return o if math.isfinite(o) else None
    if isinstance(o, dict): return {str(k): _plain(v) for k, v in o.items()}
    return [_plain(v) for v in o] if isinstance(o, (list, tuple)) else (str(o) if isinstance(o, Path) else (_plain(o.item()) if hasattr(o, "item") else str(o)))
def _emit(p): proto_out.write(json.dumps(_plain(p), ensure_ascii=False, allow_nan=False) + "\n"); proto_out.flush()
class _Err(Exception): pass
def _raise_err(title, msg="", *a, **kw): raise _Err(str(msg or title))
try:
    with contextlib.redirect_stdout(io.StringIO()):
        spec = importlib.util.spec_from_file_location("freqoffset_orig", sys.argv[1])
        mod = importlib.util.module_from_spec(spec); sys.modules[spec.name] = mod; spec.loader.exec_module(mod)
        mod.tk.Tk = type("_DummyTk", (), {"withdraw": lambda s: None, "destroy": lambda s: None})
        mod.filedialog.askopenfilename = lambda *a, **kw: sys.argv[2]
        mod.messagebox.showerror, mod.messagebox.showinfo, mod.plt.show = _raise_err, (lambda *a, **kw: None), (lambda *a, **kw: None)
        a = mod.FreqOffsetAnalyzer()
        if not a.load_log_file(): raise _Err("文件加载失败，请检查 PHY 日志格式")
        stage = "filter"; a.filter_data()
        if a.filtered_data_1 is None or a.filtered_data_1.empty or a.stats is None: raise _Err("流 1 过滤后无有效样本")
        if not a.is_single_stream and (a.filtered_data_2 is None or a.filtered_data_2.empty): stage = "plot"; raise _Err("流 2 过滤后无有效样本，原脚本无法绘制流 2 图表")
        stage = "save"
        if a.save_results() is not True: raise _Err("保存统计与数据文件失败")
        stage = "plot"
        if a.plot_data() is not True: raise _Err("绘制频偏分析图失败")
        stage = "verify"; out = Path(a.output_path).resolve(); files = {n: str(out / n) for n in artifacts}
        if miss := [n for n, p in files.items() if not Path(p).is_file() or Path(p).stat().st_size <= 0]: raise _Err(f"缺少有效产物：{miss[0]}")
        s2_zero = bool(a.data["流2_频偏值"].eq(0).all())
    _emit({"ok": True, "stage": "done", "reason": "", "stream_type": a.stats["流类型"], "is_single_stream": bool(a.is_single_stream),
           "stream2_all_zero": s2_zero, "stats": a.stats, "output_dir": str(out), "files": files})
except Exception as e:
    line = (str(e).splitlines() or ["原脚本执行异常"])[0]
    _emit({"ok": False, "stage": stage, "reason": line[:180] if isinstance(e, _Err) else f"{type(e).__name__}: {line[:150]}"}); raise SystemExit(1)
"""
def _fail(stage, reason): return {"ok": False, "stage": stage, "reason": reason}
def _err_text(exc): return f"{type(exc).__name__}: {(str(exc).splitlines() or ['执行异常'])[0][:120]}"
def _cleanup_temp(temp, path):
    for _ in range(5):
        temp.cleanup()
        if not path.exists(): return
        threading.Event().wait(0.05)
def _stop_proc(proc):
    if not proc or proc.poll() is not None: return
    try: proc.terminate(); proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try: proc.kill(); proc.wait(timeout=2)
        except OSError: pass
    except OSError: pass
def run_phy_script(log_path, task_dir, *, script_path=None, timeout=90, on_proc=None, cancel_event=None):
    stage = "launch"
    try:
        script = Path(SCRIPT if script_path is None else script_path).resolve()
        if not script.is_file(): return _fail("launch", "未找到原频偏脚本")
        stage = "load"; log = Path(log_path).resolve()
        if not log.is_file(): return _fail("load", "未找到所选 PHY 日志文件")
        if cancel_event and cancel_event.is_set(): return _fail("cancelled", "分析已取消")
        stage = "launch"; work = Path(task_dir).resolve()
        work.mkdir(parents=True, exist_ok=True); (mpl := work / ".mpl").mkdir(exist_ok=True)
        env = {**os.environ, "MPLBACKEND": "Agg", "MPLCONFIGDIR": str(mpl), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
        proc = subprocess.Popen([sys.executable, "-B", "-c", RUNNER, str(script), str(log), *ARTIFACTS], cwd=str(work), env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, ValueError, TypeError) as exc: return _fail(stage, _err_text(exc))
    if on_proc: on_proc(proc)
    if cancel_event and cancel_event.is_set(): _stop_proc(proc)
    try: stdout, _ = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _stop_proc(proc)
        try: proc.communicate(timeout=2)
        except (subprocess.TimeoutExpired, OSError): pass
        return _fail("timeout", f"原脚本运行超时（>{timeout} 秒）")
    if cancel_event and cancel_event.is_set(): return _fail("cancelled", "分析已取消")
    try: data = json.loads((stdout or "").strip())
    except (ValueError, TypeError): return _fail("protocol", f"子进程未返回有效结果（退出码 {proc.returncode}）")
    if not isinstance(data, dict) or not data.get("ok"):
        return _fail(data.get("stage", "error") if isinstance(data, dict) else "protocol",
                     data.get("reason", "原脚本执行失败") if isinstance(data, dict) else "子进程协议异常")
    try:
        files = data.get("files") or {}
        if proc.returncode != 0 or any(n not in files or not Path(files[n]).is_file() or Path(files[n]).stat().st_size <= 0 for n in ARTIFACTS):
            return _fail("verify", "原脚本输出产物不完整")
    except (OSError, TypeError, ValueError) as exc: return _fail("verify", _err_text(exc))
    return data
def export_results(files, target_dir, source_log, stamp=None):
    root, src_log = Path(target_dir).resolve(), (Path(source_log).resolve() if source_log else None)
    if (root.exists() and not root.is_dir()) or (src_log and root == src_log): raise ValueError("导出目标必须是目录，拒绝覆盖输入日志或文件")
    root.mkdir(parents=True, exist_ok=True)
    stem = re.sub(r"[^\w.-]+", "_", src_log.stem if src_log else "phy").strip("._") or "phy"
    base = f"phy_result_{stem}_{stamp or datetime.now().strftime('%Y%m%d_%H%M%S')}"
    for idx in range(10000):
        dest = root / (base if idx == 0 else f"{base}_{idx}")
        try: dest.mkdir(exist_ok=False); break
        except FileExistsError: continue
    else: raise OSError("无法创建唯一导出目录")
    for name in ARTIFACTS:
        dst = (dest / name).resolve()
        if src_log and dst == src_log: raise ValueError("导出路径与输入日志冲突，已拒绝覆盖")
        shutil.copyfile(Path(files[name]).resolve(), dst)
    return dest
def format_metrics(data, key):
    s, f = data["stats"][key], (lambda v: "—" if v is None else (f"{v:.2f}" if isinstance(v, float) else str(v)))
    tag = ("单流全 0" if data["stream2_all_zero"] else ("单流判定" if data["is_single_stream"] else data["stream_type"])) if key == "流2" else data["stream_type"]
    return (f"当前：{key}（{tag}）    总样本 {f(s['总样本数'])}    有效 {f(s['有效样本数'])}    剔零 {f(s['剔除0值数'])}    "
            f"正/负 {f(s['正样本数'])}/{f(s['负样本数'])}\n频偏 (Hz)    最小 {f(s['最小值'])}    最大 {f(s['最大值'])}    "
            f"均值 {f(s['平均值'])}    中位 {f(s['中位数'])}    标准差 {f(s['标准差'])}")
class PhyWindow(tk.Toplevel):
    def __init__(self, parent, initial_files=None):
        super().__init__(parent, bg="white", padx=16, pady=16)
        self.title("PHY 频偏独立绘图（原脚本内核）"); self.geometry("980x640"); self.minsize(760, 460)
        self._temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True); self._temp_path = Path(self._temp.name)
        self._results, self._lock, self._cancel = queue.Queue(), threading.Lock(), threading.Event()
        self._closing, self._proc, self._workers = False, None, 0
        self._task_id, self._busy, self._poll_id, self._result, self._stream, self._source_log = 0, False, None, None, "流1", None
        (bar := tk.Frame(self, bg="white")).pack(fill="x")
        self.pick = ttk.Button(bar, text="选择 PHY 日志", command=self.select, style="Primary.TButton", width=0); self.pick.pack(side="left")
        self.stream_btns = [ttk.Button(bar, text=t, command=lambda k=k: self.switch_stream(k), state="disabled", width=0) for k, t in (("流1", "流 1 频偏图"), ("流2", "流 2 频偏图"))]
        self.action_btns = [ttk.Button(bar, text=t, command=fn, state="disabled", width=0) for t, fn in (("外部看大图", self.open), ("导出全部结果", self.export_all), ("保存当前图片", self.save_current))]
        for btn in self.stream_btns: btn.pack(side="left", padx=(8, 0))
        for btn in self.action_btns: btn.pack(side="right", padx=(6, 0))
        self.metrics = tk.Label(self, bg="#eef5ff", fg="#153d71", text="选择 PHY 频偏日志后自动调用原脚本绘图", justify="left", anchor="w", padx=12, pady=10, font=("Microsoft YaHei UI", -14))
        self.metrics.pack(fill="x", pady=12)
        self.bind("<Configure>", lambda e: self.metrics.config(wraplength=e.width-66) if e.widget == self else None)
        self.preview = Preview(self); self.preview.pack(fill="both", expand=True)
        self.preview.bind("<Double-Button-1>", self.open); self.protocol("WM_DELETE_WINDOW", self.destroy)
        if initial_files: self.analyze(str(initial_files if isinstance(initial_files, (str, Path)) else initial_files[0]))
    def _reset_view(self, text):
        self._result = None; self.preview.show(None); self.stream_btns[1].config(text="流 2 频偏图")
        for btn in self.stream_btns + self.action_btns: btn.state(["disabled"])
        self.metrics.config(text=text)
    def select(self):
        if path := filedialog.askopenfilename(parent=self, title="选择 PHY 频偏日志", filetypes=[("PHY 日志", "*.log *.txt"), ("全部文件", "*.*")]): self.analyze(path)
    def analyze(self, path):
        with self._lock:
            if self._closing: return
            self._workers += 1
        self._task_id += 1; tid, self._busy, self._source_log = self._task_id, True, str(path)
        self.pick.state(["disabled"]); self._reset_view(f"正在调用原脚本分析：{Path(path).name}…")
        task_dir = self._temp_path / f"run_{tid}"
        def on_proc(proc):
            with self._lock: kill, self._proc = (proc, None) if self._closing else (None, proc)
            if kill is not None: _stop_proc(kill)
        def worker():
            res = None
            try: res = run_phy_script(path, task_dir, on_proc=on_proc, cancel_event=self._cancel)
            except Exception as exc: res = _fail("launch", _err_text(exc))
            finally:
                if res is not None and not self._cancel.is_set(): self._results.put((tid, res))
                with self._lock:
                    self._proc = None; self._workers -= 1
                    clean = self._closing and self._workers == 0
                if clean: _cleanup_temp(self._temp, self._temp_path)
        threading.Thread(target=worker, daemon=False).start()
        if not self._poll_id: self._poll_id = self.after(100, self._poll)
    def _poll(self):
        self._poll_id = None
        if self._closing: return
        latest = None
        while True:
            try:
                tid, res = self._results.get_nowait()
                if tid == self._task_id: latest = res
            except queue.Empty: break
        if latest is not None: self._apply(latest)
        elif self._busy: self._poll_id = self.after(100, self._poll)
    def _apply(self, data):
        self._busy = False; self.pick.state(["!disabled"])
        if not data.get("ok"):
            stage = STAGES.get(data.get("stage", ""), data.get("stage", "执行"))
            return self._reset_view(f"分析失败（{stage}）：{data.get('reason') or '请检查 PHY 日志'}")
        self._result = data
        self.stream_btns[1].config(text="流 2（单流全 0）" if data["stream2_all_zero"] else ("流 2（单流判定）" if data["is_single_stream"] else "流 2 频偏图"))
        for btn in self.stream_btns + self.action_btns: btn.state(["!disabled"])
        self.switch_stream("流1")
    def switch_stream(self, key):
        if not self._result: return
        self._stream = key; self.metrics.config(text=format_metrics(self._result, key)); self.preview.show(self._result["files"][f"{key}_频偏分析图.png"])
    def save_current(self):
        if not self.preview.path: return
        if not (target := filedialog.asksaveasfilename(parent=self, defaultextension=".png", filetypes=[("PNG 图片", "*.png")])): return
        if self._source_log and Path(target).resolve() == Path(self._source_log).resolve(): return messagebox.showerror("保存失败", "拒绝覆盖当前输入日志文件。", parent=self)
        try: shutil.copyfile(self.preview.path, target)
        except OSError: messagebox.showerror("保存失败", "请选择可写入的图片路径。", parent=self)
    def export_all(self):
        if not self._result: return
        if not (folder := filedialog.askdirectory(parent=self, title="选择导出目标目录（将新建独立结果子目录）")): return
        try: messagebox.showinfo("导出完成", f"已导出全部 6 份产物至：\n{export_results(self._result['files'], folder, self._source_log)}", parent=self)
        except (OSError, ValueError) as exc: messagebox.showerror("导出失败", str(exc), parent=self)
    def open(self, event=None):
        if self.preview.path:
            try: os.startfile(self.preview.path)
            except OSError: messagebox.showerror("打开失败", "请检查系统默认看图程序。", parent=self)
    def destroy(self):
        with self._lock:
            if self._closing: return
            self._closing = True; self._cancel.set(); proc, idle = self._proc, self._workers == 0
        for widget, attr in ((self, "_poll_id"), (self.preview, "timer")):
            if timer := getattr(widget, attr, None):
                try: widget.after_cancel(timer)
                except tk.TclError: pass
                setattr(widget, attr, None)
        super().destroy()
        if idle: _cleanup_temp(self._temp, self._temp_path)
        elif proc is not None: threading.Thread(target=_stop_proc, args=(proc,), daemon=False).start()
