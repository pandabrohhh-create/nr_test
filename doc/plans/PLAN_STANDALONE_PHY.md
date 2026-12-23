# 专项独立工具：PHY 频偏独立绘图窗口方案 v2.0（已吸收 Codex 审查修订）

- **状态**：v2.0 修订版，待 Codex 复审放行（上轮审查意见见 `doc/reviews/REVIEW_PLAN_STANDALONE_PHY.md`）
- **方案修订**：Gemini（完整吸收全部 4 项 P1 缺陷与 4 项边界补充）
- **计划实施方**：Antigravity
- **原频偏内核脚本（只读，字节级零修改）**：`D:\gemini_test\ai_competition\freqoffset_handle_cpcs_u1632.py`

---

## 1. 核心目标与门禁红线

1. **交互定位**：在主工作台第六格「专项独立工具」卡片内提供 3 个等距不裁切的独立工具按钮：**【信令解码】**、**【频偏画图】**、**【Ping 画图】**。点击【频偏画图】弹出工作台同风格独立窗口，支持单独选择任意 PHY 日志（不依赖其他层日志），若主工作台 PHY 槽位已选文件则自动带入首个路径（点击时动态读取 `self.inputs["phy"]`，严禁在建窗时静态捕获）。
2. **100% 复用原脚本内核**：零修改原脚本，保留其完整算法、300 DPI 双流 PNG/PDF、合并 `频偏数据.csv` 与 `统计信息.txt` 全部 6 份产物。
3. **硬门禁约束（`tests/test_invariants.py`）**：
   - `ui/workbench_app.py` 严格 **≤450 行**（零放宽）；
   - `ui/standalone_tools.py` 严格 **≤180 行**（不改动或保持 ≤180 行）；
   - 新增 `ui/phy_tool_window.py` 严格 **≤220 行**（并显式加入 `test_invariants.py` 上限表）；
   - `test_ui_import_has_no_side_effects` 新增 `import ui.phy_tool_window` 且断言未调用 `subprocess.Popen` / `tk.Tk` / 联网。

---

## 2. 修订后的技术设计（逐项闭合 P1 缺陷）

### 2.1 原脚本无头子进程隔离（闭合“目录残留 / stdout 污染 / 序列化报错 / 静默假成功”）
在 `ui/phy_tool_window.py` 中通过后台 `threading.Thread` 运行隔离子进程，并持有当前 `Popen` 引用与递增 `task_id`：
1. **构造前目录隔离（消灭 `output/` 残留）**：
   - 每次分析在窗口的 `TemporaryDirectory` 下新建独占任务子目录 `task_dir = Path(root_tmp) / f"run_{task_id}"`（防止同秒二次运行覆写冲突）。
   - 父进程先将原脚本路径、输入日志路径、任务目录全部 `resolve()` 为绝对路径；启动子进程时直接设置 **`cwd=str(task_dir)`**（父进程绝不调用 `os.chdir`），同时在环境变量中设置 `MPLBACKEND=Agg`、`MPLCONFIGDIR=str(task_dir / ".mpl")`、`PYTHONDONTWRITEBYTECODE=1`、`PYTHONUTF8=1`（Windows 加 `CREATE_NO_WINDOW`）。
   - 子进程启动后由原脚本 `FreqOffsetAnalyzer.__init__` 在 `task_dir` 内自然创建 `output/analysis_*`，完成后从 `Path(analyzer.output_path).resolve()` 收集全部 6 份文件，绝不污染工作台目录、启动目录或上游脚本目录。
2. **纯净单行 JSON 协议（消灭 52 行 `print` 污染与 NumPy 序列化崩溃）**：
   - 子进程先保存 `proto_out = sys.stdout`，在 `import` 至 `plot_data()` 全段使用 `contextlib.redirect_stdout(io.StringIO())` 吸收原脚本全部 `print` 输出；结束时仅向 `proto_out` 写入 **1 行 UTF-8 JSON**（`json.dumps(..., ensure_ascii=False, allow_nan=False)`）。
   - 递归标准化辅助函数 `_to_plain(obj)`：将 pandas/NumPy 整数/浮点/布尔转为 Python 内建类型，非有限浮点（`NaN`/`inf`，如单点样本 `std`）转为 `None`，`Path` 转 `str`。
   - 从 `analyzer.stats["流类型"]` 读取流类型（**不存在 `analyzer.stream_type` 属性**），同时输出 `is_single_stream: bool(analyzer.is_single_stream)` 以及实测 `stream2_all_zero: bool`（基于 `analyzer.data["流2_频偏值"].eq(0).all()`）。
3. **完整内存 Patch 与严格每步结果核验**：
   - 在导入原脚本后、实例化 `FreqOffsetAnalyzer()` 前，执行最小内存 Patch：
     - `module.tk.Tk = _DummyTk`（实现 `withdraw()` / `destroy()` 空方法）；
     - `module.filedialog.askopenfilename = lambda *a, **kw: log_path`；
     - `module.messagebox.showerror = _raise_err`（接收 `(title, msg)` 位置参数，记录简短原因并抛出自定义异常立即中止）；
     - `module.messagebox.showinfo = lambda *a, **kw: None`；
     - `module.plt.show = lambda *a, **kw: None`。
   - 严格分步执行并核验返回值（不调用忽略返回值的 `analyze_file()`）：
     1. `if not analyzer.load_log_file(): fail("load", ...)`
     2. `analyzer.filter_data()` 后显式检查 `analyzer.filtered_data_1 is not None and not analyzer.filtered_data_1.empty and analyzer.stats is not None`（不可用 `if not filter_data()`，因其成功也返回 `None`）。
     3. 提前检测“双流分支下流 2 过滤后为空”的边界（如流 2 仅有 3 个 0 未触发单流判定，原脚本 `plot_data()` 会因 `idxmax()` 失败返回 `False`）：明确返回 `ok=False, stage="plot", reason="流 2 过滤后无有效样本，原脚本无法绘制流 2 图表"`，不误报成功。
     4. `if analyzer.save_results() is not True: fail("save", ...)`
     5. `if analyzer.plot_data() is not True: fail("plot", ...)`
     6. 逐一核验 `Path(analyzer.output_path)` 下全部 6 份固定产物（`流1_频偏分析图.png`、`流2_频偏分析图.png`、`流1_频偏分析图.pdf`、`流2_频偏分析图.pdf`、`频偏数据.csv`、`统计信息.txt`）均存在且 `size > 0`，全部通过才输出 `ok=True` 与文件绝对路径。
   - 父进程采用 `subprocess.run(..., capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)`（或可中断的 `Popen.communicate(timeout=90)`）独立排空 stdout/stderr，妥善处理非零退出、超时、无 JSON、解释器启动失败，只向 UI 展示简短中文失败阶段与原因，严禁把原始 stdout/stderr 栈信息贴到界面，失败后清空旧预览图并禁用导出按钮。

### 2.2 独立窗口、单流标签严谨性与关闭生命周期（`ui/phy_tool_window.py`）
- **视觉与功能**：继承 `tk.Toplevel`，复刻 `PingWindow` 与工作台风格（白底、`#eef5ff` 统计条、`Preview` 画布）：
  - 顶部栏左：【选择 PHY 日志】+【流 1 频偏图】/【流 2 频偏图】切换按钮；
  - 顶部栏右：【保存当前图片】、【导出全部结果】、【外部看大图】；
  - **严谨单流标签**：`stream2_all_zero == True` 时流 2 按钮显示 `流 2（单流全 0）`；若 `is_single_stream == True` 但 `stream2_all_zero == False`（如前 30 个为 0 后含非零点）时显示 `流 2（单流判定）`，绝不误标“全 0”。
  - 统计条中任意 `None` 指标（如单点样本标准差 `NaN`）统一显示 `—`，不强造 `0`。
- **安全导出**：点击【导出全部结果】选择目标目录后，在目标目录下新建带日志名与时间戳的子目录（如 `phy_result_<stem>_YYYYMMDD_HHMMSS`）写入 6 份产物，天然避免重名覆盖且拒绝覆盖输入日志本身。
- **窗口关闭与并发防竞态**：
  - 执行中禁用【选择 PHY 日志】并递增 `task_id` 忽略过期回传；
  - 重写 `WM_DELETE_WINDOW` / `destroy()`：先取消 `after` 轮询与 `Preview` 延迟回调，若子进程仍在运行则在后台线程 `terminate()`（等待 2s 未退则 `kill()`）并在进程退出后再清理 `TemporaryDirectory`（严禁在 Tk 主线程阻塞等待）。

### 2.3 `ui/workbench_app.py` 精确行数预算与 1020px 最小窗口宽度方案
1. **最小窗口宽度实测闭合（1020px 宽时卡片外宽 318px）**：
   - 第六格「专项独立工具」按钮区改为独立 `tk.Frame(tools, bg=WHITE)`，采用 `grid` 三等分列布局：`columnconfigure((0, 1, 2), weight=1, uniform="tool_btns")`，按钮文案精简为 **「信令解码」**、**「频偏画图」**、**「Ping画图」**，专用紧凑样式 `Tool.TButton`（`padding=(4, 3)`，`padx=2`），三按钮各自所需宽度约 72~78px，318px 卡片内每格宽 ~98px，彻底杜绝裁切；所有按钮照常加入 `self.locked` 联动。
2. **行数预算核算（守住 `workbench_app.py ≤ 450`）**：
   - 当前 `workbench_app.py` 为 **450 行**（L132-138 为第六格）。
   - 优化方案：在 `style()` 合并 1 行新增 `Tool.TButton`，导入行合并 `from .phy_tool_window import PhyWindow`（+1 行）；同时复用第 6 格按钮循环（-1 行）并精简 `slots()` 中重复的卡片构造空余行（合并相邻两处单行 `.pack()`/`badge` 初始化共省 3~4 行），净行数保持在 **446~450 行**，严格遵守 `<= 450` 门禁。

---

## 3. 改动白名单与最小高价值验收矩阵

| 文件 | 改动边界 | 行数上限 |
|---|---|---|
| **新增** `ui/phy_tool_window.py` | 独立 PHY 窗口 + 无头隔离原脚本 runner | ≤ 220 行（写入 `test_invariants.py`） |
| **修改** `ui/workbench_app.py` | 第六格 3 列网格按钮接入 `PhyWindow(self.root, self.inputs["phy"][:1])` | 严格 ≤ 450 行 |
| **修改** `tests/test_invariants.py` | 上限表加 `"ui/phy_tool_window.py": 220`；无副作用冒烟补 `import ui.phy_tool_window` + `Popen` 未调用断言 | ≤ 85 行 |
| **新增** `tests/test_standalone_phy_tool.py` | 3 组高价值验收测试（见下） | 精简无水测 |

**验收测试矩阵（`tests/test_standalone_phy_tool.py`）**：
1. **真机双流 + 单流核验**：分别用子进程 runner 跑 `AI/phy1_20260422073547_243.ptr.log`（双流）和 `AI/phy2_20260422082917_901.ptr.log`（单流），断言 6 份文件均非空（PNG 可用头魔数/PIL 解码、PDF 非空、CSV 行数等于原始样本数+1、TXT 与 JSON 统计一致），且运行前后工作台根目录与原脚本目录均无新增 `output/`。
2. **边界与失败路径参数化夹具**：覆盖 ① 流 2 连续 30 零后跟非零（单流判定但 `stream2_all_zero=False`）；② 流 2 仅 3 个 0（双流分支空流绘图失败，返回明确失败不误报成功）；③ 单点样本（标准差 `NaN -> None`，JSON 合法且 UI 显示 `—`）；④ 流 1 全 0（报错拦截，不展示旧图）。
3. **真实 Tk 几何与生命周期自检**：在真实窗口下 `update_idletasks()` 验证最小宽度 `1020x690` 时第六格 3 个按钮 `winfo_width() >= winfo_reqwidth()` 无裁切；打开 `PhyWindow` 验证切流、失败清空预览及安全销毁清理。
