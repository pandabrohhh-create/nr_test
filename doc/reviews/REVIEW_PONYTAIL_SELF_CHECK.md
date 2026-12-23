# Ponytail 只读自检复核报告（终审前）

- **复核范围**：独立 PHY（2 项旧 P1）、多用户 CDL Phase A（3 项旧 P1）、Phase B（原 GUI 与隐私边界）、Phase C（工作台适配与防回归），对照 [REVIEW_CODE_STANDALONE_PHY.md](REVIEW_CODE_STANDALONE_PHY.md)、[REVIEW_CODE_MULTI_UE_CDL_PHASE_A.md](REVIEW_CODE_MULTI_UE_CDL_PHASE_A.md)、[PLAN_MULTI_UE_CDL.md](../plans/PLAN_MULTI_UE_CDL.md) v2.1 与 [REVIEW_PLAN_MULTI_UE_CDL.md](REVIEW_PLAN_MULTI_UE_CDL.md) 第五节。
- **假设负载**：单机桌面 GUI / 工作台 CLI，处理单 UE 至 128UE（~3.7 万物理帧、~3.8 万展开子事件、640 并发接入尝试）真机 PCAP，无多进程共享数据库。
- **只读与禁改核验**：本轮未修改任何业务或测试代码，未读取 `.env` / `.env.bak` / `config/settings.local.json`，未执行 `git` 写操作。禁改文件与红线核对通过：`freqoffset_handle_cpcs_u1632.py`（`2026-04-22`）、`cpcs_cdl/frame_detail_cache.py`（`2026-07-30`）、`nr_log_workbench/core/*`（`2026-12-21 ~ 12-22 上午`）及旧单测均未被本轮触碰；行数红线全部达标（`phy_tool_window.py` 216/220、`pdu_unpacker.py` 263/300、`access_analysis_window.py` 增量 ~15/30 行）。

---

## 一、旧账与四刀核验总览

| 复核块 | 核验结论 | 实测 / 代码证据 |
|---|---|---|
| **第一刀 · 独立 PHY（2 项旧 P1 + 慢任务夹具）** | **通过** | `phy_tool_window.py:L65,71-76,152-165,205-216`：非守护工作/终止线程 + `_stop_proc` 有界 2s/2s 回收 + `_cleanup_temp` 重试；`run_1` 撞名 `FileExistsError` 捕获并恢复 `_busy=False`；`script_path=None` 动态读取 `SCRIPT`，慢任务测试断言实跑 `slow_script.py`。 |
| **第一刀 · Phase A（3 项旧 P1）** | **旧账已平，查出 1 处漏网冲突绕过（见必须修 #2）** | 已成功 UE 的注销/释放命令经 `_resolve_lifecycle_owner` 优先跨生命周期强键命中归 `release_cleanup`，不误杀并行接入 UE；共享流 `(65535, 0)` 双缺摘要和 TMSI 留未决不盲绑；不同 DU 同号 `f1_du_ue_id` 通过 `_extract_f1_du_context` + `_idx_f1_du` 分桶隔离。但 `RRC Reject` 入口漏了冲突校验。 |
| **第二刀 · Phase B（原 GUI 与隐私边界）** | **主体达标，查出 1 处切换 PCAP 死锁（见必须修 #1）** | 快照保存前已调 `strip_sensitive_nas_columns` 剥离 `dedicatedNAS_Message`/`NAS_PDU`，`_is_snapshot_reusable` 校验 `tshark_path` + `tshark_profile_fingerprint` + `unpack_degraded`；`_decode` 独立 `stderr` 排空、退出码 14 截断态经 `_set_status` 保留、缺失 `access_analysis_rules.json` 回退默认配置；`_show_rows` 移除同步插入改走 `_refresh_table_display` + `iid=str(orig_idx)` + `_table_refresh_gen`、`_apply_report_to_rows` 精确读 `event_ownership`、`export_csv` 不写出 `set`/`list`。 |
| **第三刀 · Phase C（工作台适配与防回归）** | **主体达标，查出 1 处拒绝原因码丢失（见必须修 #3）** | 物理帧去重计数、`_releases` 累加 `release_index` 并保留 `sub_index`、局部降级受污染失败仅入 `summary_metrics["access_failure_audit"]` 而可靠失败进 `evidences`/`prompt_digest`、旧 3 元组夹具向后兼容全部核实通过；但真实显式拒绝事件因不在 `associated_events` 内导致协议 cause 丢失。 |
| **第四刀 · 亲跑门禁实测** | **顺序实跑全绿** | 见下表。 |

### 亲跑命令实测记录（Python 3.11.5 / pytest 9.1.1）

| 命令 | 结果 | 备注 |
|---|---|---|
| `python -B -m pytest nr_log_workbench/tests/test_invariants.py nr_log_workbench/tests/test_standalone_phy_tool.py nr_log_workbench/tests/test_multi_ue_cdl_integration.py -v` | **18 passed (63.23s)** | 首次与 `cpcs_cdl` 并行起两个 Tk 进程时 `test_task_dir_file_exists_error_recovers_and_allows_retry` 偶发 Windows Tk `spinbox.tcl` 初始化失败；顺序独立运行 18/18 全绿。 |
| `python -B -m pytest nr_log_workbench/tests/ -q` | **80 passed (106.90s)** | 含全部旧批测试与门禁，0 failed / 0 skipped。 |
| `python -B -m pytest cpcs_cdl/tests/test_multi_ue_128ue_regression.py -v` | **21 passed (80.53s)** | 含 128UE NAS 可见/不可见双模式、单 UE 样本及 Phase B GUI 36,785 行分批渲染回归。 |
| 上游核心单测抽查（`frame_ownership`/`single_emission`/`snapshot_reuse`/`finally`/`deregistration_*`/`pdu_*`/`release_*`/`rrc_reestablishment_*`/`access_analysis_window_*`） | **82 passed (1.61s)** | 34 + 40 + 8，0 failed。 |

---

## 二、必须修（3 项真实 Bug，均已实测复现）

### 1. 解码或接入分析进行中切换 PCAP 会永久锁死主界面按钮与状态
- **位置**：`cpcs_cdl/5G信令解码工具.py:L2564-2590`（`choose_capture` / `_clear_analysis`）、`L2837-2842`（`_decode` `finally`）、`L3735`（`_access_analysis_result`）
- **这是什么**：Phase B 新增了切换 PCAP 时递增 `_decode_generation` / `_analysis_generation` 并终止子进程以废弃旧任务的逻辑。
- **问题与复现**：
  1. `_decode` 运行中（`run_button` 禁用、进度条滚动），点击未禁用的「选择 PCAP…」选新文件 → `choose_capture` 把 `_decode_generation += 1` 但未停进度条也未恢复 `run_button`；旧 `_decode` 退出时因 `decode_gen != self._decode_generation` 跳过 `finally` 的恢复分支 → **`run_button` 永久保持 `disabled`、进度条永久空转**。
  2. `_do_access_analysis` 运行中（`_analysis_running=True`、`run_button` 禁用、协调器处于分析态），点击「选择 PCAP…」→ `_clear_analysis` 递增 `_analysis_generation` 却未清 `_analysis_running`、未通知协调器、未恢复 `run_button`；旧回调在 `L3735` 提前返回，永远走不到 `finally: _analysis_done(gen)` → **`_analysis_running` 永久为 `True`、`run_button` 永久禁用、`DecodeTaskCoordinator._analysis_running` 永久卡死**。
  - **实测输出**：`REPRO_3A: gen_changed=True, run_button_state=disabled`；`REPRO_3B: _analysis_running=True, run_button_state=disabled, coord_running=True`。
- **最小修复**：在 `choose_capture()` 废弃旧任务时，停止 `self.progress`、恢复 `self.run_button.configure(state="normal")`，若 `self._analysis_running` 为真则将其置为 `False` 并调用 `self._task_coordinator.notify_analysis_finished()`（约 6 行），并补 1 条回归单测。
- **不修后果**：用户误点大包后想换包，整个解码工具界面卡死，只能重启程序。

### 2. `RRC Reject` 携带不同 `f1_du_ue_id` 或来自另一 DU 时仍会绕过冲突否决误杀唯一 `PENDING_RRC` 尝试
- **位置**：`cpcs_cdl/access_analysis/correlator.py:L1950-1981`（`_match_reject_to_pending_rrc`，关键在 `L1968-1973`）
- **这是什么**：收到 `RRC Reject` 时把它关联到当前等待 MSG4 的 `PENDING_RRC` 尝试。
- **问题与复现**：`_score_ue_match` 已正确通过 `_attempt_conflicts` 否决跨 DU 或不同 `f1_du_ue_id` 的候选并返回 0 分，导致 `scored` 为空；但 `L1968-1972` 在 `if not scored:` 分支直接对唯一的 `pending_candidates[0]` 做时间窗匹配，**完全没有检查 `_attempt_conflicts(only, ue_key)` 或 `_has_strong_ue_key(ue_key)`**。
  - **实测输出**：帧 1 为 DU1（`assoc=1, f1_du="7"`）的 `RRC Setup Request`，帧 2（+0.05s）为 DU2（`assoc=2, f1_du="7"`）或同 DU（`assoc=1, f1_du="99"`）的 `RRC Reject`，两组实跑结果均为 `explicit_failure_count=1`、A001 被误判在帧 2 `RRC_REJECT`。
- **最小修复**：在 `L1969` 回退前加冲突与强键守卫：`if len(pending_candidates) == 1 and not _has_strong_ue_key(ue_key):` 且 `not self._attempt_conflicts(only, ue_key)`（2 行），并在 `test_multi_ue_128ue_regression.py` 补 1 条跨 DU `RRC Reject` 隔离断言。
- **不修后果**：直接击穿 Phase A P1-3（多 DU 隔离）与方案 v2.1 §3.3「强键冲突一票否决」硬约束，双 DU 场景下另一 DU 的 `RRC Reject` 会误杀正在建链的正常 UE。

### 3. 工作台对真实显式拒绝（如 `Registration reject` / `RRC Reject`）永久丢失协议原因码（被集成测试 mock 掩盖）
- **位置**：`nr_log_workbench/analyzers/signaling_adapter.py:L283-286`
- **这是什么**：将上游 `AnalysisReport` 中的失败尝试转为工作台 `EvidenceItem`（并进入 `prompt_digest`）。
- **问题与复现**：真实 `correlator.py` 在 `_close_with_precise_match` / `_handle_rrc_reject` / `_handle_ue_terminated` / `_handle_release_before_success` 中关闭失败尝试时，**不会**把失败终结帧追加到 `attempt.associated_events`（例如帧 5 `Registration reject, nas_5gmm_cause=7` 时，`associated_events` 仅含帧 `[1, 2, 3, 4]`）。而 `signaling_adapter.py:L284` 只查 `attempt.associated_events` 且按物理帧 `e.frame == frame` 匹配（未用 `access_terminal_event_key`），导致真实跑出的显式拒绝永远查不到终结事件（若同物理帧有更早子事件还会取错子事件），`cause` 恒为 `None`。`test_multi_ue_cdl_integration.py:L172` 因手工构造 `SimpleNamespace` 把 `e_ue2_rej` 塞进了 `associated_events` 而掩盖了该 Bug。
  - **实测输出**：将真实 `analyze_access()` 产出的帧 5 `Registration reject (nas_5gmm_cause=7)` 报告送入 `analyze_signaling_pcap()`，输出 `metrics["cause"] = None`，摘要为 `帧 5 initial_registration 接入失败，reject，原因 注册拒绝`，`prompt_digest` 中 `5GMM=7` 丢失。
- **最小修复**：在 `analyze_signaling_pcap()` 中用 `events` 预建 `(e.frame, getattr(e, "sub_index", 0)) -> e`（及按 `frame` 回退）查找表，优先按 `getattr(attempt, "access_terminal_event_key", None)` 定位终结事件提取 `_cause(event)`，若仍为空则回退读取 `attempt.primary_reason.probable_causes[0]`（约 6 行）；并将集成测试场景 2 改为走真实 `analyze_access()` 或同步验证不塞 `associated_events` 的真实结构。
- **不修后果**：工作台面对真实 5GC/RRC 拒绝抓包时，证据指标与给 LLM 的 `prompt_digest` 丢失关键 `5GMM` / `5GSM` / `NGAP` 原因码，削弱定界准确性。

---

## 三、顺手可删的废代码（非阻塞，全仓 grep 确认零引用）

1. **`nr_log_workbench/analyzers/signaling_adapter.py:L48-56`**（-8 行）：`process = None` 与 `def remember(proc): ...` 仅赋值从未读取（Phase C 改读 `ext.pass1_returncode` 后的残留），可直接删除并省去 `on_subprocess=remember`。
2. **`cpcs_cdl/access_analysis/correlator.py:L747, L2517-2520, L2550-2555` 与 `L2488-2494`**（-17 行）：`self._f1_key_map` 在改为分桶索引后已只写不读；`_close_active_with_failure` 全仓零调用。另 `L2064-2065` 先调 `_create_release_transaction` 再调 `_absorb_to_release_transaction` 会把触发帧重复写入 `tx.evidence_frames` 一次；`L2979-2998`（`_validate_pdu_pairing` 的第二次 `if not ue_match` 强 ID 回退）在有 `matches_exact` 时冗余且漏了 DU 上下文冲突检查。
3. **`cpcs_cdl/access_analysis/pdu_unpacker.py:L151, L165, L168-169`**（手误重复键）：候选元组里连字符键名被各写了两遍（如 `("nas-5gs.5g_tmsi", "nas-5gs.5g_tmsi")`），本意应为 `nas_5gs.*` 下划线兼容键（当前 TShark 4.6.6 使用连字符键不受影响，旧版本 TShark 可能漏提）。
4. **`cpcs_cdl/5G信令解码工具.py:L2138, L2144, L2846-2890, L2899, L3172`**（-50 行，历史残留）：`_cache_detail_json`（45 行）全仓零调用；`_analysis_columns_visible` 与 `_search_anchor_frame` 只写不读。另 `_on_double_click`（`L3079, L3095, L3106`）仍用 `self.status.set(...)` 而非 `self._set_status(...)`，双击帧后会暂时冲掉状态栏上的截断提示（下次单击或搜索才会恢复）。

---

## 四、是否放行明日 Codex 终审

**结论：暂缓放行 — 先修完「必须修」#1、#2、#3（总计约 15 行代码 + 3 条单测）并复跑门禁后，即可放行明日 Codex 终审。**
- 5 项旧 P1 与所有既有门禁测试已真实平账并全绿；本次揪出的 3 项均为已复现的真实逻辑/交互缺陷，修复极小但极易在明日终审被直接打回，提前收口最省事。
- **Lean 估算**：若顺手清理第三节废代码，可净删约 75 行无用代码，不引入任何新抽象或依赖。

**跳过项与必须知晓的风险**：未跑 `cpcs_cdl/tests/` 全量 71 个测试文件（按 Phase A 审计基线已知 `test_real_captures_diagnostics.py`、`test_access_window_maximize.py`、`test_kpi_strip_layout.py` 存在与本轮无关的缺本机抓包/历史路径失败），也未手工点开 GUI 窗口实测视觉排版；此外本机 Windows Python 3.11 并发运行两个 Tk 测试进程时存在 `spinbox.tcl` 偶发初始化竞争，终审复跑 pytest 建议顺序执行。
