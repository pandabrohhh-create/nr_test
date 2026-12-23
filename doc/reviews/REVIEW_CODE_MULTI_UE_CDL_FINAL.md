## 必修问题

**多用户 CDL 暂缓合入。** 本轮复现两处 P1，分别改变释放诊断和导出数据归属。下列路径均相对项目父目录。

### P1 A · 同号的不同 UE 被判为同一终端主动注销

**位置**　`nr_log_workbench/core/correlator.py:15–20,75–89,96–99,108–112`（可见明细与结论），`:23–30,44–64,81–84`（全量反查）。`nr_log_workbench/analyzers/signaling_adapter.py:97–110,213–222` 生成的释放记录保留各自的协议 ID，未提供接入尝试归属。

**复现**　用合成证据调用真实的 `compact_evidences_by_category(..., 5)` 和 `build_evidence_pack`。DU 释放为 NORMAL、RNTI 17001、CU ID 1。帧 101 的 A001 仅有 `cu_ue_id=1`，没有原因。1 秒后帧 202 的 A002 仅有 `ran_ue_ngap_id=1` 和 `Nas=deregister`。两者没有同一 UE 的桥接证据。A001、A002 是复现输入中的不同尝试标记。

- **明细可见**时，`_ue` 仅返回数值字符串。A001 的出现让同号 A002 留在 `near`。实际输出以 `[E3][E1][E2] UE 1（RNTI 17001）主动发起注销` 开头。
- **Top-5 折叠**时，前置 5 条同级无关释放，A001 和 A002 都退出明细。全量反查用 A001 设置 `has_anchor`，再合并 A002 的 `ngap_reasons`。实际仅引用 `[E7]` 就输出同一注销结论。
- 两条路径均把 DU 的 `expected_release` 写为 `True`，判为“非空口掉线”，且注销结论进入 `prompt_digest`。仅将 A002 的 RAN ID 改为 2，两条路径均返回证据不足，不设置该标记。只保留同号 NGAP、移除 A001 时没有联合结论。

**最小修复**　可见明细与全量反查统一按标识类型匹配。仅当有可信归属能把该条 NGAP 释放映射到目标 CU UE 和同一接入代次时才采纳其原因。没有映射时只用直接匹配的原因，原因缺失则保留不确定结论。为两条路径补同号异 UE 反例和已证实同 UE 正例。`nr_log_workbench/tests/test_multi_ue_cdl_integration.py:434–442,462–470` 现有 UE 9 正例只提供同值和同窗，应补真实关联依据，保留 UE 99 反例。

### P1 B · 切换抓包后可用新包名导出旧包数据

**位置**　`cpcs_cdl/5G信令解码工具.py:2564–2594` 切包并清分析，`:2378,3319` 提供导出入口，`:3929–3953` 以当前路径生成文件名并写出 `self.rows`。

**复现**　在真实 Tk `Decoder` 中用 `_show_rows` 加载 `old.pcap` 的一条合成行（帧 731、消息 `OLD_ONLY`），模拟分析中切换，文件对话框返回 `new.pcap`，不重新分析，直接调用 `export_csv` 并接受默认文件名。实测按钮恢复为 `normal`，窗口与协调器运行标记均为 `False`，但 `len(self.rows)=1`、表格仍有 iid `0`、帧索引仍为 `{731: [0]}`。回读临时目录中的 `new_5g_signaling.csv`，唯一数据行仍是帧 731、`OLD_ONLY`。清空分析列未清除原始行。

**最小修复**　确认选中新文件时，在取消旧批次后同步清空行、表格、帧索引、可见行、选择与搜索状态，可复用 `_show_rows([])` 的空表路径并更新待分析提示。新结果到达前让导出命中现有空数据分支。回归需先加载旧行再切包，断言表格与索引为空、导出不创建文件，新分析后只导出新行。取消选包时应保留原结果。

## 亲测结果表

| 核验项 | 结果 | 本轮证据 |
|---|---|---|
| A 明细与折叠 | 业务缺陷，必修 | 两种输入均误判主动注销，改号对照均不再误判。 |
| B 切包导出 | 业务缺陷，必修 | 真实 CSV 回读确认新文件名包含旧帧。未额外解码 128UE。 |
| 工作台全量 `nr_log_workbench/tests` | 首跑 83 通过、1 环境失败，131.65 秒。单例补跑通过，1.02 秒 | `test_batch4_cli_and_report.py:29` 的 `test_env_priority_and_no_leaks` 写临时假数据时，审计隔离脚本因 Windows 长短路径差异误拦。经用户授权统一临时路径后，仅补跑该项。共 84 个用例均取得通过结果。 |
| 上游 `cpcs_cdl/tests/test_multi_ue_128ue_regression.py` | 首跑 23 通过、1 环境失败，73.94 秒。单例补跑通过，1.55 秒 | L1028 的 `test_phase_b_gui_mixed_ownership_exact_filter_iid_double_click_and_csv` 在 Tk 根窗初始化时无法读取 `auto.tcl`。仅补跑该项，共 24 个用例均取得通过结果。 |
| 运行条件与范围 | 串行执行 | PowerShell、Python 3.11.5、pytest 9.1.1、`PYTHONDONTWRITEBYTECODE=1`、`python -B -m pytest … -q`。屏蔽项目真实敏感配置，禁用 pytest 缓存。未重跑整套，未另跑可选上游旧核心集。 |
| 独立 PHY 与不变量 | 通过 | `nr_log_workbench/ui/phy_tool_window.py` 216/220 行。退出回收、目录冲突重试、慢脚本实参断言均通过，详见独立报告二次复核。 |
| 拆包时间与桥接 | 通过 | `cpcs_cdl/access_analysis/pdu_unpacker.py:77–94,223–229` 共 286/300 行，优先使用 Pass 1 时间并支持 ISO 纳秒字符串。上游回归 L808–825、835–843、888–908、1412–1428 验证 38,019 个事件时间戳、帧 8036 子事件、648 帧拆包及 NAS 可见和不可见两种模式各 640 次摘要桥接。 |
| 跨 DU 拒绝隔离 | 通过 | `cpcs_cdl/access_analysis/correlator.py:866–879,1962–1973` 限制唯一候选时间回退。上游回归 L1389–1409 的跨 DU 同号、同 DU 异号两例均为 0 次显式失败，拒绝帧未归属。 |
| 快照、渲染、切包解锁 | 旧项通过，导出另见 B | `cpcs_cdl/5G信令解码工具.py:3544–3551` 在构造快照前调用 `strip_sensitive_nas_columns`。L2897–2919、3823–3860 每批 500 行，按原下标字符串设置 iid。L2569–2578 恢复按钮、停止进度并通知协调器。36,785 行回填与换包回归通过。 |
| 局部降级及真实拒绝原因 | 通过 | `nr_log_workbench/analyzers/signaling_adapter.py:274–312,323,344` 优先按终结事件键取原因。集成测试 L205–219、323–391 验证受污染 A001 仅入 `summary_metrics["access_failure_audit"]`，可靠 A002、A003 进入证据，帧 30 不入摘要。真实关联器产生的拒绝保留 `5GMM=7` 至指标和摘要。 |
| AI 输出契约 | 通过 | `nr_log_workbench/ai/prompt_builder.py:6–20` 不要求 `bug_draft`，`qwen_client.py:131–138` 缺失时回填空字典，`hallucination_guard.py:56–58` 拦截跨组总体结论。集成测试 L473–529 验证缺字段、错误类型及 `overall_verdict` 同引 E1、E4。 |
| 只读红线 | 本轮未变 | 两文件审计前、首跑后、补跑后 SHA-256 和纳秒修改时间均一致。原脚本 `freqoffset_handle_cpcs_u1632.py` 为 `b1e2d5c4fa797012ac129c49ad77e8ef2d4484303b2f8cbc03542a3e5cc249c9`，`cpcs_cdl/frame_detail_cache.py` 为 `2839167a43f7330464b68a7dab6d0d71aeb9c4f84e69076fc1eb81c2a944acc7`。 |

## 非阻塞观察

1. `cpcs_cdl/access_analysis/pdu_unpacker.py:223–227` 在两个时间来源均不可解析时仍回退到 `0.0`。本轮 128UE 样本未命中该分支，不能据此保证任意损坏输入都不会出现 1970 年时间。
2. 两个红线文件所在目录均无可用 Git 基线，未改动结论仅覆盖本轮审计区间。

## 二次复核结论

**暂缓合入。P1 B 已闭合，P1 A 的单包场景已通过，仍有一处跨包误判必须修复。** 本轮仅追加本节，未修改业务或测试代码。

### P1 A · 不同抓包复用尝试编号时仍串原因

- **已通过的范围。** `nr_log_workbench/analyzers/signaling_adapter.py:200–211,227–237` 按帧与子索引提取唯一归属，写入明细和全量记录。复用上轮输入，同一包内 A001 的 CU ID 1 与 A002 的 RAN ID 1 相隔 1 秒，明细可见和 Top-5 折叠均返回证据不足，不设置 `expected_release`，摘要无主动注销。两条记录同属 A001 时，即使 RAN ID 改为 77，两条路径仍正确判定主动注销。无归属反例也通过。
- **剩余必修项。** `nr_log_workbench/cli.py:61–69` 支持多个 PCAP 各自生成信令模块。`cpcs_cdl/access_analysis/correlator.py:714,824–826` 的尝试编号由实例计数器生成。`nr_log_workbench/core/correlator.py:338–342` 将同组模块交给规则，L34–37、49–67 和 L89–98 用同一集合匹配所有模块的裸 `attempt_id`，L112–115 因而可能误判正常释放。
- **独立复现。** 将两个合成信令模块与 NORMAL 的 DU 释放（CU ID 1，RNTI 17001）送入真实 `build_evidence_pack`。独立抓包 `first.pcap` 帧 101 只有 CU ID 1、A001、无原因，`second.pcap` 帧 202 是另一个 UE，只有 RAN ID 77、A001、`Nas=deregister`，晚 1 秒。两个包没有关联依据。明细可见时输出 `[E3][E1][E2]` 主动注销。每包前置 5 条无关明细后输出 `[E13]` 主动注销。两次均错误设置 `expected_release=True` 并写入摘要。仅把第二包的编号改成 A002，两次均回到证据不足。
- **最小修复。** 将可见明细与全量反查的匹配键统一为（来源信令模块标识，尝试编号），仅在同一模块内采纳该尝试的 NGAP 原因。可用组内模块序号并通过证据 ID 关联明细，避免只用文件名区分同名抓包。补两条跨包同编号反例并保留单包同编号正例。

### P1 B · 切包与导出通过

`cpcs_cdl/5G信令解码工具.py:2564–2583,2899–2927,3931–3935` 在确认后调用空表刷新。真实 Tk 窗口加载合成行后，取消选包保留旧帧 731、表格与帧索引。确认切包后行数为 0，表格、帧索引、可见下标、已插入项和搜索匹配均为空，导出未请求保存路径、未写旧帧。模拟新包分析结果回填后，实际回读 `new_5g_signaling.csv` 仅有帧 808、`NEW_ONLY`。上游回归 L1431–1496 另以新帧 888 验证通过。

### 定向门禁与变更边界

| 核验项 | 结果 |
|---|---|
| 工作台指定三文件 | Python 3.11.5、pytest 9.1.1，27 通过，59.96 秒。真机 AI/ 的 RNTI 17020 正常释放、1ue/ 的恢复与正常定界、128ue/ 的 RNTI 17018 主动注销及 PHY 时段隔离均通过。 |
| 上游 128UE 回归 | 串行首跑 24 通过、1 环境失败，78.02 秒。L1028 创建 Tk 根窗时无法读取 `altTheme.tcl`。仅补跑 `test_phase_b_gui_mixed_ownership_exact_filter_iid_double_click_and_csv`，1 通过，1.66 秒。两组共 52 项均取得通过结果，未重跑整套。 |
| 白名单 | 以上轮报告追加前的原修改时间 2026-12-23 11:23:57 为界，定点核对项目父目录、两项目根目录和相关源码、测试目录的 Python 文件修改时间，仅五个白名单文件在 11:30:59 更新，即工作台的 `signaling_adapter.py`、`core/correlator.py`、`test_multi_ue_cdl_integration.py` 及上游的 `5G信令解码工具.py`、`test_multi_ue_128ue_regression.py`。无可用 Git 基线，不能据此证明全仓字节级排他性。 |
| 红线 | 原频偏脚本与 `frame_detail_cache.py` 的 SHA-256、修改时间均与上轮一致。独立 PHY 窗口、测试、工作台入口及不变量测试的修改时间均早于上轮报告，本轮前后哈希一致。独立 PHY 缺上轮完整哈希基线。 |

## 三次复核结论

**最终通过，可合入。** P1 A 跨包尝试编号碰撞已闭合，P1 B 维持二次复核通过结论。本轮未发现新增必修问题。

- **变更范围。** 以上轮报告修改时间 2026-12-23 11:42:31 为界，核对工作台 146 个和上游 109 个文件的修改时间，仅 `nr_log_workbench/core/correlator.py` 和 `nr_log_workbench/tests/test_multi_ue_cdl_integration.py` 更新，`cpcs_cdl/` 未见更新。原频偏脚本、`frame_detail_cache.py`、独立 PHY 窗口及测试、上游解码器及 128UE 回归文件的 SHA-256 均与上轮一致。时间核对排除了版本库元数据、虚拟环境、缓存及敏感配置，未做全目录历史哈希比对。
- **跨包反例 6/6 通过。** `core/correlator.py:32–40,59–70,76–77,94–105` 按来源模块序号与 `attempt_id` 联合匹配。通过真实 `build_evidence_pack` 输入两个独立合成信令模块，均用 A001。第一包帧 101 只有 CU ID 1，无原因。第二包帧 202 晚 1 秒，RAN ID 77，原因为 `Nas=deregister`。异名、不同目录同名、模块路径字符串也相同三组分别测试明细可见和 Top-5 折叠。六次均判证据不足，未置 `expected_release`，摘要无主动注销。
- **单包正例 2/2 通过。** 将上述两条释放置于同一信令模块并保持 A001，明细和折叠两条路径均识别主动注销，正确设置 `expected_release=True` 并写入摘要。
- **定向门禁一次通过。** Python 3.11.5、pytest 9.1.1，按指定组合执行 `test_invariants.py`、`test_batch3_correlator_and_ai.py`、`test_multi_ue_cdl_integration.py`，29 项通过，0 失败，0 跳过，用时 57.84 秒。仅追加本节，未修改业务或测试代码。
