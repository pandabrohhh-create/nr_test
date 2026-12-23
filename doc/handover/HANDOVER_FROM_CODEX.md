# 5G NR 日志智能诊断工作台 · Codex 交接

2026-12-22 本机源码与离线回归快照。工作目录 `D:\gemini_test\ai_competition\nr_log_workbench`，下文路径相对此目录。

## 1. 项目现状与模块地图

主链路为 `Workbench.launch → cli.run_pipeline → ModuleResult[] → EvidencePack → DiagnosisResult → GuardResult → HTML/JSON`。CLI 和桌面共用调度。独立工具不进入主链路。
以下为非空业务 Python 文件的物理行数，含注释、空行。一般上限 **500**，两个 UI 文件有更严门禁。

| 文件 | 行数 | 入口与职责 |
|---|---:|---|
| `cli.py` | 140 | `main`、`classify_files`、`run_pipeline`。返回 `pack, diagnosis, guard, output`，显式路径按类别覆盖目录扫描结果 |
| `core/schemas.py` | 200 | `Schema.to_dict/to_json`、`EvidenceItem`、`ModuleResult`、`CorrelationGroup`、`EvidencePack`、`DiagnosisResult`、`GuardResult`、`compact_evidences_by_category` |
| `core/time_align.py` | 104 | `parse_timestamp`、`to_utc_iso`、`to_local_str`、`order_rotated_log_files`、`cluster_modules_by_time` |
| `core/correlator.py` | 276 | `build_evidence_pack` 编号、分组、初判、摘要。由 `infer_scenario_and_followups` 判断场景和补证缺口 |
| `analyzers/_common.py` | 70 | `DEFAULTS`、`read_log`、`describe`、`add_evidence`、`save_plot`、`stats_box` |
| `analyzers/signaling_adapter.py` | 176 | `analyze_signaling_pcap`，`_query` 取帧及接入报告，`_releases` 拆帧内多条释放消息 |
| `analyzers/du_drop_analyzer.py` | 397 | `analyze_du_logs`、`_air`、`_draw`。CU 也依赖这里的 `debug_lines`、`record_error`、`emit_errors` |
| `analyzers/cu_health_analyzer.py` | 165 | `analyze_cu_debug_logs` 处理轮转调测，`analyze_cu_stats_log` 对比周期统计 |
| `analyzers/phy_freqoffset_adapter.py` | 127 | `analyze_phy_freqoffset`、`convert_freq_value`。已支持独立调用、配比覆盖、统计和 PNG |
| `analyzers/ping_cdf_adapter.py` | 104 | `analyze_ping_log`，时延、丢包、CDF 和直方图 |
| `ai/prompt_builder.py` | 38 | `build_messages` 生成系统查表卡和证据摘要，`export_prompt_text` 导出文本 |
| `ai/qwen_client.py` | 218 | `load_config`、`diagnose`；`_offline`、`_parse_response`、`AIError` 分别处理规则、响应和安全报错 |
| `ai/hallucination_guard.py` | 62 | `verify_diagnosis` 检查证据编号、帧号/行号/RNTI、单条结论跨组污染 |
| `report/html_exporter.py` | 370 | `export_html_report` 生成自包含 HTML。桌面复用 `shield`、`finding_rows`、`anchors`、`verdict_text`、`action_text` |
| `ui/workbench_app.py` | **450/450** | `Workbench.slots`、`launch/poll/show_result`、`settings`。五个日志槽、工具卡和四个 Tab |
| `ui/standalone_tools.py` | **155/180** | `open_decoder` 独立进程，`PingWindow` 独立窗口，`Preview` 共享图片预览 |

**同级上游**位于 `D:\gemini_test\ai_competition\`。两条信令路径必须分别审查。
- 主诊断临时把 `../cpcs_cdl` 加入 `sys.path`，禁写字节码后导入并恢复状态。调用 `project_runtime.find_tshark()`、`access_analysis.event_extractor.TSharkCapabilities/query_signaling_events`、批量规范化及 `access_analysis.analyzer.analyze_access`。当前上游函数名为 `extract_events`，适配器优先兼容 `normalize_events`。
- 详细解码由 `open_decoder` 用 `sys.executable -B -c` 在 `cpcs_cdl` 下启动子进程。通过 `importlib` 加载 `5G信令解码工具.py`，实例化 `Decoder()`，可预填首个 `capture`，然后进原工具事件循环。不会自动执行分析。
- `../freqoffset_handle_cpcs_u1632.py` 仅为算法参考。工作台复刻纯解析逻辑，不导入或启动原脚本。

## 2. 铁律与门禁

`tests/test_invariants.py` 有四项硬检查。修改前先看实际测试，勿调宽门禁迁就新代码。

1. AST 扫描 `core/`、`analyzers/`、`ai/`、`report/`、`cli.py`，禁止导入 `tkinter`、调用 `plt.show()` 及其别名。图表走 `Figure + FigureCanvasAgg`。
2. 源码、根目录 BAT 和 `config/settings.example.json` 扫描疑似密钥。禁止硬编码、打印凭据或持久化请求头。不得提交 `.env`、`config/settings.local.json`、`outputs/`。
3. 非测试业务 Python 按 UTF-8 文本 `splitlines()` 计数，默认 ≤500 行，`workbench_app.py` ≤450，`standalone_tools.py` ≤180。测试目录不参与行数检查。
4. 子进程导入两个 UI 模块时不得建 Tk 根窗口、进入主循环、解析 DNS 或联网。实例化与事件循环放在显式入口。

`load_config` 的 LLM 覆盖顺序从低到高为 `settings.example.json` → `settings.local.json` → 根目录 `.env` → 进程环境 → 显式 `config`。支持 `QWEN_API_KEY`、`QWEN_BASE_URL`、`QWEN_MODEL`，环境和显式空值忽略。示例模型是 `qwen4-35b`，实际调用看生效配置和响应模型。
分析阈值另走 `_common.DEFAULTS` 读取示例 JSON，适配器接受 `thresholds` 覆盖。LLM 配置合并不负责自动加载本地分析阈值。

## 3. 关键踩坑与隐性约定

**信令与多用户**
- TShark 过滤 `ngap or f1ap or xnap`，`total_frames` 是提取到的信令事件数。尾包截断退出码 14 时只要有有效事件就继续，回调取退出码写入 `warnings`，无事件才报错。
- 一个 SCTP 帧可含多条释放命令。`_releases` 按消息取相邻 Cause，保留帧号和从 1 开始的 `release_index`。标识序列去重后数量与消息数一致才按顺序绑定。
- 若同帧多释放且 `failure_total > explicit_reject_count`，置 `concurrent_packing_detected`。接入总览改用明文计数，只有显式拒绝/失败才告警。失真的 `access_failure` 降为 INFO，保留审计，从场景判断和摘要排除。原状态机失败数不能作真实失败率。
- 同源同类 `single_ue` 默认按严重度保留前 5 条，其余合为一条 `cohort_summary`。累计 `event_count`，缺标识时受影响 UE 数可为空。完整释放锚点在 `summary_metrics["releases"]`，不要拿展示行数统计释放数。

**时间、DU 与 CU**
- 内部 UTC，展示 UTC+8。抓包取 epoch，DU/CU 按 UTC，PHY/Ping 按 UTC+8。轮转排序仅查前 30 行方括号时间，同时间按序号、文件名，缺时间保留序号位置。DU/CU 调测正文逐行单遍跨文件扫描。
- 每段两端各扩展 15 分钟求连通组，组内有不同源才联合。缺时间独立并告警。组内释放匹配还需 ID 相合和 ±2 秒，不能仅凭 NGAP 与 F1AP 标识数值相等跨命名空间关联。
- DU 以 `(rnti, release_seq)` 保存历次释放，允许后到的 F1AP 映射回填。默认 `[释放, 释放+250ms]` 内 HARQ、UL 重传、PUCCH 等计入 `guard_noise_count`，DTX DL 另计 `post_dtx_dl`。两者都忽略，汇总证据的 `event_count` 为两数之和。
- 前 5 秒保留全量统计，末 1.5 秒决定是否持续恶化。恢复要求 CRC 和 SINR 各至少 2 个样本、UL BLER ≤5%、最低 SINR ≥10 dB、无失败和 DTX、已记录 DL BLER 峰值 ≤告警线。早期异常但已恢复标 INFO，原始失败仍可追溯。
- 末段连续 DTX ≥2（相隔 ≤100 ms，正常 DL 反馈打断）、多次失败、RLF/maxRetx、重复高误块率或连续低 SINR 可判严重。精简日志未记录的 SRS、CSI、DL BLER 保持 `None`。
- BSR 或 RB 至少 20 样本，BSR 零占比 ≥80% 或平均 RB ≤8 且未见高 UL BLER 时给出提示。纯调度场景优先 CU 统计，Ping 可选，不要求 PCAP。
- CU 保留首尾差、峰值、回落次数及 `positive_delta = Σ max(本次−上次, 0)`。按相邻快照正增量发现中途异常，承载切换归零不能抹掉告警，正增量也不能当净丢包量。指定位置的 EST/EIF 仅作内部记录。

**模型与展示**
- `qwen4-35b-a3b` 默认思考曾耗尽 1500 Token，导致正文为空。保留 `enable_thinking=False`、`max_tokens=2000`、60 秒超时。首轮 HTTP 400 明确不支持该字段才移除重试，整个调用最多两次。向 UI 只传安全的 `AIError`。
- 离线定界优先持续空口异常、显式拒绝、CU 异常，再考虑 PHY 参考。全部 DU 释放经核实符合预期且没有更高优先级故障时归 `Normal/Expected`。勿用长时段频偏超标推断掉线。
- Tk 使用 `clam`，Tab 固定 `padding=(18,9)`，选中时同 padding、`expand=[0,0,0,0]`。隐藏 IP 用 `Mask.TCheckbutton` 自绘标签和 `✓/□`，避免原生叉号。耗时任务走工作线程、队列和 `after`，控件只在主线程更新。
- 盾牌共用 `shield`。离线按 HIGH 缺口显示“日志待补充/日志判断充足”，AI 按门禁显示“核验完成/结论需复核”。`finding_rows` 按数据源合并告警，编号列在依据小字。

## 4. 验证命令与真机基线

本机 Python 3.11.5、pytest 9.1.1、TShark 4.6.6。项目根目录 PowerShell 实跑，**快测 42 passed / 3.11 秒，全量 66 passed / 49.28 秒，均无跳过**。本轮离线回归未调用真实模型。

```powershell
$py = "$env:LOCALAPPDATA\Programs\Python\Python311\python.exe"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:MPLCONFIGDIR = "$env:TEMP\nr-log-mpl"
$env:PYTEST_ADDOPTS = "-p no:cacheprovider --tb=short --show-capture=no"
& $py -m pytest tests/test_invariants.py tests/test_phy_and_ping.py tests/test_multi_ue_foundation.py -q
& $py -m pytest tests/ -q
```

只读样本根目录 `D:\3.0CHANPIN_CESHI\3.2.2\log\AI\`。异机缺目录会跳过真机项，验收要核对跳过数。

| 目录 | 回归目标与判据 |
|---|---|
| `AI/`（仅当前层） | CLI 默认 6 模块、3 组、3 张图，12 月联合组与 4 月两份 PHY 隔离。七文件测试需显式传 Ping。PHY1 双流范围 −145～290、−128～81 Hz，PHY2 单流 −424～778 Hz。CU 298 个连接快照，PDCP 中途增长应告警 |
| `AI/1ue/` | 飞行模式误判回归。主动注销、无业务超时均正常。第二次末段 UL BLER 0%、最低 SINR 28 dB。收尾 13+8 条，另有 DTX 25+8 条。CU 告警 2 类共 66 次，频偏不得改写主结论 |
| `AI/128ue/` | 逆序传入 DU 586/587，应还原 420 次释放，RNTI 17028 的三代 CU UE ID 为 11、161、310。过滤 5 条，捕获调度超时，最多 25 条证据、1 张图。截断 `test.pcap` 应保留 ≥36000 帧、512 条注销，帧 8136 拆出 5、6、7，信令证据 ≤13 条 |

重点测试见 `test_batch2_analyzers.py`（真实轮转与截断）、`test_batch3_correlator_and_ai.py`（1ue、并发、API 协议）、`test_batch4_cli_and_report.py`（目录与显式 Ping）、`test_batch4_5_followup.py`（恢复、连续 DTX、补证）。均位于 `tests/`。

## 5. 新任务边界与审查分工

Antigravity 负责实施，将方案放入 `doc/plans/`。Codex 只审架构方案和实际 Diff，意见写入 `doc/reviews/`，列出文件位置、风险、复现方式和验收依据。

- **独立 PHY 绘图**。按钮放在 `Workbench.slots()` 第六格“专项独立工具”，窗口放在 `ui/standalone_tools.py`。复用 `PingWindow` 的 Toplevel、临时目录、线程回传、`Preview`、保存与外部打开路径。调用 `analyze_phy_freqoffset(file_path, output_dir=..., tdd_pattern_override=...)`，读取 `chart_paths` 和 `summary_metrics`。保留主诊断 PHY 槽，不走整条诊断链。两文件余量分别为 **0、25 行**，先提取共用展示逻辑，别复制窗口或放宽测试。
- **多用户详细解码**。`D:\gemini_test\ai_competition\cpcs_cdl` 此前只读，当前仍只读。仅在正式方案经过审核并明确授权后，按获批范围解禁。方案需区分原 GUI 与主分析适配器，列明多消息归属、跨协议 ID、重传去重、截断容错、性能及回退。验收保留逐帧列表、协议树、方向图、CSV 和预填入口，并复跑上表样本。

## 6. 已知限制与暂不触碰区

- 现有多消息处理只解决释放拆分与失真告警抑制。上游接入状态机仍按帧关联，`total_attempts`、失败率与 PDU 归属须独立验证。不能用压低告警数证明归属正确。
- PHY 前 5 行识别配比，排除 `PUSCH_FREOFF_LOG_TIME`，先 u32 后 u16 补码，流 2 连续 ≥30 个零判单流。剔零统计、原始采样序号、严格大于 300/500 Hz、单流/双流出图均已有测试。保留这些口径，勿重写解析器。
- 目录扫描只看首层，Ping 仅在独立工具或显式 `--ping` 分析。桌面只有离线和 AI 两种模式，CLI 仍保留 `prompt-only`。不要恢复桌面提单卡、复制摘要按钮或自动导入 Ping。
- `prompt_digest` 硬限制为 2400 字符，未做真实分词计数。门禁验证编号、锚点和跨组引用，不证明每句因果成立。模型模式的原文、请求标识和用量在 `raw_response/api_meta`，离线为空。保留 `bug_draft` 序列化兼容。
- `prompt_export.txt` 始终脱敏，API 由 `mask_ip` 控制。完整证据、诊断 JSON、图表与 HTML 仍可能含现场信息，不得当作脱敏附件。保持 HTML 转义、无外部资源和只读密钥边界。
- 当前工作台目录无 Git 元数据。交付 Diff 应附变更前基线或逐文件差异，不能以同级上游仓库的状态代替工作台状态。
