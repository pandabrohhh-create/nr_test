# 5G NR 全栈日志智能诊断工作台（nr_log_workbench）开发方案

> **目标**：面向「云智软通 AI 提效案例征集（第二期）」打造纯自研、可独立交付、且面向 **Qwen4 35B 中小模型** 深度优化的 5G 日志智能诊断工具。  
> **核心理念**：**“重工程、轻模型”** —— 本地 Python 确定性引擎完成 90% 的日志解析、算术统计、跨网元时间对齐与噪音过滤；Qwen4 35B 仅消费压缩后的编号证据清单（`<1500 Token`），负责跨源证据串联、定界报告撰写与研发 Bug 单草稿生成，并由本地防幻觉门禁兜底核验。

---

## 1. 工程路径与红线约束（Hard Invariants）

1. **项目根目录**：`D:\gemini_test\ai_competition\nr_log_workbench`
2. **上游资产只读红线**：以下已有源码**严禁修改**，仅允许通过适配层导入或复刻其核心纯函数：
   - `D:\gemini_test\ai_competition\cpcs_cdl`（含 `access_analysis/`、`project_runtime.py`）
   - `D:\gemini_test\ai_competition\freqoffset_handle_cpcs_u1632.py`
   - `D:\gemini_test\ai_competition\ping-cdf_5.0.py`
3. **核心层零 UI 耦合**：`core/`、`analyzers/`、`ai/`、`report/` 下所有模块**严禁 `import tkinter`**；所有 Matplotlib 绘图必须使用无头后端（`matplotlib.use("Agg")` 或 `Figure()` OO API，不调用 `plt.show()`）。
4. **Qwen4 35B 防幻觉约束**：
   - 严禁把原始大日志或未聚合明细直接塞给模型；喂给模型的 `evidence_digest` 必须控制在 **1500 Token 以内**。
   - 严禁让模型做加减乘除、百分比换算或时区换算；所有数值、状态标签（`NORMAL`/`WARN`/`CRITICAL`）必须由 Python 预先算出。
   - 模型输出必须是严格 JSON，且所有论证必须引用证据 ID（如 `[E1]`、`[E2]`）；本地 `hallucination_guard.py` 必须拦截不存在的 `E#` 引用和未出现在证据包中的“幽灵帧号/幽灵行号”。
5. **保密与密钥安全**：
   - 默认 OpenAI 兼容接口地址：`https://cn-beijing.maas.qianwenaiapi.com/compatible-mode/v1`
   - 不接入任何海外 AI 服务；API Key 仅从环境变量 `QWEN_API_KEY` 或未入库的本地配置文件 `config/settings.local.json` 读取，**严禁硬编码密钥**。
   - 必须提供**双模式**：`API 直连模式` + `一键导出脱敏 Prompt 模式`（无网/强保密环境可手动复制到合规对话窗）。
6. **真机校验样本路径**（只读，用于集成回归测试）：
   - `D:\3.0CHANPIN_CESHI\3.2.2\log\AI\`
     - `testgnb.pcap`（信令，UTC+8）
     - `gnb_du_20261202T101552_20261221022210_251.yzb.log`（DU 调测，UTC）
     - `gnb_cu_20261202T074944_20261219182718_105.yzb.log`（CU 调测，UTC）
     - `gnb_cu_20261221013638_54.log`（CU 统计，UTC）
     - `phy1_20260422073547_243.ptr.log`（PHY 频偏，1D1S3U，2026-04 独立样本）
     - `phy2_20260422082917_901.ptr.log`（PHY 频偏，7D1S2U，2026-04 独立样本）
     - `ping_28.219_2026-12-21_10_39_38.log`（Ping 时延，UTC+8）

---

## 2. 目标目录结构

```text
D:\gemini_test\ai_competition\nr_log_workbench\
├── SPEC.md                          # 本开发方案
├── requirements.txt                 # 精简依赖（matplotlib, numpy, pandas, pytest; HTTP用标准库urllib或可选openai）
├── cli.py                           # 无头命令行入口（支持单文件/目录批量分析 + 输出JSON/HTML）
├── config/
│   ├── settings.example.json        # 默认配置模板（Base URL、模型名、各模块告警门限）
│   └── .gitignore                   # 忽略 settings.local.json 与 outputs/
├── core/
│   ├── __init__.py
│   ├── schemas.py                   # 统一数据契约（dataclass + JSON 序列化）
│   ├── time_align.py                # UTC/UTC+8 自动对齐 & 同源/异源会话分组
│   └── correlator.py                # 多源证据聚合、跨网元关联、规则预判、35B 证据摘要生成
├── analyzers/
│   ├── __init__.py
│   ├── signaling_adapter.py         # 复用 cpcs_cdl/access_analysis 无头解析 PCAP
│   ├── du_drop_analyzer.py          # DU 掉线/释放切片 + 释放保护窗降噪 + 空口指标图
│   ├── cu_health_analyzer.py        # CU 调测掉线事件 + CU 统计日志增量体检
│   ├── phy_freqoffset_adapter.py    # 频偏解析（u16/u32、单双流、phy1/phy2配比标注、出图）
│   └── ping_cdf_adapter.py          # Ping 解析（含丢包率、P90/P95、CDF+直方图）
├── ai/
│   ├── __init__.py
│   ├── prompt_builder.py            # 5G 故障定界查表卡 System Prompt + 脱敏导出
│   ├── qwen_client.py               # OpenAI 兼容客户端（temperature=0.1, JSON解析容错, Mock支持）
│   └── hallucination_guard.py       # 证据引用校验 + 幽灵帧号/行号拦截器
├── report/
│   ├── __init__.py
│   └── html_exporter.py             # 单文件自包含 HTML 诊断报告（Base64 嵌图 + 一键复制 Bug 单）
├── ui/
│   ├── __init__.py
│   └── workbench_app.py             # Tkinter 5+1 Tab 绿色桌面端
├── tests/
│   ├── test_phy_and_ping.py
│   ├── test_du_and_cu.py
│   ├── test_signaling_and_correlator.py
│   ├── test_ai_guard_and_report.py
│   └── test_real_samples_e2e.py     # 基于真实 7 个样本的离线确定性回归门禁
└── outputs/                         # 运行产物目录（默认不入库）
```

---

## 3. 核心数据契约（`core/schemas.py`）

所有模块通过统一的 dataclass 通信，保证序列化稳定且易于校验：

- **`Severity`** (`Enum`): `NORMAL` | `INFO` | `WARN` | `CRITICAL`
- **`SourceType`** (`Enum`): `SIGNALING` | `DU_DEBUG` | `CU_DEBUG` | `CU_STATS` | `PHY_FREQOFFSET` | `PING`
- **`EvidenceItem`**:
  - `evidence_id: str`（聚合时统一分配 `E1`, `E2`, ...）
  - `source: SourceType`
  - `severity: Severity`
  - `category: str`（如 `access_summary`, `ue_release`, `guard_window_noise`, `air_interface_drop`, `cu_stats_health`, `phy_freqoffset`, `ping_latency`）
  - `timestamp_utc: str | None`（统一转成 ISO-8601 UTC 字符串，便于跨端对齐）
  - `timestamp_local: str | None`（UTC+8 展示时间）
  - `summary: str`（单行中文事实陈述，供 35B 直接阅读，**所有数字由 Python 填好**）
  - `refs: dict[str, Any]`（可溯源锚点，如 `{"file": "...", "frames": [27, 29], "lines": [79894, 80095], "rnti": 17018, "cu_ue_id": 1}`）
  - `metrics: dict[str, Any]`（结构化数值，供规则引擎和 HTML 渲染使用）
- **`ModuleResult`**:
  - `source: SourceType`, `file_path: str`, `status: str` (`ok` / `error`)
  - `time_start_utc: str | None`, `time_end_utc: str | None`, `tz_assumed: str`
  - `evidences: list[EvidenceItem]`
  - `summary_metrics: dict[str, Any]`
  - `chart_paths: list[str]`（无头生成的 PNG 路径）
  - `warnings: list[str]`
- **`CorrelationGroup`**:
  - `group_id: str`（如 `G1_JOINT` 联合时间线 / `G2_STANDALONE_PHY` 独立专项）
  - `is_joint: bool`（是否多源时间重叠可交叉定界）
  - `sources: list[str]`
  - `time_range_local: str`
  - `evidence_ids: list[str]`
  - `rule_preliminary_findings: list[str]`（纯确定性规则给出的初判结论）
- **`EvidencePack`**:
  - `generated_at: str`, `modules: list[ModuleResult]`, `evidences: list[EvidenceItem]`
  - `groups: list[CorrelationGroup]`
  - `prompt_digest: str`（严格 `<1500 Token` 的扁平编号事实清单）
- **`DiagnosisResult` & `GuardResult`**:
  - `DiagnosisResult`: `mode` (`api`/`mock`/`prompt_only`), `model`, `overall_verdict`, `root_cause_domain` (`RF/PHY` | `MAC/DU` | `CU/RRC` | `5GC/NAS` | `Transport/UPF` | `Normal/Expected` | `Insufficient_Evidence`), `confidence`, `findings: list[{title, detail, cited_ids}]`, `next_actions: list[str]`, `bug_draft: {title, severity, phenomenon, evidence_summary, suspected_owner, repro_and_next}`
  - `GuardResult`: `passed: bool`, `invalid_evidence_ids: list[str]`, `ghost_refs: list[str]`（AI 输出了未在证据包中出现的 Frame#/Line#）, `warnings: list[str]`

---

## 4. 确定性解析引擎与跨源关联精确规范（基于真实日志校准）

### 4.1 控制面信令适配器（`analyzers/signaling_adapter.py`）
- **复用方式**：通过 `sys.path` 指向 `D:\gemini_test\ai_competition\cpcs_cdl`，直接调用 `project_runtime.find_tshark()`、`access_analysis.event_extractor`（提取 `SignalEvent`）与 `access_analysis.analyzer.analyze_access()`。
- **降噪要求**：统计总帧数与非 `Measurement Report`/`Paging` 的关键信令帧数；不把周期性 MR/Paging 塞进证据清单。
- **核心输出证据**：
  1. 接入汇总（总尝试次数、成功、失败、未分类、PDU 建立情况）。
  2. 每次关键接入失败或异常释放（提取 `Frame #`、时间、`FlowType`、`FailureCategory`、`Cause`，例如 `Nas=deregister`、`RadioNetwork=user-inactivity`）。
  3. 关键释放事件列表（提取 `UEContextReleaseCommand` / `UEContextReleaseRequest` 帧号、时间戳和 Cause），供跨源关联器与 CU/DU 精确对齐。
- **时区**：`testgnb.pcap` 时间戳按本机 UTC+8 解析，内部同时保留 UTC。

### 4.2 DU 调测日志掉线与空口切片引擎（`analyzers/du_drop_analyzer.py`）
- **日志格式**：`[seq][2026-12-21T02:24:03.860][MODULE][t:n][file:line][LVL][CORE-x]body`（时间戳为 **UTC**）。
- **伪告警过滤（必须内置）**：
  - 忽略 `ys_fapi_task.c:301` 和 `ys_fapi_task.c:304`（它们虽然打了 `[ERR]`，实际是每 2 秒一次的 FAPI 统计打印）。
- **核心锚点定位**：
  - 释放命令到达：`ue_rel_trans::handle_ue_ctx_rel_cmd ueid[(\d+)]`
  - 释放保护窗启动：`EVT_APP_UE_REL_GUARD_TIMER2 ueid[(\d+)]`
  - 跨网元映射：`send_f1ap_ue_rel_req\((\d+):(\d+)\)` → 精确提取 `rnti -> cu_ue_id`
  - UE 删除完成：`rgSCHLvl1CfgRgrUeDel:UE\[(\d+)\]` / `rel_app_ue\((\d+)\)`
  - 接入锚点：`ys_Fapi_UlmHdlRachInd.*PreambleID\[(\d+)\].*TA\[(\d+)\]`
  - 真实空口异常：`RLF` / `maxRetx` / `dl harqFail` / `ul harqFail` / `ul rex fail`
- **核心创新点：释放保护窗防误判规则（Guard Window Noise Filter）**：
  - 对每个释放事件 `t_rel`（`handle_ue_ctx_rel_cmd` 时刻），界定 `[t_rel, t_rel + 250ms]` 为释放保护窗。
  - 落在保护窗内的 `dl harqFail` / `ul harqFail` / `ul rex fail` / `PUCCH CB not found` 标记为 **`post_release_guard_noise`（释放期伴生噪音，非掉线根因）**，单独记一条 `INFO` 级证据，明确说明已过滤多少条伴生 HARQ 报错，防止 35B 误判成空口掉线。
  - **释放前空口体检切片 `[t_rel - 5.0s, t_rel)`**：针对该 `rnti` 提取释放命令前的真实无线质量：
    - `rgSCHLvl1TomCrcInd`: `iMcs`, `sinr`, `rsrp`, `ucAckNack`（计算 UL BLER = NACK / total）, `ta`
    - `rgSCHLvl1UtlDecUciHqInfo`: `dlCurrentBler`
    - `rgSCHLvl1TomDecCsiCriRiLiPmiCqi`: `filter cqi`, `ri`
    - `rgSCHSrsMgrHdlSrsInd`: `SNR1`, `SNR2`, `numLyr`
  - 若释放前 5s 出现 `UL/DL BLER > 20%`、`SINR < 5dB` 或保护窗外连续 `harqFail` / `RLF`，才标 `CRITICAL`（疑似真无线链恶化）；否则标 `NORMAL/INFO`（空口正常，非空口原因释放）。
- **无头出图**：生成掉线/释放前 5s 的 `UL SINR / MCS / BLER` 趋势图（PNG）。

### 4.3 CU 调测 + 统计日志双模引擎（`analyzers/cu_health_analyzer.py`）
- **CU 调测日志（`gnb_cu_*yzb.log`，UTC）**：
  - 流式读取（40MB+ 文件禁止一次性正则全扫爆内存），提取所有 `hdlUeCloseEvt:ueId=(\d+),srvTime\(s\)=(\d+),closeType=([^,]+),closeReason=([^,]+),relReason=(\d+)`。
  - 聚合统计 `SDAP_TX_UE_INACTIVITY_IND_PROCESSED` 次数与时间跨度（绝不逐条刷屏）。
  - 聚合去重 `[ERR]` / `[WRN]`（按 `file:line + 关键事件名` 分组计数，保留首次与末次行号），自动识别已知释放期常见日志（如 `free_egtpu_rx_tunnel`）并降噪标注。
- **CU 统计日志（`gnb_cu_*.log`，UTC）**：
  - 按区块标题解析周期快照（首快照 vs 末快照增量 & 全程峰值）：
    - `UE CONN MGR STATISTICS`：`RRC_SETUP_REQ/CMPL`、`RRC_REEESTABLISHMENT_REQ`、`UE_CONTEXT_RELEASE_CMD`、`PDU_SESSION_RES_SETUP_REQ/RSP`
    - `PDCP TX STATISTICS`：`DROP-INSUF-DBS`、`DROP-TXLST-FULL`、`DROP-INPROC-FULL`、`LOST-PDUS`
    - `SHARED MEMORY STATISTICS`：`OVERWRITE`、`READERR`、`POSTERR`
    - `NGP BUFFER STATISTICS`：`DlLoss`、`UlLoss`、`NO-TUN`、`Leak`
    - `EGTPU UPPER/LOWER TX/RX`：吞吐峰值（Mbps）与业务对端 IP。
  - 任何丢包/溢出增量 `> 0` 标 `WARN/CRITICAL`，全 0 则明确输出一条 `NORMAL` 健康证明证据。

### 4.4 PHY 频偏适配器（`analyzers/phy_freqoffset_adapter.py`）
- 复刻 `freqoffset_handle_cpcs_u1632.py` 确定性逻辑（不修改原脚本）：u32/u16 补码转换、流 2 连续 30 个 0 判定上行单流、剔除 0 值、计算双流统计量。
- **增强点**：
  - 自动读取文件首行 `[phy1]` / `[phy2]`，默认映射子帧配比标签：`phy1 -> 1D1S3U`，`phy2 -> 7D1S2U`（支持参数/UI 覆写）。
  - 提取日志首尾时间戳（如 `2026-04-22T15:35:47.749`），用于时间对齐与异源隔离。
  - 增加可配置频偏门限判定（默认 `|freq| > 500 Hz` 为超标），计算超标点数、占比和最大异常区间，标定 `NORMAL`/`WARN`/`CRITICAL`。
  - 无头输出双流/单流频偏趋势图（PNG）。

### 4.5 Ping 时延适配器（`analyzers/ping_cdf_adapter.py`）
- 复刻 `ping-cdf_5.0.py` 核心逻辑（不修改原脚本），修复并补全：
  - **丢包统计**：兼容 Windows `"请求超时"` / `"Request timed out"` 逐行计数，及 Linux 末尾 `X packets transmitted, Y received, Z% packet loss` 汇总解析。
  - 提取日志起止时间（如 `[BEGIN] 2026/12/21 10:40:10`）与目标 IP。
  - 计算 `sent / received / loss_pct / min / max / mean / median / std / p90 / p95`，按可配置门限（默认 `loss_pct > 1%` 或 `p95 > 50ms` 告警）定级。
  - 无头输出 CDF + 分布直方图（PNG）。

---

## 5. 跨源关联、Qwen4 35B 诊断与防幻觉门禁规范

### 5.1 时间对齐与同源/异源防拉郎配（`core/time_align.py` & `core/correlator.py`）
- **自动时区归一**：PCAP / Ping 按 UTC+8 转 UTC；CU / DU 按 UTC 原值保留；所有展示统一给出 UTC+8。
- **同源判定（关键防幻觉机制）**：
  - 按每个文件的时间跨度 `[start_utc, end_utc]`（允许 `±15 分钟` 容忍窗口）聚类：
  - 时间重叠的模块归入 **联合诊断组（`is_joint=True`）**，执行三端事件对齐（例如用 `timestamp_utc ± 2s` + `cu_ue_id <-> du_rnti` 把 PCAP 帧、CU `hdlUeCloseEvt`、DU `handle_ue_ctx_rel_cmd` 串成同一条联合事件链）。
  - 时间明显不重叠的模块（如 2026-04 的 `phy1`/`phy2` 与 2026-12 的 CU/DU/PCAP）自动隔离为 **独立专项组（`is_joint=False`）**，在喂给 35B 的摘要里显式声明：“以下为独立时间段专项分析，禁止与联合组建立因果关联”。
- **确定性规则初判**：在调用 LLM 之前，由 Python 跑一遍 5G 定界规则表（如释放保护窗降噪判定、正常 Deregister/Inactivity 识别、空口恶化 RLF 识别、CU 统计丢包/溢出检测、频偏超标、Ping 丢包/抖动异常），作为参考标签附在摘要里。

### 5.2 Qwen4 35B 客户端与查表卡 Prompt（`ai/qwen_client.py` & `ai/prompt_builder.py`）
- **接口规范**：
  - 默认 `base_url`: `https://cn-beijing.maas.qianwenaiapi.com/compatible-mode/v1`
  - 请求路径：`POST {base_url}/chat/completions`，标准 OpenAI 格式（`temperature=0.1`、`max_tokens=1500`、优先请求 `response_format={"type": "json_object"}` 并做 Markdown 代码块剥离容错）。
  - 仅使用 Python 标准库 `urllib.request`（零额外 SDK 依赖，打包极简）；支持 `mode="mock"`（无 Key 时用确定性规则模板生成合规结构化结果，便于离线演示与单测）和 `export_prompt()`（一键输出脱敏文本供手动粘贴）。
- **System Prompt 查表卡设计（专为无长思维链 35B 优化）**：
  - 明确指令：禁止重新计算任何数值；禁止跨组（`is_joint=False`）强行关联因果；每条结论必须在 `cited_ids` 中列出对应的 `E#`。
  - 内置 6 条 5G 定界映射卡：
    1. `释放前空口正常 + DU保护窗伴生HARQ报错 + 信令/CU为Deregister或User-Inactivity` → **非故障/预期释放（Normal/Expected）**，禁止误判空口掉线。
    2. `释放前5s BLER飙升/SINR骤降 或 保护窗外RLF/maxRetx` → **空口/无线侧异常（MAC/DU 或 RF/PHY）**。
    3. `PHY 频偏超门限（区分 1D1S3U / 7D1S2U）` → **PHY/射频频偏跟踪异常（RF/PHY）**。
    4. `信令明确 Reject（5GMM/5GSM Cause）且空口正常` → **核心网策略/鉴权/配置（5GC/NAS）**。
    5. `CU 统计 PDCP/SHM/NGP 丢包溢出 或 CU 异常 ERR` → **基站 CU 内部处理/资源瓶颈（CU/RRC）**。
    6. `空口/信令正常 + Ping 高丢包/P95 突刺` → **回传传输/核心网用户面（Transport/UPF）**。

### 5.3 防幻觉门禁（`ai/hallucination_guard.py`）
对模型返回的 JSON 做三项确定性校验，结果直接写入报告顶部徽章：
1. **ID 存在性校验**：检查所有 `cited_ids` 及正文 `[E\d+]` 是否 100% 存在于 `EvidencePack.evidences`。
2. **幽灵锚点校验**：用正则扫描模型文本中出现的 `Frame\s*#?\d+`、`Line\s*#?\d+`、`L\d+`、`RNTI\s*\[?\d+\]?`，核对是否全部出现在对应证据的 `refs` 白名单中；若模型凭空编造帧号/行号，立即标红记入 `ghost_refs` 并置 `passed=False`。
3. **跨组污染校验**：若某条 `finding` 同时引用了 `G1_JOINT` 和 `is_joint=False` 独立组的证据 ID，触发跨时段拉郎配告警。

### 5.4 单文件自包含 HTML 报告（`report/html_exporter.py`）
- 现代清爽工程风（高对比度卡片 + 状态徽章：`NORMAL` 绿、`WARN` 橙、`CRITICAL` 红、`GUARD PASS/FAIL` 盾牌）。
- 图表全部以 Base64 内嵌，发邮件/贴 Jira/演示单文件随处可开。
- 包含 5 个区块：头部总览与防幻觉校验状态 → AI 联合定界结论 & **一键复制研发 Bug 单草稿** → 跨源时间线与同源/异源分组表 → 证据溯源明细表（`E1..En`） → 各专项高清可视化图表（DU 空口切片、PHY 频偏、Ping CDF）。

---

## 6. 多用户高并发场景扩展规范（基于 `128ue` 真实样本校准）

新增真机回归样本目录：`D:\3.0CHANPIN_CESHI\3.2.2\log\AI\128ue\`
- `gnb_du_20261217T204116_20261221021553_586.yzb.log`（44.38 MB，UTC `02:15:43.227 -> 02:21:05.028`，260 次释放）
- `gnb_du_20261217T204116_20261221022105_587.yzb.log`（16.89 MB，UTC `02:21:05.028 -> 02:21:54.378`，160 次释放，与 `_586` 无缝轮转衔接）
- `test.pcap`（7.68 MB，36,785 条 NGAP/F1AP 帧，640 次 RRC Setup，512 次 `Nas=deregister`，尾部截断导致 `tshark` 退出码 `14`）

### 6.1 底座契约与时间层升级（Batch 1 补充）
1. **多文件轮转支持（`core/schemas.py` & `core/time_align.py`）**：
   - `ModuleResult` 保持 `file_path: str` 向后兼容，新增 `source_files: list[str] = field(default_factory=list)`（当仅单文件时默认含 `[file_path]`；多文件轮转流式拼接时记录按时间排序的全部文件路径）。
   - `core/time_align.py` 新增 `order_rotated_log_files(paths: Sequence[str | Path]) -> list[Path]`：依据日志文件名中的时间戳/轮转序号（如 `_586.yzb.log` -> `_587.yzb.log`）或文件首行有效时间戳做确定性升序排序，供 DU/CU 跨文件无缝流式读取，避免在文件边界（如 `02:21:05.028`）丢失释放保护窗或割裂 UE 上下文。
2. **多 UE 聚合与证据防爆仓契约（`core/schemas.py`）**：
   - `EvidenceItem` 新增可选聚合字段（带默认值，向后兼容）：
     - `scope: Literal["single_ue", "cohort_summary", "system"] = "system"`
     - `affected_ue_count: int | None = None`
     - `event_count: int = 1`
   - **防 35B 爆仓硬规则**：当单模块同类事件超过 `max_detail_items`（默认配置 `5`）时，禁止按 UE 逐条吐出上百条 `EvidenceItem`，必须折叠为 **1 条群体汇总证据（`scope="cohort_summary"`）+ 最多 Top-K（默认 3～5 条）最严重代表性异常样本**，保证 128UE 场景下 `prompt_digest` 依然严守 `<1500 Token`。
3. **默认配置补齐（`config/settings.example.json`）**：
   - 在 `thresholds` 下新增多 UE 与 DU/信令通用门限：`max_evidence_detail_per_category: 5`、`du_guard_window_ms: 250`、`du_pre_release_window_s: 5.0`、`du_ul_bler_warn_pct: 10.0`、`du_ul_bler_critical_pct: 20.0`、`du_sinr_warn_db: 5.0`。

### 6.2 Batch 2 算法适配红线（供后续信令与 DU 模块直接遵守）
1. **DU RNTI 复用代际隔离**：高并发压测中同一 RNTI 会在几十秒内复用（实测 `17028` 于 `02:19:33` 对应 `cu_ue_id=11`，于 `02:20:22` 复用为 `cu_ue_id=161`）。DU 分析器必须以 `(rnti, release_seq)` 作为事件键，严禁 `dict[rnti, ...]` 覆盖历史释放。
2. **DU 精简日志级别优雅降级**：高并发日志通常关闭 `MAC_DL_ACK` / `MAC_UL_SRS` 打印（实测 `srs=0, csi=0, dlbler=0`，仅保留 `rgSCHLvl1TomCrcInd`）。缺失的空口维度必须标 `not_logged` 并优雅降级，不得报错或误判 0 值。
3. **DU 多用户高频错误去重与真异常突出**：对批量高频的协议/事务报错（如 `APP_UE_MISSING_IE_HNDL`、`APP_UE_RRC_CONT_NULL`、`APP_UE_TRANSACTION_NOT_SUPPORTED`）按 `(file:line, error_tag)` 折叠统计频次与涉及 UE 数；同时精准捕获低频但致命的调度卡顿（如 `RgSchLvl1InfStartInd handl timeout`）。
4. **截断 PCAP 容错**：`signaling_adapter.py` 必须接受 `tshark` 因尾包截断返回的非零退出码（如 `14`），只要 stdout 有有效帧就继续执行 `access_analysis`，并将截断信息记入 `ModuleResult.warnings`。
