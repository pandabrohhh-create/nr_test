# 多用户信令解码 Phase A 代码审计

**❌ 暂缓进入 Phase B。** 128UE 真机的 640 条身份链全部核对正确，纯分析耗时达标。另用合成事件复现三种会改变接入结果或帧归属的错误。只以这三项作为退回理由。

依据 [v2.1 §2–4](../plans/PLAN_MULTI_UE_CDL.md) 与 [终审第五节](REVIEW_PLAN_MULTI_UE_CDL.md)。下文行号相对 `cpcs_cdl/`，AA 指 `access_analysis/`。复现均直接调用当前引擎，复用 `tests/test_multi_ue_128ue_regression.py:54,112,122` 的 `_ev`、`_meta`、`_make_gen_access`，没有修改测试或引擎。

## 必修问题

### 1. 已成功 UE 的注销会被误判成另一 UE 的接入失败

**位置**：`AA/correlator.py:1890–1900,1910–1917,1926–1932,2102–2106`，时间回退见 `1681–1714,1739–1744`。

- 复现：A 用 `_make_gen_access(1,1.0,"1","a",include_pdu=False)` 完成接入。B 用 `(21,1.4,"2","b")` 生成同类流程。B 的 MSG5 在 1.50 s，InitialUEMessage 在 1.52 s。中间 1.51 s 插入帧 24，携带 A 的 RAN/AMF ID 1、UE 主动注销请求，B 的后续帧号顺延。
- 实测：2 次接入仅 1 次成功。帧 24 归入 `A002/access/failure_terminal`，B 被判 `ue_terminated`，随后 B 的桥接未决。仅把帧 24 换成 A 的 ReleaseCommand 时，两次成功但该帧没有归属。
- 根因：先查 pending 且允许时间回退。已收到 MSG5 的 B 处于 IN_PROGRESS，还没有 NGAP ID，因而以时间命中，抢在成功代 A 的精确匹配之前。命令分支又用更严格条件二次匹配，可能两边都不收。
- 修复验收：注销、释放命令及完成先按现有释放事务和跨生命周期的强身份归属裁决。强键未命中不能仅靠时间关闭其他尝试。两种帧 24 均应归 A 的正常 `release_cleanup`，B 接入成功，零未决、零误关。

### 2. 无 NAS 摘要且无完整 TMSI 时仍会凭唯一时间候选强绑

**位置**：`AA/correlator.py:1101–1107,1116–1130`，`_handle_initial_ue_message`。

- 复现：只保留 A 的 MSG3/4/5，MSG5 在 1.10 s。缺 A 的 InitialUEMessage 和 B 的 MSG5。1.18 s 收到 B 的同类 InitialUEMessage（RAN ID 2），两端均缺摘要和完整 TMSI，使用共享流 `(65535,0)`。1.21 s 收到 B 的 Registration reject。
- 实测：`compat_matched=1`、`bridge_unresolved_count=0`，B 的帧 4 被写入 A，帧 5 把 A 错判为拒绝。L1101 注释称仅用于合成兼容，代码没有区分生产输入与夹具。已有“摘要不同”反例通过，覆盖不到两端均缺证据的路径。
- 修复验收：生产提取链缺少两种可验证证据时必须留未决并短路。不得把 B 的 RAN ID 学给 A。若旧接口确需兼容，须显式隔离，不能仅凭字段缺失推定为合成数据。保留原测试断言。

### 3. 不同 DU 的同号本地 UE ID 被当作同一命名空间

**位置**：`AA/correlator.py:42–51,98–108,815–842,855–870,1582–1602,2366–2398`。

- 复现：两个 DU 与同一 CU 建立不同 SCTP 关联，关联号分别为 1、2，两个 DU 的本地 UE ID 均为 7，RRC 初始标识与 CU UE ID 各不相同。帧 1/2 分别为 A/B 的 MSG3，3/4 为 A/B 的 MSG4，5/6 为 A/B 的 MSG5。
- 实测：A 得到帧 `[1,4,6]`，B 得到 `[2,3,5]`，正确值应为 `[1,3,5]`、`[2,4,6]`。F1 DU 桶只用本地数值，两个候选同分时直接选最新代，第一次误绑后学入错误 CU ID。
- 修复验收：用可验证的 DU/接口上下文限定本地 ID 的检索、学习、注销、封存及释放事务匹配。不能跨 DU 用最大代号决胜；上下文不足且多义时保留未决。回归断言每个尝试的帧集合与 SCTP 关联均不交叉，并保留同一 DU 五代复用测试。

## 亲测结果与边界

| 核验 | 实测 |
|---|---|
| 白名单 | 对比上轮上游 SHA-256 基线，只修改 AA 下 `models.py`、`event_extractor.py`、`correlator.py`、`analyzer.py`，新增 `pdu_unpacker.py`（263/300 行）及 `tests/test_multi_ue_128ue_regression.py`。原 GUI、接入窗、详情缓存、旧测试均未变。审计开始时工作台源码与前次基线一致 |
| 新回归 | Python 3.11.5，pytest 9.1.1，`python -B -m pytest tests/test_multi_ue_128ue_regression.py -v`，**14 通过，0 跳过，38.52 s**。含 NAS 可见/不可见、两个单 UE、五代、混合帧、同帧先后与多归属 |
| 旧核心子集 | 直接导入 analyzer、correlator 或 event_extractor 且不依赖外部抓包的 42 份旧测试文件，**115 通过，1.14 s**。未发现旧核心回归或弱化旧断言 |
| 旧全集 | `python -B -m pytest tests/ --ignore=tests/test_real_captures_diagnostics.py --ignore=tests/test_multi_ue_128ue_regression.py -q`，新文件已单跑。两次常规运行均 **265 通过、7 失败**。非全绿，见下 |
| 128UE 独立实跑 | TShark 4.6.6，`extract_signaling_events_unified` 两遍退出码均为 14，保留 36,785 帧、38,019 事件，648 帧拆包成功、0 降级。提取 13.851 s；仅计 `analyze_access(events, meta, config)` 为 **2.447 s**，本次达到 ≤2.5 s 目标 |
| 归属与结果 | `total_attempts=640`、`success_count=640`、`pdu_established_count=640`。失败、未分类、孤儿 PDU、桥接歧义、未决全为 0。真机释放完成事件的 1,024 条归属均为 `release_cleanup/evidence` |
| 独立 NAS 核对 | 另起 TShark 仅取 MSG5、InitialUEMessage 的帧号与两侧 NAS 字段，在内存按原始字节相等建立 640 对唯一帧号真值。逐尝试检查恰好各有一帧，比对帧对集合，**640/640，100%**，错配、遗漏、重复均为 0。未使用引擎自产摘要作真值 |

**非阻塞核验。** `event_extractor.py:313–328,611–630,1012–1042` 的进制分离、按根计数及非零退出日志核对通过。实测日志、警告和报告序列化结果均未命中交叉验证使用的原始 NAS；`ExtractionResult.raw_rows` 仍有 13,061 行带载荷，调用 `strip_sensitive_nas_columns` 后为 0，Phase B 建快照前必须剥离。事件键列表、终点去重、失败混合行隔离与同上下文五代封存的现有用例通过。

**旧集失败归因。** `test_access_window_maximize.py:34,42,74,105,132,176` 硬编码的 `D:\cc\tool\Cpcs_Cdl\ori\5G信令解码工具.py` 缺失；`test_kpi_strip_layout.py:90` 对未修改的接入窗源码查找 `CLR["success"]` 失败。两者均与本次核心 Diff 无关。另一次隔离字节码复跑出现一例 Tk 初始化失败，单独复跑通过。`test_135_pcapng_regression.py:47–52` 缺文件时直接 return，不计作已验证该抓包。

**并发变更说明。** 结束复核时，工作台 `ui/phy_tool_window.py` 和 `tests/test_standalone_phy_tool.py` 于 16:37:30 发生外部变更，内容涉及独立 PHY 的回收与慢脚本测试。无法仅凭目录快照归因于 Phase A，不将其作为本次退回理由。审计期间上游全文件哈希不变，审计方仅新增本报告。
