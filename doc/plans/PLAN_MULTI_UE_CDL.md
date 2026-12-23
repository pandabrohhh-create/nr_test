# 多用户 5G 信令详细解码（`cpcs_cdl`）优化方案 v2.1（闭合 v2.0 六项复审阻断点）

- **状态**：v2.1 终审版，待 Codex 仅核对六项阻断点后放行（审查记录见 `doc/reviews/REVIEW_PLAN_MULTI_UE_CDL.md`）
- **方案修订**：Gemini（全面闭合 v2.0 复审提出的全部 6 项阻断点）
- **计划实施方**：Antigravity（复审放行并获人工确认后按 Phase A → B → C 实施）
- **总原则**：**归属正确性第一，成功率和性能指标排在归属正确性之后**；所有跨接口桥接必须基于可验证协议证据，严禁靠“最近时间”盲猜污染索引。

---

## 1. 校准后的真机基线与核心缺陷（闭合 P0-1）

### 1.1 `128ue/test.pcap` 协议层实测基线
- **物理帧与协议 ID**：TShark 4.6.6 过滤 `ngap or f1ap or xnap` 后共 **36,785 个物理帧**（尾包截断，退出码 **14**）。640 个 MSG3 的 `f1_du_ue_id`、640 个 MSG5 的 `f1_cu_ue_id`、640 个 `InitialUEMessage` 的 `ran_ue_ngap_id` 均为 **640 个互异值（0..639）**——本抓包并非“5 轮复用 0..127”（那是 DU 日志的 RNTI 复用，不等于 PCAP 接口 ID 复用）。**同 ID 五代复用（含 ID `0`）由合成夹具独立强制覆盖**。
- **多 PDU 打包分布**：`count(ngap.NGAP_PDU) > 1 or count(f1ap.F1AP_PDU) > 1` 命中 **648 个物理帧、共 1,882 个 NGAP PDU**（单帧 2/3/4/5/6/7/9 个 PDU 分别为 346/172/24/82/2/21/1 帧，#40970 含 9 个；10 帧内部 RAN ID 去重后仅剩 1 个）。仅替换此 648 帧后总事件数为 **38,019**；两个单 UE 样本（`AI/testgnb.pcap`、`AI/1ue/testgnb.pcap`）命中 **0 帧**。
- **强桥接证据实测**：正常用户配置下，MSG5 的 `nr-rrc.dedicatedNAS_Message` 与 `InitialUEMessage` 的 `ngap.NAS_PDU` 在本包中各有 640 个非空互异值，**640 对逐字节完全相等**（转发间隔 0.164～12.476 ms）。
- **解码配置边界**：正常 Wireshark 偏好配置下 NAS 明文可见（#69/70 有 `0x5e,0x41`，#694 第 2 PDU 有 SM Accept）；无偏好配置时 NAS 字段可能缺失，但 640 个 `PDUSessionResourceSetupResponse` 仍可见。验收必须固定 TShark 路径/版本/配置与 decode-as，分别验证 **NAS 可见** 与 **NAS 不可观测** 两种模式，且区分 NAS 证据、资源响应与最终投影，不得仅凭计数推定全部身份链正确。

---

## 2. 修订后的调用链、事件键传播表与白名单

### 2.1 统一提取与拆包调用链（闭合 P0-4）
双端（原 GUI 与工作台）统一收口到 `event_extractor.extract_signaling_events_unified(tshark_path, pcap_path, decode_rules, capabilities, on_subprocess) -> ExtractionResult`：

```text
[原 GUI: 5G信令解码工具.py::_do_access_analysis] ──┐
                                                  ├─→ event_extractor.extract_signaling_events_unified()
[工作台: signaling_adapter.py::_query]           ──┘        │
                                                            ├─ Pass 1: query_signaling_events (-T fields + 实际 decode_rules)
                                                            │          → 保留 pass1_returncode / warnings / 候选多PDU帧集（按总根数 >= 2）
                                                            ├─ Pass 2: 仅候选非空时调用 pdu_unpacker.unpack_multi_pdu_frames()
                                                            │          (沿用完全相同的 decode_rules + on_subprocess 注册/超时)
                                                            │          → 校验每候选帧 (frame, pdu_count, 子事件完整性)
                                                            │          → 合格才整帧替换；失败/残缺保留原行并标 unpack_state="unpack_failed_mixed"
                                                            └─ 规范化输出: list[SignalEvent] + ExtractionDiagnostics
```
- 保留旧接口 `query_signaling_events`、`row_to_signal_event`、`extract_events` 向后兼容既有 71 个测试文件。
- **安全与隐私**：清理 `query_signaling_events` 非零退出日志，**严禁打印 stdout 前 20 行（含 NAS 字节）或完整命令行**，仅记退出码、帧计数与截断 stderr 摘要；在 GUI 构造 `ParsedCaptureSnapshot`（`5G信令解码工具.py:L3334-3342, L3443-3447`）保存 `raw_signaling_rows` 前，**必须剥离 `nr-rrc.dedicatedNAS_Message` 与 `ngap.NAS_PDU` 两列原始 NAS 字节**。
- **快照失效契约**：`ParsedCaptureSnapshot` 缓存校验键必须包含 `pcap_fingerprint`、`decode_rules`、**`tshark_path`**、`tshark_version`、**`tshark_profile_fingerprint`**（Wireshark 用户配置目录/偏好文件指纹，确保同版本切换 NAS 可见性时必然失效重提取）、`unpacker_version` 与 `unpack_degraded` 标记；降级快照不得冒充精确结果复用。

### 2.2 事件键 `(frame, sub_index)` 传播表（闭合 P0-5）

| 模块 / 字段 | 兼容保留（不破坏旧测） | 新增 / 升级契约 |
|---|---|---|
| `models.SignalEvent` | `frame: int` 及全部既有字段 | 尾部追加 `sub_index: int = 0`、`nas_payload_digest: str | None = None`（仅内存 SHA-256 摘要，不存明文 NAS 字节）、`rrc_5g_s_tmsi_part1: str | None = None`、`rrc_establishment_cause: str | None = None`、`nr_cgi: str | None = None`、`unpack_state: Literal["single_pdu", "unpacked_ok", "unpack_failed_mixed"] = "single_pdu"`（统一三态，删除零散布尔命名冲突） |
| `models.AccessAttempt` / `RadioRecoveryEvent` | `evidence_frames: list[int]`、`post_access_observation_frames: list[int]`、`access_terminal_frame: int | None` | 另存有序事件列表 `post_access_events: list[SignalEvent]` 与精确终点事件键 `access_terminal_event_key: tuple[int, int] | None`（不再在 `finalize_success` 里压扁成去重整数帧号） |
| `models.AnalysisReport` | `frame_ownership: dict[int, FrameOwnership]`（物理帧代表项，按确定性排序键 `(role_priority DESC, sub_index ASC, owner_kind ASC, owner_id ASC)` 决胜，其中 `role_priority`: `failure_terminal > success_terminal > start > release_cleanup > evidence > orphan`） | 内存新增 **`event_ownership: dict[tuple[int, int], list[FrameOwnership]]`**（明确为归属记录列表，彻底消除单值与多归属冲突）；`to_dict()` 显式序列化为 `"frame:sub_index"` 键对应的列表或记录数组，**禁止直接序列化 tuple 键** |
| `models.PduMessageEvidence` / `ResourceEvidence` | `frame: int` | 追加 `sub_index: int = 0`，配对时序比较全面改用 `(frame, sub_index)` |
| `correlator._mark_frame_ownership` | 同上 | 对同一 `(frame, sub_index)` 列表按 `(owner_kind, owner_id)` 去重并按角色优先级升级（如 `evidence -> success_terminal/failure_terminal`），允许恢复与接入共存于同一事件归属列表；若 PDU 严格匹配失败转 orphan，必须从该事件归属列表中精准移除此前误写的 `("access", attempt_id)` 项 |
| `analyzer.py` | 对外签名 `analyze_access(events, capture, config)` 不变 | 按 `(e.frame, e.sub_index)` 排序；预建 `attempt_id -> events` 映射精确回放，禁止取同帧首事件或 `O(N×A)` 重复全表扫描 |
| `FrameDetailCache`（明确本期边界） | 保持整数物理帧键与缓存格式不变 | **本期明确不修改 `frame_detail_cache.py`，GUI 双击详情仅承诺物理帧跳转与现有展示，不承诺逐子 PDU 详情树展开** |

### 2.3 修订后的文件白名单（Phase A / B / C）

| 阶段 | 文件 | 职责与边界 |
|---|---|---|
| **Phase A** | `cpcs_cdl/access_analysis/models.py` | 补 `sub_index`、`nas_payload_digest`、`rrc_5g_s_tmsi_part1`、`rrc_establishment_cause`、`nr_cgi`、`unpack_state`、`post_access_events`、`access_terminal_event_key`、`event_ownership: dict[tuple[int, int], list[FrameOwnership]]` 及安全 `to_dict()` |
| **Phase A** | **新增** `cpcs_cdl/access_analysis/pdu_unpacker.py` | 有序重复键 JSON 解析器 + 子 PDU 独立字段/消息/Cause/NAS（含 F1 MSG5 `dedicatedNAS_Message` 与 NGAP `NAS_PDU`）提取 + 候选帧完整性校验（≤300 行） |
| **Phase A** | `cpcs_cdl/access_analysis/event_extractor.py` | `_pick_int` 显式 `0x` 十六进制/十进制分离；新增 `nr-rrc.dedicatedNAS_Message`/`ngap.NAS_PDU`/`nr-rrc.establishmentCause`/`ngap.RRCEstablishmentCause`/NR-CGI 能力与内存 SHA-256 摘要；分离 `nas_5g_tmsi` 与 `rrc_5g_s_tmsi_part1`；提供 `extract_signaling_events_unified`；删除非零退出日志行内容打印 |
| **Phase A** | `cpcs_cdl/access_analysis/correlator.py` | 证据驱动桥接（强制先于通用 TMSI 匹配）、全入口强键互斥与共享 SCTP 流保护、分桶哈希索引、新代即时封存与成功后正常释放事务、短路已消费显式失败、事件键回放与终点帧同帧 PDU 按键去重 |
| **Phase A** | `cpcs_cdl/access_analysis/analyzer.py` | 按 `(frame, sub_index)` 排序与 `O(N)` 预索引回放 |
| **Phase A** | **新增** `cpcs_cdl/tests/test_multi_ue_128ue_regression.py` | 仅高价值边界回归 + 真机核验（见 §4） |
| **Phase B** | `cpcs_cdl/5G信令解码工具.py` | `access_analysis_rules.json` 缺失安全回退默认 `AnalysisConfig()`；构造快照前剥离原始 NAS 列并补齐 `tshark_path` + 配置指纹；`_decode` 独立 `stderr` 排空 + 截断态保留；**`_show_rows` 移除同步循环改走统一分批路径**；`_access_analysis_result` 从 `report.event_ownership` 精确聚合回填（含 `release_cleanup`）；`_refresh_table_display` 修正 `iid=str(orig_idx)` + 独立 `_table_refresh_gen` 取消并替换旧批次 + 可见区搜索/跳帧解过滤 + 完整 CSV 导出 + 轻量过滤 |
| **Phase B** | `cpcs_cdl/ui/access_analysis_window.py` | 保留双击跳帧，仅新增独立“只看此尝试关联帧”回调按钮/菜单（≤30 行） |
| **Phase C** | `nr_log_workbench/analyzers/signaling_adapter.py` | 按物理帧去重计数并另报子事件数；按单次尝试维度区分可靠失败与受降级污染失败（不因局部拆包失败吞掉其他 UE 真实超时/拒绝）；适配展开子事件 `_releases` 与兼容旧三元组夹具 |
| **Phase C** | **新增** `nr_log_workbench/tests/test_multi_ue_cdl_integration.py` | 独立补充已拆同帧、同包混合（1 帧拆包失败 + 另 1 UE 可靠超时/拒绝）、真实超时与两端一致性测试（**严禁弱化或删除 `test_batch2_analyzers.py` / `test_batch3_correlator_and_ai.py` 任何旧断言**） |

---

## 3. 核心算法与工程修订明细

### 3.1 多 PDU 拆包与字段契约（闭合 P0-4）
1. **安全的 `_pick_int`**：若去空白后以 `0x`/`0X` 开头则 `int(val, 16)`；纯十进制数字（可选符号）则 `int(val, 10)`（**禁止 `int("08", 0)`**）；空值或含逗号多值返回 `None`。
2. **Pass 1 多 PDU 帧检测（覆盖同帧 F1AP+NGAP 混合帧）**：
   - 按 capabilities 优先请求 `ngap.NGAP_PDU` 与 `f1ap.F1AP_PDU`；**统一按总 PDU 根数 `>= 2` 判定候选帧**（即 `ngap_root_count + f1ap_root_count >= 2`，覆盖同帧 1 个 F1AP + 1 个 NGAP 的混合协议帧）；
   - 若仅 `sctp.data_sid` 多值而 `ngap_root_count + f1ap_root_count == 1`，**不得丢弃或标为失败混合行**，保留为合法单 PDU（`unpack_state="single_pdu"`）；
   - 仅当两项 PDU 根字段均不可用时，才退化用 F1/NGAP UE ID 或 `sctp.data_sid` 含逗号作为兼容线索；严禁以 `nas-5gs.mm.message_type` 逗号作为多 PDU 依据（保护 #69/70 单 PDU 双 NAS 嵌套）。
3. **Pass 2 有序重复键拆包（`pdu_unpacker.py`）**：
   - 过滤器同步覆盖混合协议帧：`-Y "count(ngap.NGAP_PDU) > 1 or count(f1ap.F1AP_PDU) > 1 or (ngap.NGAP_PDU and f1ap.F1AP_PDU)"`（沿用与 Pass 1 完全相同的 `decode_rules`、`on_subprocess` 注册/取消/超时）；
   - 使用自定义 `object_pairs_hook` 完整保留 `_source.layers` 中有序出现的每个 `ngap` / `f1ap` 协议根；
   - **子 PDU 内部独立提取（严禁全帧列表 zip）**：仅在该 PDU JSON 子树内递归提取各自 UE ID、Procedure 名称、Cause、NAS MM/SM Type、`nas_5g_tmsi`、`pdu_session_id`（同值去重、冲突标歧义）、以及 **双侧 NAS 原始载荷**（NGAP `ngap.NAS_PDU` 与 F1AP MSG5 `nr-rrc.dedicatedNAS_Message` → 仅算内存 SHA-256 摘要存入 `nas_payload_digest`，绝不持久化原文），并生成独立准确的 `protocols`、`message_types`、`info`（保留 `_is_deregistration_ue_originating` 发起方语义与 `_extract_pdu_evidence` 所需结构化字段）。
   - **三态统一与安全降级**：
     - 正常单 PDU 帧：`unpack_state="single_pdu"`；
     - 候选帧校验通过（物理帧号、总 PDU 根数与子事件完整性吻合）整帧替换：`unpack_state="unpacked_ok"`；
     - 若过滤器不支持、JSON 截断残缺或个别候选漏返：保留原 Pass 1 行并标 **`unpack_state="unpack_failed_mixed"`**（仅作展示/审计，**禁止推进任何 UE 状态或参与强 ID 绑定**），记录 `unpacked_failed_frames`、原因与两遍各自退出码/警告（Pass 2 退出码不得覆盖 Pass 1 的 14）。

### 3.2 证据驱动的 F1AP ↔ NGAP 桥接与成功判定（闭合 P0-2）
1. **NAS 载荷内存指纹（最高优先级，640/640 实测命中）**：
   - `event_extractor.py` 与 `pdu_unpacker.py` 同步提取 `nr-rrc.dedicatedNAS_Message`（MSG5，含多 PDU 内 F1 MSG5）与 `ngap.NAS_PDU`（`InitialUEMessage`），规范化十六进制字节（去冒号/空白、转小写）后**立即计算内存 SHA-256 摘要存入 `SignalEvent.nas_payload_digest` 并丢弃原始字节**（严禁写入日志、CSV、JSON、快照或诊断对象）。
2. **MSG3/MSG5 上下文继承与辅助字段分离**：
   - `row_to_signal_event` 严禁再用 `nas_tmsi or rrc_tmsi` 混写来源：完整 NAS `nas-5gs.5g_tmsi` 存 `nas_5g_tmsi`，MSG3 的 `nr-rrc.ng_5G_S_TMSI_Part1` 单独存 `rrc_5g_s_tmsi_part1`。
   - 从 MSG3 提取并归一 `rrc_establishment_cause`（`nr-rrc.establishmentCause`）与 `nr_cgi`（若有小区标识），保存在尝试上并由 MSG5 候选继承；NGAP 侧对应归一 `ngap.RRCEstablishmentCause` 与 `ngap.nR_CGI`（PLMN + NRCellIdentity）。对比时仅在**双方均非空**时校验一致性，缺失绝不视为相等。
   - `_track_msg_state` 在首次收到有效 MSG5 时记录 `_msg5_time`、`_msg5_event_key`、`_msg5_nas_digest`、`_msg5_nas_tmsi`、`_msg5_est_cause`、`_msg5_nr_cgi`；后续重复 MSG5 不得无限续期覆盖。
3. **桥接入口优先级与零绕过铁律（防 TMSI 绕过摘要冲突）**：
   - **所有 NGAP `InitialUEMessage` 必须先进入专用桥接判定，禁止先走通用 `_correlate_to_active` 的 TMSI 精确匹配！**
   - 仅当事件携带的 `ran_ue_ngap_id`（或 `amf_ue_ngap_id`）已绑定到同一上下文中的既有尝试时，才按该尝试的重复/重传 `InitialUEMessage` 处理；
   - 否则进入新桥接候选池：`lifecycle == IN_PROGRESS`、未绑定 `ran_ue_ngap_id`、已收有效 MSG5、NAS 请求大类相符、`0 <= (event.epoch_time - attempt._msg5_time) <= 0.5s`、且无强 ID / `establishmentCause` / `nr_cgi` 冲突。
   - **硬剔除优先于一切匹配**：若事件与某候选双方均存在非空 `nas_payload_digest` 且**摘要不等**，**立即从候选池剔除该候选——哪怕两者 `nas_5g_tmsi` 相同也不得绕过！**
   - **匹配阶梯**：
     - **一级（唯一 NAS 摘要等值匹配）**：在剔除冲突后的候选池中，`event.nas_payload_digest` 非空且唯一命中 `attempt._msg5_nas_digest` → 强绑定。
     - **二级（NAS 摘要不可比或重复时）**：仅当至少一侧缺失 `nas_payload_digest` 或出现多候选相同摘要重传时，用完整 `nas_5g_tmsi`（非 Part1）唯一命中；
     - **未决处理**：仍无唯一证据匹配时，记入 `bridge_ambiguous_count` / `bridge_unresolved_count`，该 `InitialUEMessage` 留为未归属并**立即短路返回，严禁落入普通 Priority 4/5 弱匹配污染他人索引**。
4. **成功终点乱序兼容与事件键冻结**：
   - `_check_immediate_success` 改为双向触发：无论 `InitialContextSetupResponse` 先到还是 `RRC Reconfiguration Complete` 先到，在**最后一个必要条件被满足的那个事件**上冻结 `access_terminal_frame = event.frame` 与 **`access_terminal_event_key = (event.frame, event.sub_index)`**；
   - `_build_pdu_result`（`correlator.py:2890-2896`）合并终点帧事件与 `post_access_events` 时，必须按 `(e.frame, e.sub_index)` 去重，且**严格过滤 `(e.frame, e.sub_index) >= access_terminal_event_key`**，绝不纳入同物理帧位于成功终点之前的兄弟事件，且终点之后的同帧 PDU 仅回放一次。

### 3.3 全入口强键冲突、共享流隔离、哈希分桶与安全封存（闭合 P0-3、P0-6）
1. **全局匹配顺序反转（先强后弱，跨生命周期）**：
   - 对非 `InitialUEMessage` 的常规事件，`_correlate_to_active` 先在 `open` 与未封存 `succeeded` 中**全部检查完强 ID 匹配（F1 CU/DU、RAN/AMF NGAP、RRC Initial ID、完整 NAS TMSI）**，全部未命中才考虑弱匹配，防止新 `open` 的弱匹配抢走旧 `succeeded` 的精确 PDU。
   - 任意候选若在同一命名空间持有与事件不同的非空强 ID，立即一票否决（检查全部已知强键，不因命中 F1 跳过 NGAP 冲突）。
2. **修复 `_merge_ue_key` 与分桶哈希索引**：
   - `_merge_ue_key` 补全事件携带的全部缺失强 ID，不再命中首个字段即 `return`。
   - 索引按接口/ID 类型分桶：`by_f1_cu`、`by_f1_du`、`by_ran`、`by_amf`、`by_rrc_init`、`by_nas_tmsi`，每个键映射到活跃尝试集合（注销时仅 `discard(attempt)` 当前代次成员，严禁 `pop` 误删同键其他代）。
3. **彻底封死共享/未知 SCTP 流弱匹配**：
   - 当 `(sctp_assoc_index, sctp_data_stream_id)` 为未知占位（如 `assoc=65535`）或已被多 UE 共用时，严禁用于身份判定、学习新强键或关闭尝试；同步审计 `_is_same_ue`、`_score_ue_match`、`_match_release_transaction`、`_has_generation_conflict`、`_handle_release_before_success`、恢复跟踪及 `_ue_keys_compatible`。
   - **重传判定保持严格**：`is_retransmission` 绝不放宽为“或 F1 DU 相同”，保持同未完成代、同 DU 上下文且 RRC Initial ID 一致；保留 MSG4 后新 MSG3 为重试语义。
4. **新代即时封存与成功后正常释放路径（不等待 ReleaseComplete、绝不误投失败）**：
   - **成功后正常释放路径**：在 `ingest()` 与释放处理路径中，当 `SUCCEEDED` 尝试收到 `Deregistration` / `UEContextReleaseCommand` / `UEContextReleaseRequest` 时，建立或关联该代的 `ReleaseTransaction`（显式标记 **`post_success_normal=True`**）。后续 `UEContextReleaseComplete`（即使迟到于新一代接入之后）归入该旧 `ReleaseTransaction` 并标记为 `release_cleanup` 归属——**严禁通过 `_complete_release_transaction:755` 投射为 `failure_terminal`，也不得重写已冻结的成功终点**。
   - **新代即时封存条件（不依赖 Complete 到达）**：一旦同一接口/上下文中确认出现同强 ID 的**新一代 `RRC Setup Request`**（即使旧代缺少 `UEContextReleaseComplete`、或旧释放收尾尚未到达、或发生在 10 秒 PDU 软窗口内），**立即封存旧 `SUCCEEDED` 尝试**（`sealed=True`、`generation_end_event_key=(new_event.frame, new_event.sub_index)`、从活跃哈希索引移除其匹配资格），确保新代不与旧代串扰；旧代仍保留在待结算集合（或走统一 `finalize_success` 唯一结算一次），保证**每条成功尝试恰好输出一次**；若旧收尾存在归属歧义，保留歧义状态，**严禁关闭或污染新代**。
   - `_check_explicit_failure` 返回 `True` 消费该事件时，`ingest()` 立即 `return` 短路，禁止再走普通关联。

### 3.4 原 GUI 高并发修复明细（闭合 P1-7）
1. **源码模式入口打通**：`_do_access_analysis` 检查 `config_dir() / "access_analysis_rules.json"`；缺失时回退默认 `AnalysisConfig()` 并在诊断警告与状态栏注明“使用默认分析规则”。
2. **`_decode` 独立 `stderr` 排空与部分加载状态**：保留 stdout 读线程、watchdog、terminate/kill/wait；另起 `stderr` 守护线程保留有界尾部（最后 32 行）；移除多余全包计帧 `tshark` 并解除进度对 `total_frames > 0` 的依赖；当 `returncode == 14` 且解析出合法数字帧行时加载主表并将截断状态独立保存在 `self._truncation_warning`（不被 `_on_select` 覆盖）；其他非零退出或空表按真实错误分类并禁用接入分析按钮。
3. **首载/筛选/回填统一分批路径与刷新取消（消灭首载同步插整表）**：
   - **`_show_rows`（`5G信令解码工具.py:2770-2796`）必须移除原 `for idx, row in enumerate(rows): self.tree.insert(...)` 同步循环**，与筛选切换、搜索重置、`_access_analysis_result` 共同走唯一的分批插入入口 `_refresh_table_display()`；
   - 保持 `self.rows` 一物理帧一行，`_refresh_table_display` 写入 Treeview 时**必须使用 `iid=str(orig_idx)`**（修复过滤后错行 Bug）；
   - 维护独立 `self._table_refresh_gen` 与当前 `self._table_refresh_after_id`：每次新刷新先 `after_cancel` 旧句柄、递增版本号并**立即启动替代批次**，确保首批未插完时触发搜索/切过滤/清过滤绝不会导致永久缺行，最终全量 36,785 行无重无漏；关窗或切抓包同时废弃解码、分析与插入任务；保留 `_access_analysis_result` 的 `finally` 与 `_analysis_done` 幂等契约。
4. **精确回填、过滤、搜索跳帧与 CSV**：
   - `_access_analysis_result` 每轮先清空旧标记，直接从 **`report.event_ownership`**（涵盖 `access`、`access_pdu`、`release_cleanup`、`radio_recovery`）按物理帧聚合归属（不再假定 `AccessAttempt` 上有 `release_cleanup` 字段）；多尝试共享帧合并去重 `attempt_id` 集合，精确匹配过滤严禁 `A001` 子串误中 `A0010`；同帧一成一败标复合状态色。
   - 搜索基于当前可见索引；`_jump_to_frame` 目标被隐藏时自动解除冲突过滤，若目标行尚未分批插入则登记延迟选中。
   - `AccessAnalysisWindow` 保留既有双击跳帧（`_on_access_double_click`），另加独立按钮/右键「只看此尝试关联帧」。
   - `export_csv` 保持默认导出全部 `self.rows` 的标量列，严禁把内部 `set`/`list` 写出到 CSV。

### 3.5 工作台 `signaling_adapter.py` 适配（闭合 P1-8）
- 调用共享入口 `extract_signaling_events_unified`；`total_frames` / `key_frames` 按**不同物理帧号去重计数**，另在 `summary_metrics` 记录 `sub_event_count`、`unpacked_failed_frames` 与 `reliability_status`（`"exact"` / `"partial_degraded"` / `"untrusted"`）。
- `_releases` 接收展开子事件时，按物理帧累计 `release_index`（1, 2, 3...）并保留 `sub_index`，避免重复对整帧文本计数；MR/Paging 过滤绝不误杀同帧并存的释放或拒绝。
- **单尝试维度可靠性分级（不因局部拆包失败吞掉其他 UE 真实失败）**：
  - 仅在“整体未拆包/全局降级且 `failure_total > explicit_reject_count`”（兼容既有未拆原行 3 元组夹具）时置模块级 `concurrent_packing_detected = True`；
  - 当拆包整体完成、仅局部少量帧发生 `unpack_failed_mixed` 或个别桥接未决时：`concurrent_packing_detected = False`、`reliability_status = "partial_degraded"`；**逐个尝试核验是否受降级帧/未决桥接污染**——受污染失败降级为 `Severity.INFO`（`category="access_failure_audit"`），**未受污染的其他 UE 真实超时/显式拒绝保留 `Severity.WARN`（`category="access_failure"`）进入摘要与诊断**。
- 保持 `test_batch2_analyzers.py` 与 `test_batch3_correlator_and_ai.py`（未拆模拟原行）既有全部断言原样通过，在 `tests/test_multi_ue_cdl_integration.py` 中新增**同一抓包混合场景**（1 帧拆包失败 + 另 1 UE 可靠超时/拒绝）及两端一致性测试。

---

## 4. 可证伪验收矩阵与执行前提

1. **既有基线先行**：开工前先在当前环境执行 `cpcs_cdl/tests/`（标记本机缺失的外部绝对路径文件如 `D:\cc\tool\135.pcapng`，确保其余全部既有单测——尤其 `test_frame_ownership`、`test_recovery_frame_ownership`、`test_signal_event_field_integrity`、`test_single_emission`、`test_deregistration_*`、`test_pdu_*`、`test_release_*`、`test_rrc_reestablishment_*`、`test_snapshot_reuse`、`test_access_analysis_result_finally`——在改造前后 100% 同集通过）。
2. **合成边界必测集（`cpcs_cdl/tests/test_multi_ue_128ue_regression.py`）**：
   - **同协议 ID（含 `0`）5 代连续复用**：覆盖 ① 正常释放后复用；② **缺 `ReleaseComplete`** 时新代到达即封存；③ **迟到 `ReleaseComplete`** 归旧释放事务不误投 `failure_terminal` 且不关闭新代；④ **10 秒软窗口内**新代重用不串扰旧代 PDU；验证 5 代成功终点全部唯一输出、零串代。
   - **NAS 载荷桥接抗丢包与防 TMSI 绕过**：① 删除 #60 和 #71 后，#73 不得靠时间近邻错绑到 #59；② **同 TMSI、不同 NAS 摘要、共享 SCTP 流**反例：强制剔除摘要冲突候选，禁止 TMSI 绕过；③ MSG3→MSG5 继承 `establishmentCause`/`nr_cgi` 核验。
   - **同帧多 PDU / 混合协议 / 终点同帧 PDU 边界**：① 同帧 1 个 F1AP + 1 个 NGAP 混合帧正确拆包；② 同帧两 UE 一成一败；③ 同一物理帧在 `access_terminal_event_key` 之前与之后各有一条 PDU 事件（前者排除，后者仅回放一次）；④ 单 PDU 嵌套双 NAS（#69/70 不误拆）、仅 SID 多值而总根数为 1 不误判失败；⑤ Pass 2 过滤器不支持/JSON 截断时的 `unpack_failed_mixed` 隔离与快照配置切换失效。
   - **重传与共享流隔离**：同 DU ID 不同 Initial ID、同 Initial ID 不同 DU、共享 `(65535, 0)` 新接入。
   - **GUI 异步分批与交互**：首载分批尚未完成时触发搜索 → 跳尾帧 → 清过滤 → 验证全部 36,785 物理行无重无漏 + 双击 → 导出 CSV 均不错行不崩溃 + `_access_analysis_result` `finally` / `_analysis_done` 幂等。
   - **工作台混合降级测试（`nr_log_workbench/tests/test_multi_ue_cdl_integration.py`）**：同一抓包中 1 帧拆包失败与另一 UE 可靠超时/拒绝并存，断言可靠失败进入 `prompt_digest` 且未决失败仅记审计；兼容旧三元组未拆夹具。
3. **`128ue/test.pcap` 真机核验（分项计时 + 独立交叉校验）**：
   - 分别记录 Pass 1、Pass 2、规范化、纯 `analyze_access`（目标 `<= 2.5s`）、首屏与末批渲染耗时、候选桶峰值、错误绑定数、未决数、重复成功数、跨代错挂数、孤儿 PDU 数；
   - 用独立于 `correlator` 的 NAS 字节配对核验全部 640 条桥接身份链，核对资源建立响应数、NAS Accept 数与最终已建立尝试数；若有未达 640 的个案，逐条给出帧号与具体原因；
   - 固定单 UE 样本（`AI/testgnb.pcap`、`AI/1ue/testgnb.pcap`）验证跳过 Pass 2 且零回归；
   - 最终跑通 `nr_log_workbench` 全量测试与 `tests/test_invariants.py`。
