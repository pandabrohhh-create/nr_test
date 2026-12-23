# 多用户 5G 信令详细解码方案审查

审查对象为 [PLAN_MULTI_UE_CDL.md v1.0](../plans/PLAN_MULTI_UE_CDL.md)。**退回修订，暂不解禁上游。** 最先解决三个问题：用可验证的证据桥接两接口、把物理帧与协议事件分开、打通原 GUI 的实际配置及解析入口。成功率和性能目标排在归属正确性之后。

下文 `AA/` 指 `../cpcs_cdl/access_analysis/`，`GUI` 指 `../cpcs_cdl/5G信令解码工具.py`（3710 行），`上游测试` 指 `../cpcs_cdl/tests/`。本次静态核对源码、测试断言，并用 TShark 4.6.6 对指定 PCAP 作只读探针。只比较字段及聚合计数，不保存载荷。未执行拟议实现或声称上游全测通过。

## 一、必须修改的方案缺陷

### P0-1｜修正真机基线。五轮业务不能证明五轮协议 ID 复用

| 核验点 | 本机结果 | 对 §1、§3、§4 的修订 |
|---|---|---|
| `128ue/test.pcap` 信令与标识 | 36,785 个过滤后物理帧。640 个 MSG3 的 F1 DU ID、640 个 MSG5 的 F1 CU ID、640 个 InitialUEMessage 的 RAN ID 各有 **640 个不同值，均覆盖 0..639** | 删除“5 轮复用 0..127”的真机断言。DU 日志的 RNTI 复用不等于 PCAP 协议 ID 复用。必须另造同 ID 五代夹具，保留 ID 0 |
| `count(ngap.NGAP_PDU) > 1 or count(f1ap.F1AP_PDU) > 1` | 128UE 命中 **648 帧、1882 个 NGAP PDU**，均为 NGAP。2/3/4/5/6/7/9 个 PDU 的帧数分别为 346/172/24/82/2/21/1，#40970 有 9 个。两个单 UE 样本均命中 0 | 不能假定最多 4 个；648 是多 PDU 帧数，不能称为 648 个多 UE 帧。10 帧的 RAN ID 去重后只剩一个。仅替换上述帧、其余一帧一事件时应为 **38,019 事件** |
| 截断与 JSON | 128UE 上述过滤的 fields、JSON 均返回 **14**。正常用户配置下 JSON 约 13.96 MB，数组闭合、648 帧均可读。两个单 UE 过滤返回 0 | 退出码 14 不是“无结果”。不得用 `check=True` 丢弃有效输出。也不能承诺所有截断文件都产生闭合 JSON |
| 解码配置 | 正常用户配置下 #69/70 有 `0x5e,0x41`，#694 第二 PDU 有 SM Accept；读不到 Wireshark 偏好时这些 NAS 字段缺失，仍能看到 640 个资源建立响应 | 固定 TShark 路径、版本、用户配置及 decode-as，分别验证 NAS 可见和不可见。报告区分 NAS 证据、资源响应与最终投影。不得从计数推出 640 个身份链全部正确、末轮必然在线 |

### P0-2｜不能按“最近未绑定 MSG5”提交强绑定

- **具体反例。** 正常配置下 MSG5 与 InitialUEMessage 的 NAS 字节分别在 `nr-rrc.dedicatedNAS_Message`、`ngap.NAS_PDU`。本包两侧各 640 个非空且互异的值，**640 对逐字节相等**，间隔约 0.164–12.476 ms。原序列按方案候选贪心模拟未见错配，但这不能证明抗丢包。#59→#60、#71→#73 为两对无 TMSI 的同类请求。夹具删除 #60 和 #71 后，#73 距 #59 仅 82.589 ms，唯一前置候选也会绑错。反序到达时“最近”同样不保证 FIFO。
- **建议改为有证据才绑定。** 在 `AA/event_extractor.py:354–392` 按 capabilities 增加以上两个字段；对透明转发的同一 NAS 消息规范化字节，仅在本次提取的内存中作等值匹配。限定方向、过程、捕获上下文、时间和未绑定状态，排除强 ID 冲突。唯一等值匹配优先；可比载荷明确不等时不得降回时间近邻。重复载荷、重传、缺字段时再用可比完整标识交叉核验，仍有歧义则暂存或留未归属并计数，禁止污染索引。0.5 秒只作候选上界。禁止记录原始 NAS、鉴权字段或完整 JSON 到日志、CSV、诊断包。
- **辅助字段强弱要分清。** 两侧 `nas-5gs.5g_tmsi` 非空且相等有 512 对，另外 128 对缺失。不能将 MSG3 的 `nr-rrc.ng_5G_S_TMSI_Part1` 等同完整 NAS TMSI。当前 `row_to_signal_event:753` 用 `nas_tmsi or rrc_tmsi` 混用来源，需保留来源或单独传桥接上下文。对比 `nr-rrc.establishmentCause` 与 `ngap.RRCEstablishmentCause`，以及含 PLMN 的 NR-CGI 时应先归一编码；本包两侧 cause、cell identity 各仅一种取值，只能排除不一致，不能唯一认人。
- `AA/correlator.py:_track_msg_state` 只存 `_msg5_frame`，没有方案引用的 `_msg5_time`。首次有效 MSG5 应记录事件键、时间、NAS 类型及可用匹配材料，重复 MSG5 不能无限续期。桥接失败须阻止该 InitialUEMessage 再走普通弱匹配。`_check_immediate_success:1122` 还需覆盖“上下文响应先到、重配完成后到”的顺序，不能让成功确认只依赖后一帧恰为响应。

### P0-3｜共享流保护和强键冲突必须覆盖全部入口

- `_correlate_to_active:1226` 先把 open 的强匹配、SCTP、时间回退全部跑完才看 succeeded。新 open 的弱命中可能先抢走旧成功尝试的精确 PDU。应先在合格的各生命周期集合中比较强关联，再考虑弱关联。核验候选的全部已知同命名空间强键，不能因匹配一个字段而跳过另一个字段的冲突。
- `_merge_ue_key:1313` 任一字段相同就返回，可能漏补新 CU/AMF ID 或 MSG5 TMSI。`_register_keys/_unregister_keys:2045` 当前 F1 CU/DU 共用一张表，注销直接 pop。新方案需按接口、端点/关联上下文、ID 类型分桶，只移除对应代次成员，保留其他活跃候选。补全键、迁移到 succeeded、关闭和超时都要更新索引。
- SID 解析修复后，本样本 MSG5 与 InitialUEMessage 的 1280 条记录均为 `(65535, 0)`。`UeKey.matches_sctp:89` 只比较两数字。尚未观察到第二个 UE 时，引用数阈值也保护不了第一次错误匹配。共享或未知关联不能单独形成身份、学习新键或关闭尝试。同步审查 `_is_same_ue:1014`、`_score_ue_match:1396`、`_match_release_transaction:660`、`_has_generation_conflict:759`、`_handle_release_before_success:1963`、恢复跟踪及 `_ue_keys_compatible:2270` 的弱回退。
- `_ActiveAttempt.is_retransmission:262` 当前仅认同一 RRC initial ID、未见 MSG4 且在窗口内。加“或 F1 DU 相同”实际扩大了重传范围。限定同一未完成代、同 DU 上下文、请求身份不冲突。保留 MSG4 后新 MSG3 为重试的语义，覆盖同 DU ID 不同 initial ID、相同 initial ID 不同 DU、共享 SID 新接入三例。

### P0-4｜Pass 2 必须接入两条真实调用链，失败时禁止混合行强归属

1. **统一入口。** GUI 的 `_decode:2483` 只生成物理帧主表，`_do_access_analysis:3305–3450` 另查 rows，再逐行调用 `row_to_signal_event` 和 `with_direction`。工作台 `analyzers/signaling_adapter.py:_query:55–70` 则调用 `normalize_events` 或 `extract_events`。只改后者会漏 GUI。明确共享拆包函数的调用点、返回事件与诊断，保留旧单行和批量接口。两端都用同一物理帧集、同一解码参数，快照记录拆包状态。不能拿主表展示行充当完整字段行。
2. **字段契约。** `_pick_int:208` 对显式 `0x` 用十六进制，其他十进制，测试 `0x0000`、`0xc2`、`08`、空值与多值。`int("08",0)` 会失败。#69/70 是单 PDU 内嵌双 NAS，不能因逗号拆 UE。Pass 1 最好直接请求可用的两种 PDU 根字段作候选，ID/SID 逗号仅作兼容线索，避免缺 ID 或不同数量的 SCTP 分块漏判。
3. **还原顺序。** 按 `_source.layers` 内有序重复键和每个协议根拆包，保留同帧的 SCTP 关联与方向。#595 三个 NGAP、#694 两个不同过程、#8136 五个 PDU 其中三条释放。普通 `dict` 会覆盖重名键。每个子事件独立生成 `protocols/message_types/info`、Cause、NAS、会话 ID；不能复制整帧 Info。实测 162 个拆包 SM 类型对应 324 个 `nas-5gs.pdu_session_id` 字段，按 PDU 内路径取值，重复同值去重、冲突标歧义，不能按全帧列 zip。保留 `_is_deregistration_ue_originating:171` 所需的发起方语义与 `_extract_pdu_evidence:2145` 所需的结构化字段。
4. **截断和降级。** 对每个候选帧校验物理帧号、PDU 数和子事件完整性，通过才整帧替换一次。过滤器不支持、JSON 残缺、个别候选漏返时，保留原始行供展示，混合行不得以逗号 ID 或整帧 Cause 推进某一 UE 状态。明确未拆帧数、原因、统计可信度。两遍各存退出码和警告，第二遍不能覆盖第一遍的 14。复用 `on_subprocess` 注册、取消和超时。删除或脱敏 `query_signaling_events:473–485` 非零退出时打印前 20 行及命令的行为，特别是加入 NAS 字段之后。

### P0-5｜事件键必须贯穿分析、序列化和回放

- `AA/models.py:268–321,422–451,566–685` 的 `SignalEvent` 尾部追加默认 `sub_index=0`，`with_direction` 已用 replace。保留 `frame:int`、`evidence_frames:list[int]` 和 `frame_ownership:dict[int,FrameOwnership]`。新增事件归属在内存用二元键，`AnalysisReport.to_dict` 显式转记录列表或稳定字符串键，不能直接序列化 tuple 键。旧帧映射须规定确定性的代表项，不得用它反推全部尝试。
- `_mark_frame_ownership:2071` 目前先写者胜。普通 evidence 先于 success_terminal、orphan 校验写入，`ingest:808–865` 还允许恢复与接入共享同一事件。单值 `event_ownership` 也要定义重复归属和角色升级，保留共享关系；校验失败不得遗留错误 access 标记。
- `finalize_success:365–369` 将 post-access 事件压成去重帧号。必须另存有序子事件或其键。`AA/analyzer.py:135,186–193,224–228` 按二元键排序并精确回放，禁止取同帧首事件、重复推进或丢掉观察期事件。同步检查 `PduMessageEvidence/ResourceEvidence`、`_validate_pdu_pairing:2532`、`_build_pdu_result:2890–2970` 的纯帧比较，同帧先请求后接受与反序分别测。
- `FrameDetailCache:222–234,364–394,536–544` 保持按抓包与整数物理帧缓存、提取。现有普通 JSON 解析会覆盖重复层，GUI 的 `parse_tshark_json_to_tree:674` 还会跳过非字典层。若承诺详情树完整展示所有子 PDU，必须覆盖缓存命中/未命中路径并复核缓存格式，当前白名单不含 `frame_detail_cache.py`。否则本期明确只做物理帧跳转，不承诺逐子事件详情。

### P0-6｜封存成功尝试不能使它从报告消失

- `_close_success:1136` 冻结终点并移入 `_succeeded_attempts`；`finalize:2595–2643` 才调用 `finalize_success`、`_build_pdu_result`、回填身份并加入完成列表。新一代到来时只撤销活跃匹配资格，保留待结算对象，或复用同一结算逻辑立即且仅一次输出。禁止直接移除后丢失成功记录、重复输出或重写成功终点。
- `_collect_post_access_event:1159` 与 `_match_pdu_to_attempt:2311` 允许强身份越过默认 10 秒软窗口。代际上界对窗口内外都有效。区分接入前主动注销失败、成功后正常注销、旧释放收尾和新 MSG3。新代开始后旧 ReleaseComplete 只能归旧 `ReleaseTransaction` 或保持歧义，不能落入新代。`_check_explicit_failure` 内部 return 目前不阻止 `ingest:828–831` 再次普通关联，应明确已消费事件的短路。
- 保留上游测试的具体断言：`test_deregistration_release_cleanup_then_new_identity_timeout` 旧收尾归旧代、新代仍为 identity timeout；`test_release_after_access_success_no_pdu` 保留成功及 NOT_OBSERVED；`test_pdu_v13_retransmission` 保留重传折叠、跨代不重叠与既有投影；`test_pdu_response_priority` 保留资源响应优先。补测“成功→迟到强匹配 PDU→释放→同 ID 再接入→旧收尾迟到”，断言两个终点、会话归属和唯一输出。现有强匹配跨软窗口测试部分分支只打印结果，不能替代新增硬断言。

### P1-7｜原 GUI 有启动前置条件、表格索引及异步竞态

- **先打通入口。** `project_runtime.runtime_root/config_dir:20–34` 源码模式使用父目录的父目录。本机解析为 `D:\gemini_test\ai_competition\config`，`access_analysis_rules.json` 实测不存在。`_do_access_analysis:3321–3327` 会提前退出，工作台却直接使用 `AnalysisConfig()`。方案需指定合法规则部署路径，或经批准在 GUI 明示使用默认配置。先以工作台启动方式点到接入结果，再谈性能验收。
- **解码完成不等于数据完整。** `_decode:2574–2720` 保留 stdout 读线程、watchdog、terminate/kill/wait 和异常收尾。stderr 独立并发排空，只留有界末尾。去计帧后解除状态更新对 `total_frames>0` 的依赖。解析出合法数字帧行且确认截断时才显示“部分加载”，其他非零退出按实际错误分类，取消/超时不得报成功。截断状态独立保留，`_show_rows → _on_select` 会覆盖状态栏。失败或空表时 finally 不得无条件启用接入分析。
- **按原始索引定位。** 实际函数是 `_access_analysis_result:3492`，不是方案写的 `_on_access_analysis_result`。保持 `self.rows` 一帧一行、`iid=str(原始下标)`。`_refresh_table_display:3621–3646` 当前读取 `idx=indices[i]` 却写 `iid=str(i)`，过滤后立即错行，影响 `_iid_to_row`、双击详情、方向及复制。过滤使用原始索引序列，尝试集合精确匹配，禁止 A001 子串命中 A0010。
- **批次独立取消。** 当前 `_insert_batch` 只检测 `_analysis_generation`，启动接入分析会递增该值，同代切换筛选却不会。给表格刷新单独的版本号或取消旧 after，切换抓包同时废弃解码、分析和插入任务。首批后立即筛选、清除、重新分析和关窗都要测。保留 `_analysis_done(gen)` 的 finally 与幂等契约。
- **搜索与跳转。** `_do_search/_navigate_matches/_search_show_all` 当前按整份 rows，`_locate_main_row:2900` 和 `_jump_to_frame:3662` 假定 iid 已存在。定义搜索范围为当前可见索引，切过滤重建命中。跳隐藏帧时明确解除冲突过滤，未插入的目标延迟选中。保留 `ui/access_analysis_window.py:_on_access_double_click:1481` 现有跳帧，另设“只看此尝试”动作。
- **回填与 CSV。** 每轮先清空标记，按事件归属聚合到物理帧，包含 post-access 与 release_cleanup。多尝试冲突时区分各自状态，不得用最后一个颜色代表全部。`export_csv:3695–3705` 取首行 keys 并导出全部 rows，保持默认全量语义，不把内部 set/list 写出；过滤导出需单独标明。增加“刷新中跳帧→双击→清过滤→导出”的同帧多 UE 用例。

### P1-8｜工作台不能原样接收展开事件

- `analyzers/signaling_adapter.py:_query:55–71` 当前按 `len(events)` 和 `len(key_events)` 计帧。改按不同物理帧数统计，另报子事件数。NGAP/F1AP 子事件携带自己的 info，防止 `PLAINTEXT.finditer` 对同一帧整段文案重复计数。MR/Paging 不能遮掉同帧释放、拒绝。
- `_releases:87–103` 每个 event 重启 `release_index=1`，展开后现有 `packed` 条件会失效。物理打包事实、拆包是否完整、失败统计是否失真分别记录。同帧按子事件顺序累计释放序号，单独保留 `sub_index`。拆包成功后不能仅因 timeout 多于明文 Reject 就吞掉真实失败；未拆或归属未决时保留现有安全阀、明文统计及审计。兼容 `core/correlator.py` 对 `concurrent_packing_detected` 的使用，明确它表示不可信统计而非仅有打包。
- 现有 `tests/test_batch2_analyzers.py:149–157` 要求 14 告警、512 注销、#8136 的 RAN 顺序 5/6/7、折叠守恒；`test_batch3_correlator_and_ai.py:test_concurrent_packing` 模拟的是**未拆原行**，必须继续通过。另加已拆同帧、部分失败回退和真实超时三例，验证未重复计数、真实拒绝不降级、两端输出一致。§2 Phase C 只列适配器，须增列工作台测试文件或授权新增测试；禁止靠改旧断言通过。

## 二、建议补充的边界

1. **验证真实复杂度。** 索引查找均摊 O(1) 不等于整体 O(N)。`_handle_rrc_setup_request`、`match_event_to_attempt`、`_match_pdu_to_attempt`、`_find_next_attempt_start_for_ue`、`_match_release_transaction` 仍可能线性扫描，`finalize` 还逐项 remove。时间候选按短窗口淘汰，强键命中才查对应桶。记录候选桶峰值、孤儿数和多义数。分开计时 Pass 1、Pass 2、规范化、纯分析、首屏及末批渲染。2.5 秒与 0.5 秒是目标，不能把排入 after 当作渲染完成。
2. **配置和快照。** `_decode` 有固定 `-d`，GUI 接入分析使用 `DecodeContext`，工作台当前未传规则。Pass 2 必须沿用实际 Pass 1 的解码参数。`ParsedCaptureSnapshot` 现按抓包指纹、decode_rules 复用；更换 TShark、配置或拆包版本后需失效，降级快照不可伪装成精确结果。检查 `test_snapshot_reuse`、`test_event_conversion_errors_visible` 和 `test_empty_analysis_diagnostics`。
3. **补齐可证伪的验收。** 以独立的 NAS 载荷配对结果交叉检查每条桥接，记录错误绑定、未决、重复成功、跨代错挂、孤儿 PDU。640 是尝试基数，≥630 只能作阶段指标，剩余每条给帧与原因。资源建立响应数、NAS Accept 数、已建立尝试数分别核对。补同帧两 UE 一成一败、同 UE 多 PDU、混合 F1AP/NGAP、单 PDU 多 NAS、单 UE 抓包跳过二遍、PDU 缺字段和旧版本过滤器失败。
4. **旧测试可执行性。** 上游实有 71 个 `test*.py` 文件，AST 找到 278 个 `test_*` 函数/方法，不能当作 pytest 通过数。`test_real_captures_diagnostics.py:24–26,61` 硬断言的 `D:\cc\tool\135.pcapng`、`pucch_fmt13.pcap`、`gnb.pcap` 本机均缺。先补齐夹具或在具备环境的机器上跑未改基线，再跑同集 Diff。既有 `test_frame_ownership`、`test_recovery_frame_ownership`、`test_signal_event_field_integrity`、`test_single_emission`、`test_release_precedence_*`、`test_rrc_reestablishment_*` 和 `test_access_analysis_result_finally` 不能省略。

## 三、可直接放行项

- 保留两阶段提取、单 UE 零候选时跳过二遍、对命中帧用有序重复键 JSON 的方向。本机验证了过滤器和尾截断时可用的 JSON，未验证旧版本兼容性。
- 保留物理帧缓存键、按独立事件归属回填、禁止帧号区间覆写、UI 分批绘制、stderr 分流与保留完整 CSV 的方向。
- 保留 Phase A → B → C 顺序与两轮止损。建议先交修订方案，附调用链、身份歧义策略、事件键传播表、实测验收矩阵及修订白名单。上述放行仅针对设计方向，不构成修改上游源码授权。

## 四、v2.0 复审结论

**仍需微调，暂不放行实施。** [v2.0](../plans/PLAN_MULTI_UE_CDL.md) 的 P0-1 已闭合。§2.3 已补两端改动文件和 Phase C 新测试，物理帧详情的范围也已明确。本轮不要求扩大白名单。下列阻断点闭合前，`cpcs_cdl` 仍只读。

1. **P0-2、P0-3｜桥接优先级互相绕过**（L45、84–104）。L89 只对“未精确命中”的 InitialUEMessage 桥接，L98 却将完整 TMSI 也列为普通精确键。若 TMSI 唯一命中旧尝试、两端 NAS 摘要明确不同，普通路径可跳过 L91 的否决。明确新 InitialUEMessage 先走专用判定，只有已绑定且上下文一致的 NGAP 身份可作重复消息处理。可比摘要不等的候选必须剔除，TMSI 不得绕过；加“同 TMSI、不同摘要、共享流”反例。L89 还要求核验 NR-CGI，但字段表无承载位置。明确从 MSG3 保存建立原因与小区，向 MSG5 候选继承，与 NGAP 侧归一值比较；缺失不视为相等。双 PDU 内的 F1 MSG5 也需提取 dedicatedNAS_Message。
2. **P0-4｜候选、降级与快照仍有缺口**（L29–39、75–84）。同帧各有一个 F1AP 和 NGAP 时，两项 count 都不大于 1，当前 Pass 2 必漏。两遍统一按两种根总数判定，或显式隔离这种混合帧；仅 SID 多值而根数明确为 1 时不得丢弃合法单 PDU。统一 L34 的 `unpacked=False` 与 L80 的失败标记，区分正常未拆、已拆、失败隔离。GUI L3334–3342、3443–3447 仍会保存 raw_rows，须在构造快照前去除两列原始 NAS，快照命中还须核对实际 TShark 路径与配置身份。同版本切换 NAS 可见性时必须重提取，不能沿用旧快照。
3. **P0-5｜多归属类型与成功终点仍会丢子事件**（L46–50、94、117）。L47 单值 `dict[tuple[int,int], FrameOwnership]` 与“多归属记录列表”冲突。明确每个事件键映射到归属列表，按 owner_kind/owner_id 升级角色，旧物理帧代表项同优先级需稳定决胜。GUI 从此表读取 release_cleanup，现有 AccessAttempt 没有该字段。乱序成功时冻结使条件满足的事件键；`_build_pdu_result:2890–2896` 现按整个终点帧追加，须与 post_access_events 按键去重，不能纳入同帧终点前的兄弟事件。验收同一帧终点前后各一条 PDU，后者只回放一次。
4. **P0-6｜封存条件与五代夹具矛盾**（L107–108、134）。要求“完整释放且新接入”才封存，无法覆盖新 MSG3 先于旧 ReleaseComplete 或尾部缺包。当前 `_handle_ue_terminated:1770` 和 `_handle_release_before_success:1963` 只查 pending，成功代也缺少接收释放的明确路径。规定同一上下文确认发生新代时即截断旧代匹配资格，不等待 Complete；旧代成功只结算一次，旧收尾由原释放事务接收，歧义不得关闭新代。补测缺 Complete、迟到 Complete 和 10 秒软窗口内新代重用。不能把成功后的正常收尾按 `_complete_release_transaction:755` 的 failure_terminal 误投为失败。
5. **P1-7｜首次加载仍可能同步插入整表**（L112–118、138）。方案修了 `_refresh_table_display`，却未要求 `_show_rows:2770–2796` 移除原逐行同步插入。明确首载、筛选、分析回填共用一条分批路径；`_table_refresh_gen` 失效旧批次时须启动替代批次，不能因一次搜索永久缺行。首批尚未完成时搜索、跳尾帧、清过滤，最终验证全部 36,785 个物理行无重无漏。保留 `_access_analysis_result` 的 finally 和 `_analysis_done` 幂等。
6. **P1-8｜局部降级仍会吞掉其他 UE 的真实失败**（L123–126）。`core/correlator.py:136,266 附近` 按模块级 `concurrent_packing_detected` 排除该模块全部 access_failure。一帧拆包失败与另一 UE 的可靠超时并存时，单个布尔值无法满足两项要求。可在白名单内由适配器只把不可信明细送入旧审计路径，可靠失败保留可见告警，另报降级帧及统计可信度。新增**同一抓包混合场景**，断言可靠超时/拒绝仍可进入摘要，未决失败仅审计。保留旧 `_query` 三元组夹具对无新标记、同帧多释放原行的兼容。

复审只核对上述差异，不重复要求已闭合项。实施授权以修订通过并获人工确认的范围为准。

## 五、v2.1 终审结论

**放行实施。** [v2.1](../plans/PLAN_MULTI_UE_CDL.md) 已覆盖第四节六项阻断点，按下列口径执行，无需再改方案。**授权给 Antigravity 的 Phase A/B/C 白名单已核验无误**。本节取代第四节的暂缓结论，按方案 L5 经人工确认后依次实施。此次为设计放行，实际代码与测试结果另审。

| 第四节事项 | 终审核对 |
|---|---|
| 1 · 专用桥接 | 通过。L81、89–102、150 规定 InitialUEMessage 先专判，摘要冲突先剔除，TMSI 不得绕过；含 MSG3 上下文继承与多 PDU 内 F1 MSG5 提取。 |
| 2 · 拆包与快照 | 通过。L38–39、75–85、151 覆盖混合双根、单根多 SID、三态隔离、NAS 原列剥离及路径/配置变更失效。按 L79 新过滤器复测 128UE 仍命中 648 帧，退出码 14。 |
| 3 · 归属与终点 | 通过。L45–50、104–105、130、151 统一列表归属、角色决胜与 GUI 收尾来源，按最后满足条件的事件键冻结并去重回放。 |
| 4 · 代际封存 | 通过。L118–120、149 覆盖新代即时封存、正常收尾不投失败、缺失或迟到 Complete、10 秒内复用与一次结算。 |
| 5 · 首载与刷新 | 通过。L126–133、153 明确首载移除同步循环、取消后启动替代批次、保留原始 iid，清过滤后验 36,785 行无重无漏。 |
| 6 · 局部降级 | 通过。L136–141、154 已区分单次尝试可信度，保留同包可靠失败和旧三元组断言。按下述方式落实“仅记审计”。 |

**Phase C 落地口径**：局部降级时，适配器把受污染的 `INFO/access_failure_audit` 记录仅存入 `ModuleResult.summary_metrics["access_failure_audit"]`，不追加到 `evidences`。可靠失败仍为 `WARN/access_failure`，接入总览也只按可信失败告警。实测现有 `core/correlator.py:212,266` 不会仅凭新类别排除 INFO；合成同包验证，分开存储后摘要保留可靠失败、排除审计项。全局降级的旧三元组夹具仍按原分支处理。无需修改工作台核心或旧测试。

**实施白名单（共 10 个文件，相对 `D:\gemini_test\ai_competition\`）**

- **A · 6 个**：修改 `cpcs_cdl/access_analysis/` 下的 `models.py`、`event_extractor.py`、`correlator.py`、`analyzer.py`；新增同目录 `pdu_unpacker.py`（≤300 行）及 `cpcs_cdl/tests/test_multi_ue_128ue_regression.py`。
- **B · 2 个**：修改 `cpcs_cdl/5G信令解码工具.py`、`cpcs_cdl/ui/access_analysis_window.py`（后者仅增加单次尝试过滤入口，改动 ≤30 行）。
- **C · 2 个**：修改 `nr_log_workbench/analyzers/signaling_adapter.py`；新增 `nr_log_workbench/tests/test_multi_ue_cdl_integration.py`。

白名单外文件继续只读，含 `frame_detail_cache.py`、工作台 `core/`、既有测试和配置。
