# 5G NR 日志智能诊断工作台 v1.2.0 · Batch 6.1 最终签字复核

## 一、最终签字裁决

**BLOCKED · 暂缓 v1.2.0 封板。** 8 处遗留边界中，4 项已解决，4 项部分解决。指定自动化测试 69/69 通过，两个 TypeScript 子项目均通过。阻断依据是受控复现的跨用户导出，不是测试失败。

**关键反例**　页面在解码代次 5、回填版本 1 按用户 A 选中第 0 行。同包重新关联后，版本升至 2，第 0 行改属 B。原导出请求仍获 HTTP 200，实际传给 CSV 写入器的身份为 B。版本变化没有使该快照失效。应先确保不会导出筛选以外的用户，再签字。

- **签字对象**　`feat/web-ui-v1.2` 当前工作区，HEAD `fcdac66b15d067726bd66d16ef24092ea6528b5d`。`main` 与 `v1.1.0` 同为 `221ff83f56d3a9548843916b19642bb802f1c68f`。范围限定为 `doc/CODEX_REAUDIT_v1.2.md:22,26–28,31,34,66–75` 的 8 处边界。
- **证据范围**　“实测”指本轮运行指定门禁和真实函数。“受控复现”使用合成日志、内存配置、写入或进程替身，以及在 Node 中转译执行的原前端函数及回调。“静态”指当前文件调用链。以下路径相对仓库根目录。未核验的真实环境见第三节。

## 二、8 处遗留边界逐条销号表

| 编号 | 结论 | 证据位置与核验方式 |
|---|---|---|
| 1 · P0-01 失效快照与代次 | **部分解决，阻断** | 受控复现、实测及静态。`frontend/src/components/decoder/FramesPanel.tsx:48–54,169–208,300–340`、`frontend/src/components/decoder/DecoderWorkspace.tsx:122–152,246–289,485–487`。切包、重解码、加载、筛选签名改变、搜索待同步、切接入分析、旧加载代次和空集均未发出导出请求，正常请求仅带代次和区间，未回退 filters。`web/decoder_service.py:453–477` 锁内先查代次，空表旧代次 409、当前代次 400。**同包回填变化仍能复用旧快照**，见下文 A。 |
| 2 · 新增 P1 大表导出上限 | **部分解决** | 受控复现及实测。`frontend/src/components/decoder/FramesPanel.tsx:57–74`、`frontend/src/api/client.ts:253–270`、`web/export_guard.py:148–174`、`web/decoder_routes.py:145–168`。连续 170,000 行压成 `[[0,169999]]`，请求 67 字节，后端选出 170,000 行。重叠区间首次出现顺序正确。隔行选出 85,000 行仍超限，见 B。 |
| 3 · P0-05 短凭据零豁免 | **已解决** | 实测及受控复现。`web/serializer.py:105–130`、`web/routes.py:152–158,170–186,206–224,413–436,467–478`、`web/chat_routes.py:30–39,79–86`、`cli.py:171–175`。5 字符虚构标记误填模型、地址或与本次新密钥重合，保存均为 400，写入替身 0 次。有效配置含标记时在线诊断入口返回 400。设置、追问历史、CLI 进度和模拟 SSE 的开始、进度、失败载荷均未回显。`web/test_web_chat.py:414–427`、`web/test_web_security_sse.py:333–398` 通过。 |
| 4 · P1-01 纯历史突降群体定界 | **已解决** | 实测及受控复现。`core/correlator.py:220–225` 将仅历史突降独立计数，`ai/qwen_client.py:125–149` 排除这类掉线断言。6 个不同 RNTI 均在 1.0 秒正常、1.2 秒突降、19 秒释放，末段无采样。汇总为“0 次空口异常、6 次仅历史突降待核实”，离线总判要求核实，未断言“存在异常掉线”。`tests/test_du_ul_dl_rules.py:289–306` 通过。核心关联器 496 行，满足 ≤498。 |
| 5 · 新增 P2 末段单采样文案 | **已解决** | 实测及受控复现。`analyzers/_du_timeline.py:213–229,275–276,420–425,441–445`、`analyzers/du_drop_analyzer.py:138–140,156–167,339–350`。末段 0 条为 `no_late_samples`，18.5 秒增加 1 条正常 CRC 后为 `insufficient_late_samples`，文案为“仅 1 条采样不足以确认恢复”，不再称无采样。`tests/test_du_ul_dl_rules.py:174–198,248–286` 通过，真机 1ue_diaoxian 未跳过，RNTI 17044 仍 CRITICAL、持续异常，定界 MAC/DU。 |
| 6 · P1-02 帧详情与回填版本 | **部分解决** | 实测、受控复现及静态。`web/decoder_service.py:220–228,249,393–421`、`web/decoder_workers.py:394–427,481–490`、`frontend/src/components/decoder/DecoderWorkspace.tsx:70–81,155–184`、`frontend/src/components/decoder/floating/frameDetailStore.ts:12–25,56–70`。并发回填后响应和缓存正确，前端命名空间能区分连续重分析。已打开浮窗仍可优先显示旧身份，见 C。 |
| 7 · P1-05 解码超时与进程注销 | **部分解决** | 实测及受控复现。`web/decoder_workers.py:59–77,210–238,250–267`、`web/decoder_service.py:99–131`。主输出等待超时的两种文案及 poll 注销条件正确，`web/test_web_decoder.py:478–496` 通过。标准输出已结束、进程等待另行超时且终止失败时，仍会发布完成事件，见 D。 |
| 8 · P1-08 冒号前缀 IPv6 | **已解决** | 实测及受控复现。`ai/prompt_builder.py:24–29,43–74`、`ai/chat_service.py:122,152–158`、`web/test_web_chat.py:430–462`。输入 `src:fd00::1 dst:2001:db8::42 [fd00::1]:38412 fe80::1`，输出 `src:fd00::xxxx dst:2001::xxxx [fd00::xxxx]:38412 fe80::xxxx`。时间 `10:52:23`、`::1`、`::` 保留。关闭开关时原串不变。诊断消息与追问请求替身均验证通过。 |

### A · P0-01　快照仍未绑定用户回填版本

**触发与结果。** Node 执行原导出回调，打开保存框时选中 A。等待期间同一抓包的回填版本由 1 变 2，保存返回后仍发送 `decode_gen=5` 与 `row_ranges=[[0,0]]`。Python 侧实际调用两次回填提交，模拟 A、B 身份归属对调。再将原快照传给导出路由，返回 200，写入替身捕获 B。另模拟回填后的帧列表刷新失败，旧数据仍在，loading 结束后同代次、同筛选签名使快照再次就绪。未写出用户 CSV。

**原因。** `web/decoder_service.py:140–173,304–326` 在回填后递增版本，但列表响应不包含同锁取得的版本。`frontend/src/components/decoder/FramesPanel.tsx:169–208,300–326` 未检查回填版本或请求失败状态。`frontend/src/components/decoder/DecoderWorkspace.tsx:266–282` 在打开对话框前捕获快照。`frontend/src/api/client.ts:253–270` 与 `web/decoder_routes.py:138–164` 未传递回填版本，`web/decoder_service.py:458–477` 只校验解码代次。

**最小修复与验收。** 在同一把锁内返回列表、decode_gen 和 backfill_ver。快照与请求携带这两个版本，锁内任一不匹配返回 409。刷新开始或失败时清除快照，成功同步后再启用。回归“在保存框打开期间完成重分析”与“同代次刷新失败”，两者都不能写出 B。

### B · 新增 P1　稀疏筛选会抵消区间压缩

**触发与结果。** 同样的 170,000 行，固定目标名 demo.csv、解码代次 5，用原 compressRowIndices 和 JSON 序列化逻辑计算。后端用原请求体解析方法复核连续和隔行两组。

| 选集 | 行数 | 闭区间数 | 请求字节 | 结果 |
|---|---:|---:|---:|---|
| 全部连续 | 170,000 | 1 | 67 | 实测解析成功，首尾索引 0、169999 |
| 每 3 行取 1 行 | 56,667 | 56,667 | 832,648 | 实测大小低于限额，未发 HTTP 请求 |
| 每 2 行取 1 行 | 85,000 | 85,000 | 1,248,946 | 实测解析器拒绝，超过 1,048,576 字节 |

`web/server.py:17,193–203,362–364` 的限制仍生效。此情形可以来自交替出现的两类信令。服务端对 `[[4,5],[2,4],[3,4]]` 返回索引 4、5、2、3，空数组、越界、负数、布尔端点、浮点端点、倒序和缺端点均为 400。`web/test_web_decoder.py:442–452` 覆盖连续区间和常规错误输入，未覆盖碎片化选集。

**最小修复与验收。** 保留连续区间快路径。选集过于分散时切到有界位图或与双版本绑定的服务端选集，避免退回丢列筛选。验证 17 万行隔行筛选能精确导出 85,000 行且不提高通用请求体上限。

### C · P1-02　缓存更新正确，已打开浮窗显示值仍可能过期

**已通过。** 前台提取期间连续三轮回填，版本依次为 1、2、3。身份从 A 更新至 B、C，再清空，row_meta 与 key_fields 同步，源端口保留，三轮均命中新版本缓存。`web/test_web_decoder.py:455–475` 的 HTTP 回归通过。Node 实测同一路径从 `g5|b0` 到 `g5|b1`、`g5|b2` 再到 `g6|b0`，每次迟到请求均为 AbortError，旧缓存未回写。

**剩余反例。** `frontend/src/components/decoder/floating/WindowManager.tsx:101–103,403–415,496,511` 切换缓存并更新窗口 meta，但已打开窗口仍按相同 ID 保留实例。`frontend/src/components/decoder/floating/FloatingWindow.tsx:149–154,284–296,435–438,475,593–601` 持有独立 detail，加载依赖没有回填版本，显示与复制优先取旧 detail。内存执行刷新回调，收到新身份 B，再用当前显示表达式计算，仍返回 A 和旧 C-RNTI 11。此项为原函数受控复现，未实测浏览器像素。`frontend/src/components/decoder/floating/CompareColumnHeader.tsx:318` 静态检查也存在旧详情优先取值。

**最小修复与验收。** 将缓存版本键传给已打开的详情组件，版本改变时使本地 detail 和 detailsMap 失效并重新读取，或按版本重挂载内容区。验证同帧 A→B→空的标题、复制内容和关键字段一致。

### D · P1-05　输出结束后的进程超时仍可能被当作成功

**已通过。** 模拟 300 秒输出等待超时，终止成功时提示“已终止进程”，注销 1 次。终止失败时提示“进程仍在退出中（已保留待回收）”，注销 0 次且仍被跟踪。`web/decoder_workers.py:265–266,283–284,327–328` 的注销调用均检查了进程是否退出。

**剩余反例。** 让进程替身先输出 1 条合法帧并结束标准输出，随后 wait(10) 超时、终止失败且 poll 仍为空。实际工作函数返回错误为空、行数 1、事件 decoder_completed，进程仍在跟踪集合。`web/decoder_workers.py:222–232` 忽略了第二条超时路径的 kill_proc 返回值，又把空退出码折算成 0，随后第 250–261 行提交成功结果。

**最小修复与验收。** 第二条等待超时路径同样按确认退出状态生成错误并中止成功提交。未确认退出时保留跟踪。补测标准输出已结束、进程仍存活的组合，断言仅发布 decoder_failed。

## 三、实跑验证汇总与正式封板前 Git 提交核对

### 门禁与只读范围

Windows PowerShell，Python 3.11.5、Node v24.18.0。共 5 次 Shell 调用，均设置 `PYTHONDONTWRITEBYTECODE=1`，Python 入口使用 `python -B`。两组 pytest 在包含当前源码及测试的临时隔离副本中顺序各执行一次，附加禁用缓存、短回溯和跳过摘要。副本不带真实本地配置，测试夹具使用虚构值。前端使用本地依赖，未构建 dist。

| 实跑命令 | 结果 |
|---|---|
| `python -B -m pytest tests/test_invariants.py tests/test_du_ul_dl_rules.py tests/test_batch3_correlator_and_ai.py tests/test_batch4_cli_and_report.py -q` | 26 通过，20.78 秒，退出 0 |
| `python -B -m pytest web/ -W error::pytest.PytestUnhandledThreadExceptionWarning -q` | 31 通过，20.24 秒，退出 0。未捕获线程异常警告 0，另有 1 条既有 `tools/cpcs_cdl/frame_detail_cache.py:1` 字符串转义 DeprecationWarning |
| frontend 下 `npm.cmd run typecheck` | `frontend/package.json:9` 的 app、node 两个子项目均通过，退出 0 |
| frontend 下 `node --experimental-strip-types --test src/components/decoder/floating/diffAlign.test.ts src/components/decoder/floating/magnet.test.ts` | 12 通过，0 失败，0 跳过，142.9877 ms，退出 0 |

**合计 69/69 通过（100%）。** 类型检查及独立反例单列。未核验真实模型外发、真实浏览器完整交互、真实 TShark 长时间挂起或杀进程，以及源码与 dist 的可复现构建一致性。前两份报告复核前后哈希一致。未执行 Git 提交、打标或推送。

### 封板前检查

- **冻结目录与行数。** `git diff --name-only main -- tools ui` 及两目录非忽略未跟踪清单均为空。按 Git 清单统计 tools 外非测试 Python 文件 44 份，全部 ≤500 行。最长为 `core/correlator.py` 496 行，其次为 `web/decoder_service.py` 492 行、`web/decoder_workers.py` 491 行。`tests/test_invariants.py:54–66` 门禁通过。
- **提交边界。** 相对 main 的已跟踪差异为 63 个文件，增加 19,784 行、删除 103 行。写本报告前还有 24 份未跟踪文件，已在下方列全。应明确核对业务依赖、新测试、审计文档的交付范围。仅提交已跟踪差异会遗漏必要模块。
- **发布资源。** `frontend/dist/index.html:7–8` 当前引用 `index-B8adwnpb.js` 和 `index-tEwtyEp6.css`，两份资源均在磁盘但尚未跟踪。当前 JS 可检索到 row_ranges、decode_gen 和 backfill_ver。发布提交需同时覆盖入口文件、两份新资源以及旧 `index-A05hrZ4l.js`、`index-R8_QaJ5B.css` 的删除。复测修复后，应以正式生成的最终资源名重新核对。
- **签字前验收。** A 项应证明旧回填版本绝不会写出其他用户。B、C、D 项分别补稀疏选集、已打开窗口身份切换、输出结束后进程超时用例。对实际拟交付快照重新运行上述门禁。

**写入本报告前的未跟踪清单**

- `ai/chat_service.py`
- `analyzers/_du_timeline.py`
- `doc/CODEX_FINAL_AUDIT_v1.2.md`
- `doc/CODEX_REAUDIT_v1.2.md`
- `frontend/dist/assets/index-B8adwnpb.js`
- `frontend/dist/assets/index-tEwtyEp6.css`
- `frontend/src/components/assistant/AiAssistantDrawer.tsx`
- `frontend/src/components/decoder/ColumnFilterMenu.tsx`
- `frontend/src/components/decoder/floating/CompareColumnHeader.tsx`
- `frontend/src/components/decoder/floating/CompareWindow.tsx`
- `frontend/src/components/decoder/floating/FloatingWindow.tsx`
- `frontend/src/components/decoder/floating/WindowManager.tsx`
- `frontend/src/components/decoder/floating/diffAlign.test.ts`
- `frontend/src/components/decoder/floating/diffAlign.ts`
- `frontend/src/components/decoder/floating/frameDetailStore.ts`
- `frontend/src/components/decoder/floating/magnet.test.ts`
- `frontend/src/components/decoder/floating/types.ts`
- `frontend/src/components/decoder/floating/useDragMagnet.ts`
- `frontend/src/components/decoder/floating/useWindowGeometry.ts`
- `frontend/src/components/ui/ContextMenu.tsx`
- `tests/test_du_ul_dl_rules.py`
- `web/chat_routes.py`
- `web/export_guard.py`
- `web/test_web_chat.py`
