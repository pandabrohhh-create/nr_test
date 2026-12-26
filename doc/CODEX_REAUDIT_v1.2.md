# 5G NR 日志智能诊断工作台 v1.2.0 · Batch 6 聚焦复核

## 一、复核裁决

**BLOCKED，暂缓封板。** 原 18 项中 **12 项已解决，6 项部分解决，0 项未解决**。P0-01 与 P0-05 在常规样本上通过，边界输入仍可导致额外用户被导出或密钥回显。两项均不能销号。

| 级别 | 已解决 | 部分解决 | 未解决 |
|---|---:|---:|---:|
| P0 | 3 | 2 | 0 |
| P1 | 6 | 4 | 0 |
| P2 | 3 | 0 | 0 |

- **候选范围**　`feat/web-ui-v1.2` 当前工作区，HEAD `fcdac66b15d067726bd66d16ef24092ea6528b5d`。`main` 和 `v1.1.0` 均为 `221ff83f56d3a9548843916b19642bb802f1c68f`。包含未跟踪实现，不能把结论直接套用到仅检出 HEAD 的副本。
- **原始依据**　逐项对照 `doc/CODEX_FINAL_AUDIT_v1.2.md:19–89`。首尾 SHA-256 相同，均为 `213700f0042f04548484571a973daea93d4b17f4a57cd15b6353c707def7b151`。
- **证据范围**　“实测”指本轮运行指定套件或直接执行真实函数。“受控复现”指用合成日志、内存配置、进程替身、写入替身或转译后的原前端回调固定输入与顺序。“静态”指按当前文件行号检查调用链。未核验范围详见第四节。下文路径均相对仓库根目录。
- **封板条件**　优先消除两条 P0 残余路径，回归六个部分解决项及第三节新增边界。发布前对包含必需未跟踪资源的实际交付快照复跑门禁。

## 二、18 项原问题逐条销号矩阵

| 原编号 | 复核结论 | 证据位置与核验方式 |
|---|---|---|
| P0-01　CSV 仅导当前筛选行 | **部分解决** | 实测及受控复现。`web/decoder_routes.py:138–164`、`web/decoder_service.py:448–472`、`web/export_guard.py:132–145` 在锁内检查代次、去重保序和复制。`frontend/src/components/decoder/FramesPanel.tsx:229–270`、`frontend/src/components/decoder/DecoderWorkspace.tsx:190–216` 的无快照回退与加载中旧快照仍会多导，见下。端口已接入 `web/decoder_helpers.py:251–267` 和 `frontend/src/components/decoder/decoderUtils.ts:245–261`。 |
| P0-02　源保护与独立保存框 | **已解决** | 实测、受控复现及静态。`web/dialog_helper.py:9,52–68,89–92,114–120`、`frontend/src/components/decoder/DecoderWorkspace.tsx:200–211` 使用 save_csv。`web/export_guard.py:11–14,17–83,86–129` 校验后缀、已知输入和 samefile，同目录暂存再替换。接入点为 `web/decoder_service.py:456–472`、`web/tools_runner.py:230–256,293–302`。覆盖的是 CSV 和 PHY、Ping 单图，PHY 全量产物仍走独立目录导出。 |
| P0-03　同 RNTI 两次释放隔离 | **已解决** | 实测及受控复现。`analyzers/du_drop_analyzer.py:207–211,242–249,302–311`、`analyzers/_du_timeline.py:382–425`。命令释放后清空 UL、DL、双向 HARQ 和辅助队列，兜底快照对短窗与长窗分别按同一上次释放边界严格取大于。`tests/test_du_ul_dl_rules.py:201–245` 通过。 |
| P0-04　切诊断、清会话后旧追问失效 | **已解决** | 实测及受控复现。`web/state.py:242–261,303–350`、`web/chat_routes.py:50–90` 固定诊断锁→会话锁顺序，原子取底账、目录、历史与代次，完成时比对，异常释放忙标记。`frontend/src/App.tsx:237–248,343–353,405–416,635–645,650–691` 和 `frontend/src/api/client.ts:273–280` 负责中止及丢弃过期响应。切诊断、重置均返回 409，历史为空。 |
| P0-05　配置及进度防密钥回显 | **部分解决** | 实测及受控复现。`web/routes.py:152–158,170–186,206–224,413–436,467–478`、`web/chat_routes.py:30–39,79–86` 接入检查，但 `web/serializer.py:105–129` 和 `cli.py:171–175` 忽略不足 6 字符的凭据。5 字符虚构标记仍回显，6 和 22 字符通过。未触及真实凭据。 |
| P1-01　历史突降与末段持续异常 | **部分解决** | 实测及受控复现。`analyzers/_du_timeline.py:213–221`、`analyzers/du_drop_analyzer.py:156–164,178–180,332–342`。单次 1.2 秒突降、19 秒释放已降为 WARN，sustained 为假。六用户复现仍被 `core/correlator.py:220–222` 和 `ai/qwen_client.py:133–143` 汇总为异常掉线。另有末段正常采样仍称缺样本，见第三节。 |
| P1-02　详情与回填版本 | **部分解决** | 实测及受控复现。`web/decoder_service.py:164–167,214–223,241–260,351–367,393–416`、`web/decoder_cache.py:54–59,82–93,100–115`、`web/decoder_routes.py:92–107`。切包请求返回 409，过期预热不入缓存。前台回填变更只阻止缓存，仍返回旧详情。`frontend/src/components/decoder/DecoderWorkspace.tsx:61–68` 用布尔值替代回填版本，`frontend/src/components/decoder/floating/frameDetailStore.ts:12–25,53–66` 无法区分两次成功回填。 |
| P1-03　动态 DU 图缓存 | **已解决** | 受控复现及静态。`web/routes.py:47–59,292–297` 两次同 key、不同图返回不同内容，均为 no-store、no-cache、must-revalidate。`frontend/src/App.tsx:250–254,774`、`frontend/src/components/diagnosis/ChartsTab.tsx:150,175`、`frontend/src/api/client.ts:168–172` 以 diagSeq 生成 v 参数。浏览器真实缓存命中未核验。 |
| P1-04　PHY 失败后来源 | **已解决** | 实测及静态。`web/tools_runner.py:107–121,153–163,176–184,194–217,238–255` 分离待处理与成功来源。`web/test_web_tools_launcher.py:354–399` 模拟 A 成功、B 失败，结果来源仍为 A，错误指向 B。`frontend/src/components/tools/PhyView.tsx:268–295` 标出上轮结果。 |
| P1-05　进程超时与过期注册 | **部分解决** | 实测及受控复现。`web/decoder_workers.py:59–77,161–162,210–221,257–261,276–281`、`web/decoder_service.py:93–126`、`web/tools_runner.py:40–57`。批量回收遇二次超时继续处理并保留未退出进程，晚注册被拒绝。解码工作线程自己的超时路径仍无条件注销未退出进程。 |
| P1-06　Host 与 Cookie POST Origin | **已解决** | 实测及静态。`web/server.py:127–156,322–335,343–365`、`web/test_web_security_sse.py:111–116,188–218,289–330`。错误端口、非法端口及 Cookie 缺 Origin 等 7 组拒绝用例通过。正确端口的 127.0.0.1、localhost、无 Origin 的有效令牌通道和 SSE 重放心跳通过。 |
| P1-07　双子项目类型检查 | **已解决** | 实测。`frontend/package.json:9` 依次运行 app 与 node 两个 tsconfig 的 noEmit 检查，退出 0，原 10 条错误未再出现。 |
| P1-08　IPv6 脱敏 | **部分解决** | 实测及受控复现。`ai/prompt_builder.py:24–28,42–66`、`ai/chat_service.py:122,152–158`。独立地址、方括号加端口和带作用域地址通过，回环与未指定地址按规则保留。字段名后紧邻英文冒号时，诊断消息和追问请求仍含完整 IPv6。 |
| P1-09　追问预算和历史上限 | **已解决** | 实测及受控复现。`ai/chat_service.py:21–23,152–180`、`web/state.py:22,333–345`、`web/test_web_chat.py:431–467`。22 条长历史加长底账的样例发出 6 条消息，content 合计 9,203 字符。连续完成 23 轮后服务端只保留最近 40 条，从第 4 轮开始。10,000 按消息正文字符计，不含 JSON 字段和协议开销。 |
| P1-10　分离 NACK 密集段 | **已解决** | 实测及受控复现。`analyzers/_du_timeline.py:136–171`、`tests/test_du_ul_dl_rules.py:268–290`。150 条反馈中间隔 100 个 ACK，选出的末段为 12.5–14.8 秒，20 次 NACK、83.33%，不再跨越中间正常期。 |
| P2-01　辅助事件按 20 秒窗裁切 | **已解决** | 实测。`analyzers/_du_timeline.py:296–307,363–376,395–408`、`tests/test_du_ul_dl_rules.py:293–309`。1 秒 SR、2 秒调度失败至 31 秒释放时用户计数各为 0，全局计数各为 1。 |
| P2-02　0 RB 功率基准 | **已解决** | 实测及受控复现。`analyzers/_du_timeline.py:71–82`、`tests/test_du_ul_dl_rules.py:299–310`。两条 0 RB 采样未形成同 RB 突降，CRC 对、错各保留 1 次。其他异常指标仍可独立产生 WARN。 |
| P2-03　浮窗层叠隔离 | **已解决** | 静态。`frontend/src/components/decoder/floating/WindowManager.tsx:486–529`、`frontend/src/components/decoder/floating/types.ts:68`、`frontend/src/components/decoder/floating/FloatingWindow.tsx:504–506`、`frontend/src/components/decoder/floating/CompareWindow.tsx:542–544`。Portal 外层 z-40 isolate，内部从 1 起排，子窗恢复 pointer-events-auto。`frontend/src/components/ui/ContextMenu.tsx:95` 和 `frontend/src/components/ui/overlays.tsx:92,183,421` 的菜单、Toast、弹窗均为 z-50。`doc/UI_SPEC_AND_AUDIT.md:36` 已同步。真实窗口层叠与点击未核验。 |

### 五项 P0 反例与封板判据

1. **P0-01，正常导出正确，但不能在快照失效时继续导出。** 三行 A、B、C，对 A/B 多选并限定 Setup，实际前端筛出索引 [0,1]，正常回调提交相同索引，后端只交给写入器帧 1、2。端口 38473 两端都只命中帧 2。传 [1,0,1] 得帧 2、1，空数组、布尔索引、越界、缺代次均 400。有行时旧代次 409；重解码已清空行时，`web/decoder_service.py:458–461` 先返回 400。
   
   **仍可多导的路径**　同一路径重解码会清空引用，但保留当前筛选。在接入分析子页面时帧表未挂载，无法补回引用，顶部导出仍可用。用 Node 在内存转译并执行 `frontend/src/components/decoder/DecoderWorkspace.tsx:190–223` 的原回调，缺快照时只发送旧式 filters。`frontend/src/components/decoder/decoderUtils.ts:87–101` 丢失多选 IMSI 和消息名，后端 `web/decoder_service.py:466–470` 复现输出全部 3 行。另在 loading 为真时，`frontend/src/components/decoder/FramesPanel.tsx:264–270` 跳过同步，旧的 [0,1,2] 仍被原回调提交，尽管当前显示集合为 [0,1]。触发入口见 `frontend/src/components/decoder/DecoderWorkspace.tsx:109–128,416–424,537–559`。**最小修复**　刷新、切页、筛选改变时立即作废快照，缺少与当前代次及筛选相符的快照时禁用导出。禁止静默退回丢列的 filters。后端先校验代次再判断行数。

2. **P0-02，原覆盖路径被拦截。** 当前源抓包、另一抓包和普通日志作为 CSV 目标均 400，合法大写后缀通过。模拟 samefile 命中时返回 400，写入器调用数 0。PHY 与 Ping 单图均拒绝抓包和受保护输入，合法 PNG 各进入一次复制。用文件系统替身检查 CSV、PNG 两条路径，成功时各调用一次 replace，模拟替换失败时各清理一次临时文件。`web/test_web_decoder.py:457–466` 另在隔离目录验证真实 CSV 内容及另一抓包未变，`web/test_web_tools_launcher.py:402–416` 验证独立对话框默认 .csv。未在用户磁盘创建硬链接或覆盖真实文件。

3. **P0-03，原误诊不再复现。** 1.0 秒正常、1.2 秒同 4 RB 突降，附加下行 NACK、双向 HARQ 终败、SR。1.5 与 8 秒分别执行 cmd，或 1.5 与 2 秒分别执行 RlsList。两种路径第一代 CRITICAL，第二代 INFO。第二代短窗样本、CRC 错、下行 NACK、两类 HARQ 和 SR 均为 0。另放入与上次 RlsList 同时间戳的采样，也未进入下一代。先有 RlsList 再有 cmd 时仅保留命令释放，首代突降证据仍在。

4. **P0-04，旧追问不会提交。** 诊断 A 和目录 A 原子取出，模型替身返回前完成 B，路由返回 409。B 的追问中重置历史也返回 409，两次历史长度均为 0，忙标记均复位。异常分支返回 502 后仍能接收下一轮。Node 执行 `frontend/src/App.tsx:237–248,650–682` 原回调，作废时信号已中止，迟到成功响应被丢弃，追加次数为 0。模型网络取消时延、真实窗口操作未核验。

5. **P0-05，短凭据例外仍然泄露。** 用 5、6、22 字符虚构标记分别模拟配置。6、22 字符误填模型名和地址均被拒绝，读取设置、追问历史及模拟进度无原串。5 字符时，配置保存返回 200 并到达写入替身，读取设置与追问历史的模型字段、CLI 模型进度、SSE 的 task_progress 和 task_failed 均含完整标记。接口没有与该长度例外配套的凭据准入限制。测试只输出长度、布尔值和状态码。**最小修复**　对所有接受的非空凭据统一检查，取消 `web/serializer.py:112,120` 与 `cli.py:172` 的长度豁免。若产品确实拒绝短凭据，应同时处理旧配置和环境覆盖，并保证拒绝路径不回显。补 5/6 字符以及提交新密钥的边界断言。

### 其他尚未销号项

- **P1-01**　6 个 RNTI 只有早期突降，末段全部无样本，群体总判仍为“存在异常掉线，优先排查 Insufficient_Evidence”。`core/correlator.py:220–222` 将所有 WARN 计入异常，`ai/qwen_client.py:133–143` 又据此断言掉线。应把仅历史异常单列，不用于持续异常结论。单用户在没有末段证据时已能给出证据不足。
- **P1-02**　详情提取中完成回填，当前主行身份已变为 Z，前台路由仍 200 返回旧 A，后端未缓存旧结果。Node 测得切包和首次回填能抛 AbortError，但同一代第二次成功回填，前后键同为 5:1，旧结果再次入缓存。实际强制重分析入口为 `frontend/src/components/decoder/AccessAnalysisPanel.tsx:415`。应把递增的 backfill_ver 输出到状态接口和前端命名空间，前台也要拒绝或重取过期结果，已打开窗口随版本刷新。
- **P1-05**　两个替身二次超时后都被尝试终止，集合保留 2 个。过期注册返回假且执行终止。再让真实解码工作函数走超时分支，替身在 kill 后仍未退出，`web/decoder_workers.py:210–214,257–261` 却报告“已终止进程”，最终不再跟踪。应依据 kill_proc 返回值及 poll 结果决定注销，失败时保留待回收记录并准确报告状态。未对真实 TShark 做强制超时实验。
- **P1-08**　同一段合成文本里，空格分隔的 `fd00::1` 已替换，`src:fd00::1` 与 `dst:2001:db8::42` 却保留原地址。诊断 build_messages 与追问请求替身均已复现。`ai/prompt_builder.py:25–28` 的左边界排除了冒号。应支持日志字段分隔符并保留完整的 IPv6 校验，回归端口、时间串和回环地址。

## 三、Batch 6 新引入缺陷

**未发现独立于原 P0 的新阻断缺陷。** 第二节的残余问题仍决定封板裁决。以下两项由新增代码路径触发，不重复计入 18 项。

### 新增 P1 · 大表导出请求超过既有 1 MiB 上限

- **证据与触发**　`frontend/src/components/decoder/FramesPanel.tsx:264–270` 收集全部显示行号，`frontend/src/api/client.ts:90–95,253–264` 以 JSON 整包提交。`web/server.py:17,193–203` 限制请求体为 1,048,576 字节。受控复现中，目标名 demo.csv、代次 5、连续索引 0 至 169999 的实际 Node 序列化体为 **1,078,947 字节**。服务端原解析方法返回“请求体超出允许大小限制”，`web/server.py:362–364` 映射为 400。
- **影响与最小修复**　大表即使完全不筛选也可能无法导出。优先用连续区间或服务端绑定代次的筛选快照表示选集，保持总量和越界校验。不可直接退回缺失筛选列的旧接口。增加恰好低于和超过上限的回归测试。

### 新增 P2 · 末段有采样时仍提示“缺少空口采样”

- **证据与触发**　`analyzers/_du_timeline.py:213–221` 以无末段异常推导 historical_drop_no_late，`analyzers/du_drop_analyzer.py:332–342` 将其解释为缺少采样。1.2 秒突降，18.5 秒收到一次正常 CRC、SINR 30 dB，19 秒释放。实测 recent_samples 为 1，摘要同时显示 BLER 0% 和“临近释放末段缺少空口采样”。
- **最小修复**　按末段采样数区分“无采样”“样本不足以确认恢复”和“有持续异常”，并使时间描述与 20 秒历史窗一致。

### 专项回归排查

| 审查点 | 结果及范围 |
|---|---|
| 导出锁与原子替换 | 静态及受控复现。`web/export_guard.py:17–48` 顺序获取三类输入快照，`web/decoder_service.py:456–472` 在解码锁外完成路径校验和写出，`web/tools_runner.py:238–255,293–301` 在工具锁外调用保护逻辑，未见原锁重复进入。未核验网络盘、并发改名和硬链接实物替换。 |
| Host、Origin 与 SSE | 实测及静态。`web/server.py:127–156,322–335,343–365` 保留本地别名和合法端口，Cookie 写请求要求 Origin，SSE GET 校验 Host 与会话，未套用写请求来源要求。指定认证、心跳、重放用例均通过。真实 Edge 和 pywebview 外壳未核验。 |
| 解码服务与缓存锁 | 静态及受控复现。`web/decoder_cache.py:31–43,100–115,152–179` 在调用 loader 前释放条件锁，foreground 的 yield 不持锁。`web/decoder_service.py:214–223,351–367,393–416` 在载荷提取处释放服务锁。预热中触发回填、前台提取中切包均返回，未见双向持锁环路。未做长时间调度压力测试，不能据此保证所有交错均无死锁。 |
| 浮窗与全局浮层 | 静态。独立容器位于 document.body，子窗可接收指针，外层空白区不拦截点击。菜单、Modal 和 Toast 的层级高于容器，路径及行号见 P2-03。当前 JS 产物可检索到 z-40 isolate 与 save_csv。真实渲染、焦点和缩放未核验。 |

## 四、实跑验证结果与交付前最终检查项

### 本轮运行记录

Windows PowerShell，Python 3.11.5、Node v24.18.0。Shell 共 6 次调用，含只读读取、合并门禁、受控验证和报告写入。所有 Python 入口均使用 `PYTHONDONTWRITEBYTECODE=1` 和 `python -B`。两组 pytest 在临时隔离副本中各跑一次，顺序执行，额外禁用缓存并开启短回溯和跳过摘要。副本包含当前业务代码、测试和项目示例配置，不包含真实敏感配置。测试生成的模拟配置与缓存均在临时目录。前端直接使用原目录本地依赖，没有重建 dist。

| 命令 | 本轮精确结果 |
|---|---|
| `python -B -m pytest tests/test_invariants.py tests/test_du_ul_dl_rules.py tests/test_batch4_cli_and_report.py -q` | **16 passed**，12.58 秒，退出 0 |
| `python -B -m pytest web/ -W error::pytest.PytestUnhandledThreadExceptionWarning -q` | **29 passed**，18.14 秒，退出 0。未捕获线程异常警告 0。另有 1 条既有 `tools/cpcs_cdl/frame_detail_cache.py:1` 字符串转义 DeprecationWarning |
| frontend 下 `npm.cmd run typecheck` | app 与 node 两个子项目依次执行，0 错误，退出 0 |
| frontend 下 `node --experimental-strip-types --test src/components/decoder/floating/diffAlign.test.ts src/components/decoder/floating/magnet.test.ts` | **12 passed**，失败 0，跳过 0，128.6162 ms，退出 0 |

**指定自动化测试合计 57/57 通过（100%）**。类型检查单列，额外反例不计入套件分母。未向真实模型或外部系统发送数据，未实际覆盖用户文件，未执行 Git 提交、打标或推送。

### 交付检查

- **冻结目录通过。** `git diff --name-only main -- tools ui` 为空，另查非忽略未跟踪文件也为空。初审报告哈希未变。
- **行数通过。** Git 清单内已跟踪及非忽略未跟踪的 tools 外非测试 Python 文件共 44 份，逐份以 UTF-8-SIG 和 splitlines 计数，全部 ≤500 行。最长为 `core/correlator.py` 493 行，`web/decoder_service.py` 487 行，`web/routes.py` 478 行，`web/export_guard.py` 145 行。`tests/test_invariants.py:54–66` 的行数门禁也通过。
- **发布快照未核验。** 相对 main 的已跟踪差异为 63 个文件，增加 19,508 行、删除 100 行。`frontend/dist/index.html:7–8` 引用下面两份新资源。仅取已跟踪差异会缺少它们以及若干导入依赖。正式交付需确认所需新文件已纳入快照，旧资源删除与入口同步。不要把文档、测试与运行时依赖混为同一类发布文件。

**写入本报告前的 23 份未跟踪文件**（不含新生成的本报告）如下。

1. `ai/chat_service.py`
2. `analyzers/_du_timeline.py`
3. `doc/CODEX_FINAL_AUDIT_v1.2.md`
4. `frontend/dist/assets/index-CZ9MFvP0.js`
5. `frontend/dist/assets/index-tEwtyEp6.css`
6. `frontend/src/components/assistant/AiAssistantDrawer.tsx`
7. `frontend/src/components/decoder/ColumnFilterMenu.tsx`
8. `frontend/src/components/decoder/floating/CompareColumnHeader.tsx`
9. `frontend/src/components/decoder/floating/CompareWindow.tsx`
10. `frontend/src/components/decoder/floating/FloatingWindow.tsx`
11. `frontend/src/components/decoder/floating/WindowManager.tsx`
12. `frontend/src/components/decoder/floating/diffAlign.test.ts`
13. `frontend/src/components/decoder/floating/diffAlign.ts`
14. `frontend/src/components/decoder/floating/frameDetailStore.ts`
15. `frontend/src/components/decoder/floating/magnet.test.ts`
16. `frontend/src/components/decoder/floating/types.ts`
17. `frontend/src/components/decoder/floating/useDragMagnet.ts`
18. `frontend/src/components/decoder/floating/useWindowGeometry.ts`
19. `frontend/src/components/ui/ContextMenu.tsx`
20. `tests/test_du_ul_dl_rules.py`
21. `web/chat_routes.py`
22. `web/export_guard.py`
23. `web/test_web_chat.py`
