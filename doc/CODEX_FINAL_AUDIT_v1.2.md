# 5G NR 日志智能诊断工作台 v1.2.0 候选版终审

## 一、终审裁决

**BLOCKED · 5 项 P0、10 项 P1、3 项 P2。** 当前工作区能通过指定的 49 个自动化用例，但复现了筛选外用户被导出、源文件保护缺口、跨次释放误诊、跨诊断追问串案和已存凭据通过其他字段回显，暂不建议发布。

| 审查基准 | 本轮证据 |
|---|---|
| 仓库 | `D:/gemini_test/ai_competition/nr_log_workbench`，分支 `feat/web-ui-v1.2` |
| 基线 | `main` 与 `v1.1.0` 都指向 `221ff83f56d3a9548843916b19642bb802f1c68f` |
| 候选快照 | HEAD 为 `fcdac66b15d067726bd66d16ef24092ea6528b5d`。审查和测试包含磁盘上的未提交改动、21 个未跟踪文件及当前 dist。结果不适用于仅检出 HEAD 的版本。 |
| 负载与边界 | 单机单用户，浏览器或嵌入窗口同时发起 SSE、诊断、追问、解码、预热及导出。以同机快速切换样本、重复 RNTI、多人抓包为主要错配场景。未做大规模压力测试。 |
| 证据等级 | “实测”指本轮运行原函数、单元测试或集成测试。“受控复现”用合成数据或替身固定调用顺序，保留实际判断分支。“静态”表示核对了源码调用链。真实外部环境未运行的部分明确标为“未核验”。 |

**交付边界。** `git diff --stat main` 仅统计已跟踪的 63 个文件。`web/server.py:13` 引用的 `web/chat_routes.py`、`web/chat_routes.py:6` 引用的 `ai/chat_service.py`、`analyzers/du_drop_analyzer.py:13` 引用的 `analyzers/_du_timeline.py` 均在未跟踪清单中。`frontend/dist/index.html:7–8` 当前引用的 JS 和 CSS 在磁盘存在，均未跟踪，旧资源已标记删除。只按已跟踪差异交付会缺依赖。封版前需用实际交付清单核对这 21 份文件，包括新测试及浮窗目录。该项是快照范围说明，未把开发中的 Git 状态计作业务缺陷。

## 二、Blocker / P0 阻断缺陷清单

### P0-01　CSV 导出包含已被筛掉的用户

- **证据**　`frontend/src/components/decoder/FramesPanel.tsx:173–190,224–259`、`frontend/src/components/decoder/decoderUtils.ts:87–101,177–209,245–261`、`frontend/src/components/decoder/DecoderWorkspace.tsx:181–200`、`web/decoder_helpers.py:209–267`、`web/decoder_service.py:453–470`、`web/decoder_workers.py:470–479`。
- **受控复现**　构造三行，身份代号 A、B、C，前两行为 Setup，第三行为 Release。实际 Node 函数对 IMSI 多选 A/B 和消息名单选 Setup 都只显示 2 行。两个导出请求的 IMSI 都变为空字符串，也不含消息名条件。Python 实际导出逻辑给写入替身传了 3 行。端口检索也不一致，前端检索串包含端口，后端按相同端口搜索得到 0 行。
- **影响**　过滤后的表与交付 CSV 不一致。已回填时 CSV 带有 IMSI 和 C-RNTI，可能把其他终端身份交给接收方。未实际写出用户文件。
- **最小修复**　导出时传递当前解码代次和完整筛选后的稳定行号，服务端在同一把锁内校验代次、范围并按行号导出。或统一两端七列多选及关键词匹配实现。验收应逐行比较页面与 CSV 的帧号和身份，覆盖多选、空结果、端口及跨包。

### P0-02　导出可覆盖其他抓包，CSV 保存框确认的目标还可能在写前改变

- **证据**　`web/decoder_routes.py:136–149`、`web/decoder_service.py:453–470`、`web/decoder_workers.py:475–479`、`web/tools_runner.py:227–240,277–290`、`web/dialog_helper.py:107–115`、`frontend/src/components/decoder/DecoderWorkspace.tsx:185–199`。
- **受控复现**　当前源为 A。写入函数换成记录器，导出到 A 被拒绝，另一份抓包和普通日志路径均到达写入函数。实际写入分支以 `w` 打开目标。另据静态代码，Tk 对话框默认扩展名是 PNG，前端会将返回的 PNG 路径换成 CSV，已有同名 CSV 时原对话框没有针对最终目标确认。PHY、Ping 单图导出也只比较各自当前输入。
- **影响**　已授权的本地用户选错目标或同名冲突时可能丢失抓包、日志或旧导出。当前同路径 pcap 保护有效。未做破坏性写入，未声称存在未授权远程访问。
- **最小修复**　给 CSV 单独的保存模式。服务端按导出种类限制后缀、禁止覆盖输入文件并检查已有文件是否为同一实体。默认排他创建，确需替换时针对规范化后的最终文件再次确认，确认后原子替换。

### P0-03　同一 RNTI 的两次释放共用旧空口证据

- **证据**　`analyzers/du_drop_analyzer.py:152–164,199–208,238–245,298–307`、`analyzers/_du_timeline.py:348–376`、`core/correlator.py:303–309`。
- **受控复现**　同一 RNTI 在 1.0 秒有正常 4 RB 采样，1.2 秒有同 RB 功率突降和 CRC 错，1.5 秒与 8 秒各有一次释放命令，中间没有新采样。第二次 `ul_samples=0`，时间线仍有 1 次 CRC 错，两条释放均为 CRITICAL。摘要中的 E1、E2 均引用 1.2 秒的突降。把两次命令改为 1.5、2 秒的 RlsList，第二次又出现时间线 CRC 错为 0、原始样本 2 条、BLER 50% 的矛盾。
- **原因与影响**　命令路径只弹出短窗 history，20 秒队列未切代。兜底路径仅对部分队列设置上次释放下界。重复释放或编号复用时会重复计入掉线，甚至把上一用户的异常归给下一用户。
- **最小修复**　按 RNTI 同步划分原始样本、上下行及 HARQ 队列。命令路径消费后重置该代，兜底快照按同一下界截取全部样本，且不能在确认无命令之前破坏主路径。补充“第二代无数据”和“新用户只有低功率、没有同代基准”两种回归。

### P0-04　切换诊断时，旧追问可混入新底账或重新显示

- **证据**　`web/chat_routes.py:48–84`、`web/state.py:223–256,277–313`、`frontend/src/App.tsx:382–396,612–646`、`web/test_web_chat.py:320–350`。
- **受控复现**　① 读出 A 的 payload 之后、取目录和会话代次之前完成 B，实际处理函数把 A 的数据和 B 的目录交给同一轮问答，并将回复写入 B 的历史。② 请求 A 已开始，在模型返回前完成 B，服务端历史为空，但路由仍返回 HTTP 200 和 A 的消息。前端第 632 行无条件追加该响应。现有测试在旧请求结束后才切换诊断。
- **影响**　旧结论可能被当作本轮结论，重复编号如 E1 可跳到另一组证据。清空历史的操作也不能撤销迟到响应。真实模型和浏览器展示未核验。
- **最小修复**　同一临界区取得诊断 ID、payload、输出目录、历史快照并占用追问。完成时先比对 ID 和会话代次，过期回复丢弃并返回明确过期状态，写入与释放忙标记保持原子性。前端在新诊断完成或重置时废弃旧请求，包括历史拉取。

### P0-05　已存密钥可通过配置的其他字段回显

- **证据**　`web/serializer.py:84–102`、`web/routes.py:405–425,435–445,460–466`、`web/chat_routes.py:29–37`、`cli.py:170–175`、`web/routes.py:171–180`、`frontend/src/components/settings/SettingsView.tsx:66–87`。
- **受控复现**　仅在内存用虚构标记模拟密钥，将模型 ID 误填成同一标记。实调设置读取和追问历史处理函数，两者返回体均含完整标记。普通密钥字段掩码有效，但模型 ID 和地址原样回显。静态核对还发现在线诊断开始时模型名进入进度项，再由 SSE 发布。此异常配置的 SSE 报文未实测，未读取真实凭据。
- **影响**　误粘贴或已有配置字段重合时，密码框隐藏与密钥掩码无法保障浏览器响应不含密钥。不代表正常配置已泄露。
- **最小修复**　保存前拒绝模型 ID 或地址包含已生效或本次提交的密钥，并在读取旧配置、输出 SSE、追问历史前统一检查可见字段。测试用随机哨兵逐一断言响应、事件和错误文本均不含原串。

## 三、P1 重要建议与 P2 轻微优化清单

### P1 重要建议

**P1-01　历史突降被表述为释放前最后 1.5 秒持续异常。** `analyzers/_du_timeline.py:71–97,189–200`、`analyzers/du_drop_analyzer.py:108–140,157–161,328–336`、`ai/qwen_client.py:127–130`。同一代仅在 1.0、1.2 秒各有一次基准和突降，7 秒或 19 秒释放。实测最近采样数为 0，仍报 CRITICAL，明细称最后 1.5 秒持续异常，离线总判断言异常掉线。20 秒窗中的历史异常应保留，缺少末段证据时不要写成末段持续恶化。建议分开记录“曾突降”“已恢复”“末段仍异常”和“末段无样本”，按有证据的时间窗生成文案。

**P1-02　帧详情与用户回填缺少统一版本校验。** `web/decoder_service.py:228–234,362–377,401–421`、`web/decoder_cache.py:44–77`、`frontend/src/components/decoder/floating/frameDetailStore.ts:4–21,36–60`、`frontend/src/components/decoder/floating/CompareWindow.tsx:265–285`、`frontend/src/components/decoder/floating/FloatingWindow.tsx:250–260,435–438`。受控复现中，A 的详情提取期间切换 B，后端仍返回 A 的结果。Node 延迟完成 A 的第 7 帧请求，切到 B 后缓存读回 A。另在预热提取中完成用户回填，主行身份已更新，预热却把空身份重新放回已清空的缓存。实际 UI 有取消请求保护，真实跨包画面未核验。建议将解码代次和回填版本纳入详情键，返回和入缓存前一起验证，前端在 await 后先比对命名空间和取消状态。切换时也要清掉同路径旧版本。

**P1-03　连续诊断同一 DU 终端可能展示上一轮图片。** `web/routes.py:45–57,251–276,284–289`、`frontend/src/api/client.ts:113–120,165–169`、`frontend/src/components/diagnosis/ChartsTab.tsx:126–173,195–203`。受控调用同一 key 两次返回不同 PNG 内容，两次响应均为 `private, max-age=60`。动态 URL 仅带终端 key，浏览器默认缓存模式可复用旧响应，外部打开则按最新输出解析。实际浏览器命中未核验。建议动态图片返回 `no-store`，或将本次诊断的不可复用 ID 放进 URL 并在后端核对。

**P1-04　PHY 新任务失败后，上轮图表被标成本轮来源。** `web/tools_runner.py:96–103,137–165,173–206,217–240`、`frontend/src/components/tools/PhyView.tsx:255–302`。预置 A 的成功结果，再模拟 B 失败，实测 `has_result=True`、来源为 B、图表仍为 A，且错误同时存在。页面只有运行中提示“上一轮结果”，失败后允许导出。建议将成功结果、来源和图表 ID 一并提交，另存待处理来源。失败后如保留 A，明确显示 A 的来源，导出保护也使用 A。

**P1-05　子进程二次等待超时会打断回收，旧任务晚注册也会漏过切包取消。** `web/decoder_workers.py:59–73,133–157,218–219,269–287`、`web/decoder_service.py:98–120,288–312,472–485`、`web/tools_runner.py:39–52,322–332`、`web/state.py:315–322`、`web/launcher.py:127–139`。两个进程替身均在 terminate 和 kill 后等待超时，实测 `TimeoutExpired` 外抛，只对 1 个执行了 terminate，跟踪集合已清空。另在强制重解码后模拟旧进程刚完成创建，注册器仍将它加入当前集合且未终止。建议每个进程独立捕获第二次超时，未确认退出前保留跟踪，确保其余清理进入 finally。注册时传入代次并立即回收过期任务。未实测真实孤儿进程。

**P1-06　POST 的来源核验没有覆盖完整本地端点。** `web/server.py:127–146,333–352`、`web/test_web_security_sse.py:53–116`。静态核对发现 Host 仅比较主机名，Origin 缺失直接通过，未显式提供端口时也跳过端口比较。现有用例检验了缺会话、缺 CSRF、错误 CSRF、外部来源和 null，未单独断言错误 Host 端口。会话与 CSRF 仍然生效，没有证据表明未授权请求已成功。建议对浏览器 Cookie 写请求严格匹配实际服务的协议、主机和有效端口，单独定义非浏览器令牌请求的缺 Origin 规则，并将解析异常转为拒绝。未做真实 DNS Rebinding 攻击测试。

**P1-07　根 TypeScript 门禁漏检应用项目的 10 个错误。** `frontend/tsconfig.json:1–7`、`frontend/tsconfig.app.json:13–20`、`frontend/package.json:6–11`。根配置 `files: []`，指定的 `npx tsc --noEmit` 退出 0，显式检查应用子项目退出 2。实际报错如下。删除未使用导入，统一通知回调声明与实际支持的可选时长参数，并让 typecheck 分别检查两个子项目。未执行写入 dist 的构建，不能据此断言现有打包产物无法启动。

| 编译器 | 位置及触发条件 |
|---|---|
| TS6133 × 1 | `frontend/src/components/assistant/AiAssistantDrawer.tsx:28` 的 `cn` 未使用 |
| TS2554 × 9 | 调用给出 3 个参数，声明仅接收 1–2 个。`frontend/src/components/assistant/AiAssistantDrawer.tsx:332`、`frontend/src/components/decoder/AccessAttemptDetail.tsx:59,76`、`frontend/src/components/decoder/FrameDetailDrawer.tsx:372`、`frontend/src/components/decoder/MatchListModal.tsx:124,205`、`frontend/src/components/diagnosis/OverviewTab.tsx:322,377`、`frontend/src/components/tools/PhyView.tsx:172` |

**P1-08　“隐藏真实 IP”没有覆盖 IPv6。** `ai/prompt_builder.py:24–39`、`ai/chat_service.py:35–37,126,156–162`、`frontend/src/App.tsx:487–488,631`。实测诊断摘要和追问中的普通 IPv4 可替换，回环和全零地址按代码保留。相同开关下，合成内网 IPv6 `fd00::1` 保持原样。用户手工追问该地址时，模型请求会收到明文。建议将 IPv6 纳入统一脱敏器，覆盖压缩地址、括号与端口形式，落实前将提示明确限定为 IPv4。真实外发未核验。

**P1-09　3,200 字符仅约束系统信息，历史与当前问题另计。** `ai/chat_service.py:21–22,105–126,156–167`、`web/chat_routes.py:41–46`、`web/state.py:277–280,292–308`。长结论实测裁至 3,197 字符。提供 22 条历史后，请求替身收到 22 条消息（系统、最近 20 条和问题），内容合计 30,372 字符。会话存储持续追加，历史接口每次深复制全部内容。长会话会增加请求与内存成本，是否超过实际模型上限未核验。建议给完整请求设可用预算，先保留问题及证据，再从最近的完整问答轮次向前填充，历史接口采用有界分页。

**P1-10　两个分离的下行 NACK 窗口会被合并为一个密集阶段。** `analyzers/_du_timeline.py:136–154,200–207`。受控输入为 150 条下行反馈，间隔 0.1 秒，开头和末尾各 25 条按“4 次 NACK、1 次 ACK”重复，中间连续 100 次 ACK，另有 1 条终败。实测返回从 0 到 14.9 秒的单一“密集 NACK 40 次”阶段，整段实际仅 40/150，且把中间 10 秒正常期也用于判断同时段上行是否正常。建议按连续达标或重叠的滑窗分别分段，每段单独核算次数和上行状态，优先报告与释放相关的阶段。

### P2 轻微优化

**P2-01　20 秒时窗中的辅助计数实际按全程累计。** `analyzers/_du_timeline.py:246–254,270–273,286–295,329–343,351–360`。1 秒的 SR 与 2 秒的调度失败，在 31 秒释放的时间线里仍各为 1。建议保留全局计数，按用户的辅助事件保存时间并按相同下界裁切，或明确标注为全程累计。

**P2-02　0 RB 可进入同带宽功率突降基准。** `analyzers/_du_timeline.py:71–88,313–323`。两条 `rbNum[0]` 记录配合正常、异常反馈，实测生成“同 0RB 上行突降”并升至 CRITICAL。真实样本是否含该占位值未核验。建议仅让正 RB 参加功率比较，反馈计数保持独立。

**P2-03　单窗与对比窗同时存在时，层级超出文档约定。** `doc/UI_SPEC_AND_AUDIT.md:36`、`frontend/src/components/decoder/floating/types.ts:57–68`、`frontend/src/components/decoder/floating/WindowManager.tsx:57–71,120–154,241–254`。模拟状态中 8 个单窗的顶层为 47，第 9 个单窗被拒绝。先合并一组再开 8 个单窗，总窗数变为 9，顶层为 48。单窗上限本身有效。建议将窗口置于独立层叠上下文，或按总窗口数约束层级，验证菜单和提示始终可用。真实遮挡未核验。

## 四、6 大审查面与安全/门禁红线核查矩阵

| 审查面 | 裁定 | 已核验事实、证据位置和未核验范围 |
|---|---|---|
| 1 · 回环监听、一次性引导与会话 | 通过 | `web/server.py:106–121,204–215`、`web/state.py:81–85,121–159`。只监听 127.0.0.1 随机端口，锁内消费票据，302 换取 HttpOnly、SameSite=Strict Cookie，默认访问日志关闭。票据复用、未授权访问和会话测试通过。 |
| 1 · Host、Origin 和 CSRF | 发现问题 | `web/server.py:69–103,312–355`。POST 统一经过会话、来源及 CSRF 判断，端点匹配不够严格，见 P1-06。健康检查和静态 SPA 走公开分支。 |
| 1 · 静态目录、图表及本地打开 | 通过 | `web/server.py:282–310` 校验解析后的静态根，`web/routes.py:241–279,370–403` 校验图表 ID、候选 key 和打开目标，PNG 检查见 45–57 行。`web/test_web_security_sse.py:119–186`、`web/test_web_diagnosis.py:172–201` 通过。文件系统链接并发替换未核验。动态缓存正确性另见 P1-03。 |
| 1 · 导出、设置与敏感信息 | 发现问题 | P0-01、02、05 和 P1-08。`web/test_web_security_sse.py:228–286` 的普通掩码和环境覆盖用例通过，现有规范允许长密钥露出首 3、尾 4 个字符。`ai/qwen_client.py:218–228` 和 `ai/chat_service.py:184–195` 对模型回包有防回显检查。真实 API、浏览器与外部日志未核验。 |
| 1 · 生命周期与并发 | 发现问题 | `web/launcher.py:70–98,115–139,187–218`、`web/dialog_helper.py:122–142`、`web/tools_runner.py:107–125,322–332`。假浏览器、SSE 断开、替身子进程与回退用例通过，见 `web/test_web_tools_launcher.py:252–327`。二次超时和重解码见 P1-05。 |
| 1 · 物理外壳关闭和真实进程树 | 未核验 | 未实际启动 Edge、pywebview 或原生选择框并强退。`web/routes.py:171–230` 的诊断为 daemon 线程，`web/decoder_workers.py:429–439` 调用的 `tools/cpcs_cdl/frame_detail_cache.py:464,489,816,842` 内部进程独立运行，不能用已注册进程的测试证明所有路径都已回收。 |
| 2 · cmd 优先、反馈、初重传与调度失败 | 通过 | `analyzers/du_drop_analyzer.py:204–208,222–225,238–246,294–307`。命令在候选前后两种顺序均只有命令记录，无命令时启用 RlsList。上下行 0/1/2 分别计错或 NACK、成功或 ACK、DTX，txCntr 为 1 计初传、≥2 计重传。`analyzers/_du_timeline.py:297–333`、`tests/test_du_ul_dl_rules.py:48–169`。dl new/rex fail 只增加调度失败统计。 |
| 2 · 同 RB 基准、因果和时序 | 发现问题 | 4→265 和 265→4 均未命中同 RB 突降，跨带宽有 CRC 错时仍可能因其他指标告警。原始样本因果用例 `tests/test_du_ul_dl_rules.py:175–198` 通过。跨代、末段时效和辅助计数见 P0-03、P1-01、P2-01/02。`ai/prompt_builder.py:20–21` 已写明上下行区别和跨带宽语义。 |
| 2 · 无头层、行数、工具冻结 | 发现问题 | 按现有项目门禁通过，按“所有非测试文件 ≤500 行”字面要求有 8 份既有例外，全部在冻结 tools 内。见本节行数表。`tests/test_invariants.py:8–39,54–65` 的无头范围是 core、analyzers、ai、report 和 CLI。该范围无 Tk 或交互 show 命中。Web 的 `web/dialog_helper.py:79–80` 延迟导入 Tk，`web/tools_runner.py:12–18` 间接加载 `ui/phy_tool_window.py:2`，不应将无头门禁推广成整个 Web 包从不导入 Tk。 |
| 3 · 追问防重、清空、上下文 | 发现问题 | 409 和常规清空通过，`web/test_web_chat.py:300–361`。旧请求晚到、窗口竞态和输入预算见 P0-04、P1-09。IP 开关接入见 `frontend/src/App.tsx:486–494,631`。 |
| 3 · 证据引用与文本渲染 | 通过 | `ai/chat_service.py:16,40–43,168,192–196` 正则提取、去重并按当前 ID 集合校验。测试串中重复 E1 仅保留一次，E999、E0 均标无效。`frontend/src/components/assistant/AiAssistantDrawer.tsx:46–70,130–186,521–524` 通过 React 文本节点、按钮和警告渲染。未见业务源码调用 dangerouslySetInnerHTML。引用语义是否真实、实际点击定位和浏览器动态 XSS 测试未核验。 |
| 4 · 内核复用与导入恢复 | 通过 | tools/、ui/ 差异均为 0。`web/decoder_helpers.py:85–97,126–134,164–167` 有导入锁及 finally。拦截目录创建后实际加载，前后 sys.path 和 dont_write_bytecode 相同。`tools/cpcs_cdl/5G信令解码工具.py:38–40` 原入口导入时会请求创建 outputs，不能把“源码零修改”理解为运行时完全不产生目录。 |
| 4 · 预热、切包与导出 | 发现问题 | `web/decoder_cache.py:14–27,80–151` 是单个按需预热线程，使用队列、去重集合、前台让行与关闭通知，容量由服务设为 192。真实抓包解码、回填、定位、冷暖缓存和导出用例通过，`web/test_web_decoder.py:399–488`。额外复现见 P0-01/02、P1-02/05。 |
| 4 · 浮窗、磁吸、拆分和虚拟表 | 发现问题 | 12 个 Node 测试通过。内存模拟按帧去重、2→3→4 列合并、拒绝第 5 列、带落点与不带落点拆分、剩一列还原均正常。混合层级见 P2-03。`frontend/src/components/decoder/floating/CompareColumnHeader.tsx:123–158,361` 连接拖出和按钮。`frontend/src/components/decoder/floating/diffAlign.ts:138–238,257–266`按父路径和同名序号对齐。`frontend/src/components/decoder/floating/CompareWindow.tsx:339–348,463–478` 与 `frontend/src/components/decoder/FramesPanel.tsx:477–492` 对滚动及可见范围做钳制。真实拖动、快速滚动、缩放和窄屏像素表现未核验。 |
| 4 · 密码框全局右键菜单 | 通过 | 静态核对 `frontend/src/components/ui/ContextMenu.tsx:175–210`、`frontend/src/components/settings/SettingsView.tsx:185–192`，password 类型禁用菜单复制、剪切。系统快捷键和原生菜单行为未核验。 |
| 5 · 离线单文件 HTML | 通过 | `report/html_exporter.py:112–137,164–168,216–243,246–274,294–319,342–377`。动态文本经转义，样式和脚本内联，图表为 Base64，引用定位本页。内存注入带尖括号、引号及 & 的标记，原串 0 处、转义结果 7 处，未检出外部 src/href。`tests/test_batch4_cli_and_report.py:59–77,95–133` 覆盖恶意文本、缺图、嵌图、引用、折叠与分组。浏览器打印和逐字段穷举未核验。 |
| 5 · 前端离线红线 | 通过 | 扫描 src 40 份和 dist 3 份文本资源，未见外部 CDN 或 Google Fonts 加载、localStorage、sessionStorage、两项禁用中文术语。`frontend/dist/index.html:7–8` 的两个本地资源存在。源代码的 HTTPS 接口示例见 `frontend/src/components/settings/SettingsView.tsx:149`，产物含 W3C 命名空间、React 错误说明及 Tailwind 注释等 URL 字符串，不等于外部加载。JS 包中有 13 处 React 内部 dangerouslySetInnerHTML 字符串，不能宣称整个产物零字面命中。未构建 dist，源码与产物可复现一致性未核验。 |
| 6 · 自动化验证 | 发现问题 | 指定测试全部通过，根 tsc 退出 0，追加的应用子项目类型检查失败，见 P1-07 和第五节。 |

### 非测试 Python 文件实测行数

Git 已跟踪及非忽略未跟踪的磁盘 Python 文件，按 UTF-8-SIG 解码并用 splitlines 计数，包含空行和注释。排除测试目录与 test_ 文件后共 60 份，tools 外 43 份全部不超过 500 行。tools 内 17 份中 8 份超过 500 行。`tests/test_invariants.py:54–65` 明确豁免 tools 的行数，未将历史例外列为新引入的阻断项。

| 目录 | 文件名与精确行数 |
|---|---|
| ai | `__init__.py` 0、`chat_service.py` 222、`hallucination_guard.py` 65、`prompt_builder.py` 44、`qwen_client.py` 252 |
| analyzers | `__init__.py` 0、`_common.py` 70、`_du_plot.py` 126、`_du_timeline.py` 379、`cu_health_analyzer.py` 165、`du_drop_analyzer.py` 447、`phy_freqoffset_adapter.py` 127、`ping_cdf_adapter.py` 104、`signaling_adapter.py` 411 |
| 根目录 | `cli.py` 255 |
| config | `__init__.py` 0 |
| core | `__init__.py` 0、`correlator.py` 493、`schemas.py` 200、`time_align.py` 104 |
| report | `__init__.py` 0、`html_exporter.py` 377 |
| tools/cpcs_cdl | `5G信令解码工具.py` 4425、`frame_detail_cache.py` 996、`project_runtime.py` 170、`protocol_port_detector.py` 271 |
| tools/cpcs_cdl/access_analysis | `__init__.py` 1、`analyzer.py` 474、`backfill_cache.py` 119、`cause_mapper.py` 298、`correlator.py` 4186、`event_extractor.py` 1321、`flow_rules.py` 554、`models.py` 862、`pdu_unpacker.py` 292、`task_coordinator.py` 474 |
| tools/cpcs_cdl/ui | `__init__.py` 1、`access_analysis_window.py` 1762 |
| tools | `freqoffset_handle_cpcs_u1632.py` 590 |
| ui | `__init__.py` 0、`chart_panel.py` 200、`phy_tool_window.py` 216、`standalone_tools.py` 155、`workbench_app.py` 427 |
| web | `__init__.py` 6、`chat_routes.py` 89、`decoder_cache.py` 151、`decoder_helpers.py` 445、`decoder_routes.py` 149、`decoder_service.py` 485、`decoder_workers.py` 481、`dialog_helper.py` 182、`launcher.py` 246、`pipeline_events.py` 86、`routes.py` 466、`serializer.py` 319、`server.py` 379、`sse.py` 124、`state.py` 322、`tools_runner.py` 332 |

## 五、实跑验证命令与精确结果汇总

**环境与隔离。** Windows PowerShell，Python 3.11.5、Node v24.18.0。Shell 共 8 次调用，含读取、合并验证、受控复现和本报告写入。每次均设置 `$env:PYTHONDONTWRITEBYTECODE="1"`，审计脚本及两组 pytest 均以 `python -B` 启动，顺序执行，没有并发 pytest。两组测试读取临时目录中的源码、测试、启动脚本及非敏感配置副本，禁用 pytest 缓存，附加短回溯和跳过摘要。测试自建的虚构配置、帧缓存和输出隔离在系统临时目录。未读取本地真实密钥文件。前端检查在原目录离线运行，未执行安装或构建。

| 实跑命令 | 结果 |
|---|---|
| `git diff --stat main`（排除禁读文件）及 `git diff --name-only main -- tools ui` | 63 个已跟踪文件变化，新增 19,122 行，删除 98 行。tools、ui 各 0。另有 21 份未跟踪文件，见第一节。 |
| `python -B -m pytest tests/test_invariants.py tests/test_du_ul_dl_rules.py tests/test_batch4_cli_and_report.py -q` | **13 passed**，13.85 秒，退出 0。 |
| `python -B -m pytest web/ -W error::pytest.PytestUnhandledThreadExceptionWarning -q` | **24 passed**，17.79 秒，退出 0。未捕获线程异常警告 0，另有 1 条 `tools/cpcs_cdl/frame_detail_cache.py:1` 的既有字符串转义 DeprecationWarning。 |
| `node --experimental-strip-types --test frontend/src/components/decoder/floating/diffAlign.test.ts frontend/src/components/decoder/floating/magnet.test.ts` | **12 passed**，失败 0、跳过 0，146.6656 ms，退出 0。 |
| `frontend/` 下 `npx.cmd tsc --noEmit` | 退出 0。根配置仅含项目引用，无直接源码。 |
| `npx.cmd tsc --noEmit -p tsconfig.app.json` | **退出 2**，TS6133 一处、TS2554 九处。 |
| `npx.cmd tsc --noEmit -p tsconfig.node.json` | 退出 0。 |

**测试通过率为 49/49（100%）**，分母仅包含上述 pytest 和 Node 测试，不把编译检查或额外反例计入。受控复现使用内存中的 DU 行、固定问答交错、假进程、替代写入函数及 TypeScript 内存转译后的状态回调。未调用真实模型，未执行有破坏性的文件覆盖，未做真实浏览器端到端与长时间压力验证。未修改业务源码、测试、配置或 dist，未执行提交、打标或推送。
