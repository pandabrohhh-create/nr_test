import { useEffect, useState } from "react";
import { ChevronDown, ChevronRight, Copy, FileSearch, Filter, Layers, ShieldAlert } from "lucide-react";
import type { AccessAttemptItem, RadioRecoveryItem } from "../../api/types";
import { Badge, Button, Card, cn, copyText } from "../ui/primitives";
import { directionTone, outcomeBadgeTone, pduBadgeTone, stageDotColor } from "./decoderUtils";

function FramePill({
  frame,
  onJump,
}: {
  frame: number;
  onJump: (frame: number, openDrawer?: boolean) => void;
}) {
  return (
    <button
      type="button"
      onClick={() => onJump(frame, false)}
      title={`点击定位到信令表第 #${frame} 帧`}
      className="inline-flex items-center px-2 py-0.5 rounded-full bg-[rgba(29,155,240,0.10)] border border-[rgba(29,155,240,0.22)] text-[#1A8CD8] hover:bg-[rgba(29,155,240,0.18)] text-[11.5px] font-mono-code font-semibold tabular-nums cursor-pointer spring-press active:scale-95"
    >
      #{frame}
    </button>
  );
}

export function AccessAttemptDetail({
  attempt,
  recovery,
  onFilterFrames,
  onJumpFrame,
  onNotify,
}: {
  attempt: AccessAttemptItem | null;
  recovery: RadioRecoveryItem | null;
  onFilterFrames: (patch: { attempt_id?: string; crnti?: string; imsi?: string }) => void;
  onJumpFrame: (frame: number, openDrawer?: boolean) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [showAlts, setShowAlts] = useState(false);

  useEffect(() => {
    setShowAlts(false);
  }, [attempt?.attempt_id]);

  const handleCopyRecoveryDiag = async (rec: RadioRecoveryItem) => {
    const lines = [
      `事件编号：${rec.event_id} (${rec.outcome_label})`,
      `UE 标识：${rec.ue_key || "未知 UE"}`,
      `起止帧：#${rec.start_frame} → #${rec.end_frame} (${rec.duration_ms.toFixed(1)} ms)`,
      rec.description ? `说明：${rec.description}` : "",
      rec.primary_reason ? `诊断标题：${rec.primary_reason.title}` : "",
      rec.primary_reason ? `事实：${rec.primary_reason.fact}` : "",
      rec.primary_reason?.probable_causes.length
        ? `可能原因：${rec.primary_reason.probable_causes.join("；")}`
        : "",
      rec.evidence_frames.length ? `证据帧：${rec.evidence_frames.map((f) => `#${f}`).join(", ")}` : "",
    ].filter(Boolean);
    const ok = await copyText(lines.join("\n"));
    onNotify(ok ? `已复制 ${rec.event_id} 诊断信息` : "复制失败", ok ? "success" : "error", 2000);
  };

  const handleCopyAttemptDiag = async (att: AccessAttemptItem) => {
    const d = att.diagnosis;
    const lines = [
      `接入编号：${att.attempt_id} (${att.outcome_label} · ${att.flow_label})`,
      `UE 标识：${att.ue_label}`,
      `起止帧：#${att.start_frame} → #${att.end_frame} (${att.duration_ms.toFixed(1)} ms)`,
      att.failed_stage_label ? `当前/失败阶段：${att.failed_stage_label}` : "",
      `PDU 状态：${att.pdu_status_label}`,
      d ? `诊断标题：${d.title} [${d.rule_id} / 可信度 ${d.confidence}]` : "",
      d ? `事实：${d.fact}` : "",
      d?.probable_causes.length ? `可能原因与建议：${d.probable_causes.join("；")}` : "",
      d?.evidence_frames.length ? `证据帧：${d.evidence_frames.map((f) => `#${f}`).join(", ")}` : "",
    ].filter(Boolean);
    const ok = await copyText(lines.join("\n"));
    onNotify(ok ? `已复制 ${att.attempt_id} 诊断结论` : "复制失败", ok ? "success" : "error", 2000);
  };

  if (recovery) {
    return (
      <Card className="p-4 space-y-4">
        <div className="flex items-center justify-between gap-3 flex-wrap">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[16px] font-extrabold text-[#0F1419] tabular-nums">{recovery.event_id}</span>
            <Badge tone={outcomeBadgeTone(recovery.outcome)}>{recovery.outcome_label}</Badge>
            <Badge tone="neutral" className="font-mono-code">
              {recovery.ue_key || "未知 UE"}
            </Badge>
          </div>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[12.5px] text-[#536471] tabular-nums">
              帧 #{recovery.start_frame} → #{recovery.end_frame} · 耗时 {recovery.duration_ms.toFixed(1)} ms
            </span>
            <Button size="xs" variant="secondary" onClick={() => void handleCopyRecoveryDiag(recovery)}>
              <Copy className="h-3.5 w-3.5" />
              复制诊断
            </Button>
          </div>
        </div>

        {recovery.description && (
          <p className="text-[13.5px] text-[#0F1419] bg-[#F7F9F9] border border-[#E6EBEE] rounded-[14px] px-4 py-3">
            {recovery.description}
          </p>
        )}

        {recovery.primary_reason && (
          <div className="rounded-[14px] border border-[#E6EBEE] bg-[#F7F9F9] p-4 space-y-2">
            <div className="flex items-center gap-2 flex-wrap">
              <ShieldAlert className="h-4 w-4 text-[#F91880]" />
              <span className="text-[14px] font-bold text-[#0F1419]">{recovery.primary_reason.title}</span>
              <Badge tone="neutral">可信度 {recovery.primary_reason.confidence}</Badge>
            </div>
            <p className="text-[13px] text-[#0F1419]">{recovery.primary_reason.fact}</p>
            {recovery.primary_reason.probable_causes.length > 0 && (
              <ul className="list-disc pl-5 text-[12.5px] text-[#536471] space-y-0.5">
                {recovery.primary_reason.probable_causes.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            )}
          </div>
        )}

        <div className="space-y-2">
          <div className="text-[12.5px] font-semibold text-[#536471]">相关证据帧（点击跳帧定位）</div>
          <div className="flex items-center gap-1.5 flex-wrap">
            {recovery.evidence_frames.length > 0 ? (
              recovery.evidence_frames.map((fn) => <FramePill key={fn} frame={fn} onJump={onJumpFrame} />)
            ) : (
              <span className="text-[12.5px] text-[#64748B]">无记录证据帧</span>
            )}
          </div>
        </div>
      </Card>
    );
  }

  if (!attempt) {
    return (
      <Card className="p-6 text-center text-[13.5px] text-[#536471]">
        点击上方接入记录查看阶段轨迹、根因诊断与关联信令时序
      </Card>
    );
  }

  const diag = attempt.diagnosis;

  return (
    <Card className="p-4 space-y-4">
      {/* 详情头 + 快捷联动筛选胶囊 */}
      <div className="flex items-start justify-between gap-3 flex-wrap">
        <div className="space-y-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-[16px] font-extrabold text-[#0F1419] tabular-nums">{attempt.attempt_id}</span>
            <Badge tone={outcomeBadgeTone(attempt.outcome)}>{attempt.outcome_label}</Badge>
            <Badge tone="blue">{attempt.flow_label}</Badge>
            <Badge tone={pduBadgeTone(attempt.pdu_status)}>{attempt.pdu_status_label}</Badge>
            {attempt.failure_category_label && <Badge tone="rose">{attempt.failure_category_label}</Badge>}
          </div>
          <div className="text-[12.5px] text-[#536471] tabular-nums flex items-center gap-3 flex-wrap">
            <span>UE：{attempt.ue_label}</span>
            <span>
              起止帧：#{attempt.start_frame} → #{attempt.end_frame}
            </span>
            <span>耗时：{attempt.duration_ms.toFixed(1)} ms</span>
            {attempt.failed_stage_label && <span>当前/失败阶段：{attempt.failed_stage_label}</span>}
          </div>
        </div>

        <div className="flex items-center gap-1.5 flex-wrap">
          <Button size="xs" variant="secondary" onClick={() => onFilterFrames({ attempt_id: attempt.attempt_id })}>
            <Filter className="h-3.5 w-3.5 text-[#1D9BF0]" />
            在信令表过滤此 Attempt
          </Button>
          {attempt.c_rnti && (
            <Button size="xs" variant="secondary" onClick={() => onFilterFrames({ crnti: attempt.c_rnti })}>
              过滤此 C-RNTI
            </Button>
          )}
          {attempt.imsi && (
            <Button size="xs" variant="secondary" onClick={() => onFilterFrames({ imsi: attempt.imsi })}>
              过滤此 IMSI
            </Button>
          )}
        </div>
      </div>

      {/* 横向阶段状态条 */}
      {attempt.stages.length > 0 && (
        <div className="space-y-2">
          <div className="text-[12.5px] font-semibold text-[#536471] flex items-center gap-1.5">
            <Layers className="h-3.5 w-3.5 text-[#1D9BF0]" />
            接入流程阶段轨迹
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-2">
            {attempt.stages.map((st) => {
              const tone = stageDotColor(st.display_status || st.status, st.completed);
              return (
                <div
                  key={st.stage_name}
                  className="rounded-[12px] border border-[#E6EBEE] bg-[#F7F9F9] px-3 py-2 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-1.5">
                    <span className="inline-flex items-center gap-1.5 text-[12.5px] font-semibold text-[#0F1419] truncate">
                      <span className={cn("h-2 w-2 rounded-full shrink-0", tone.dot)} />
                      <span className="truncate" title={st.stage_label}>
                        {st.stage_label}
                      </span>
                    </span>
                    <span className={cn("text-[11px] font-semibold shrink-0", tone.text)}>{st.status_label}</span>
                  </div>
                  {st.evidence_frames.length > 0 ? (
                    <div className="flex items-center gap-1 flex-wrap">
                      {st.evidence_frames.slice(0, 4).map((fn) => (
                        <FramePill key={fn} frame={fn} onJump={onJumpFrame} />
                      ))}
                      {st.evidence_frames.length > 4 && (
                        <span className="text-[11px] text-[#64748B] tabular-nums">+{st.evidence_frames.length - 4}</span>
                      )}
                    </div>
                  ) : (
                    <div className="text-[11px] text-[#64748B] truncate" title={st.waiting_for || st.notes || "无关联帧"}>
                      {st.waiting_for ? `等待 ${st.waiting_for}` : st.notes || "无关联帧"}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* 诊断结论卡 */}
      {diag && (
        <div className="rounded-[14px] border border-[#E6EBEE] verdict-card-surface p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <span className="text-[14.5px] font-bold text-[#0F1419]">{diag.title}</span>
              <Badge tone="neutral" className="tabular-nums">
                规则 {diag.rule_id}
              </Badge>
              <Badge tone={diag.confidence === "high" ? "green" : diag.confidence === "medium" ? "amber" : "neutral"}>
                可信度 {diag.confidence}
              </Badge>
            </div>
            <div className="flex items-center gap-1.5 flex-wrap">
              {diag.evidence_frames.length > 0 && (
                <div className="flex items-center gap-1 flex-wrap">
                  <span className="text-[11.5px] text-[#536471] mr-0.5">证据帧：</span>
                  {diag.evidence_frames.map((fn) => (
                    <FramePill key={fn} frame={fn} onJump={onJumpFrame} />
                  ))}
                </div>
              )}
              <Button size="xs" variant="secondary" onClick={() => void handleCopyAttemptDiag(attempt)}>
                <Copy className="h-3.5 w-3.5" />
                复制诊断
              </Button>
            </div>
          </div>

          <p className="text-[13px] text-[#0F1419] leading-relaxed">{diag.fact}</p>

          {diag.probable_causes.length > 0 && (
            <div className="space-y-1">
              <div className="text-[12px] font-semibold text-[#536471]">可能原因与排查建议</div>
              <ul className="list-disc pl-5 text-[12.5px] text-[#536471] space-y-0.5">
                {diag.probable_causes.map((c, idx) => (
                  <li key={idx}>{c}</li>
                ))}
              </ul>
            </div>
          )}

          {diag.alternatives.length > 0 && (
            <div className="pt-1 border-t border-[#EFF3F4]">
              <button
                type="button"
                onClick={() => setShowAlts((v) => !v)}
                className="inline-flex items-center gap-1 text-[12px] font-semibold text-[#1A8CD8] hover:underline cursor-pointer"
              >
                {showAlts ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                备选原因（{diag.alternatives.length}）
              </button>
              {showAlts && (
                <div className="mt-2 space-y-2">
                  {diag.alternatives.map((alt, i) => (
                    <div key={i} className="rounded-[10px] bg-white border border-[#E6EBEE] px-3 py-2 text-[12.5px]">
                      <div className="font-semibold text-[#0F1419]">{alt.title}</div>
                      <div className="text-[#536471] mt-0.5">{alt.fact}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 关联信令时序表（点击行跳帧定位，点击右侧图标定位并打开协议树） */}
      <div className="space-y-2">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[12.5px] font-semibold text-[#536471]">
            关联信令时序（<span className="tabular-nums">{attempt.associated_events.length}</span> 条，点击任意行跳帧定位）
          </span>
        </div>
        <div className="rounded-[12px] border border-[#E6EBEE] overflow-hidden">
          <div className="max-h-[240px] overflow-y-auto overflow-x-auto">
            <table className="w-full border-collapse text-left text-[12px]">
              <thead className="sticky top-0 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
                <tr>
                  <th className="py-1.5 pl-3 pr-2 w-[68px]">帧号</th>
                  <th className="py-1.5 px-2 w-[92px]">时间</th>
                  <th className="py-1.5 px-2 w-[105px]">协议</th>
                  <th className="py-1.5 px-2 w-[92px]">方向</th>
                  <th className="py-1.5 px-2">消息与摘要</th>
                  <th className="py-1.5 pl-2 pr-3 w-[68px] text-right">协议树</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EFF3F4] bg-white">
                {attempt.associated_events.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-[#64748B]">
                      无关联时序事件
                    </td>
                  </tr>
                ) : (
                  attempt.associated_events.map((ev, idx) => {
                    const dirStyle = directionTone(ev.direction);
                    return (
                      <tr
                        key={`${ev.frame}-${ev.sub_index}-${idx}`}
                        onClick={() => onJumpFrame(ev.frame, false)}
                        className="hover:bg-[rgba(29,155,240,0.06)] cursor-pointer transition-colors"
                      >
                        <td className="py-1.5 pl-3 pr-2 font-mono-code font-semibold text-[#1A8CD8] tabular-nums whitespace-nowrap">
                          #{ev.frame}
                        </td>
                        <td className="py-1.5 px-2 font-mono-code text-[#536471] tabular-nums whitespace-nowrap">
                          {ev.display_time || "—"}
                        </td>
                        <td className="py-1.5 px-2 font-mono-code text-[#0F1419] whitespace-nowrap">
                          {ev.protocols.join("/") || "—"}
                        </td>
                        <td className="py-1.5 px-2 whitespace-nowrap">
                          <span className={cn("inline-flex px-2 py-0.5 rounded-full text-[11px] font-semibold", dirStyle.bg, dirStyle.text)}>
                            {ev.direction || "—"}
                          </span>
                        </td>
                        <td className="py-1.5 px-2 text-[#0F1419] max-w-[360px] truncate" title={ev.info}>
                          <span className="font-semibold">{ev.message_types.join(", ") || "—"}</span>
                          {ev.info && <span className="text-[#536471] ml-1.5">{ev.info}</span>}
                        </td>
                        <td className="py-1.5 pl-1 pr-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <button
                            type="button"
                            onClick={() => onJumpFrame(ev.frame, true)}
                            title={`跳到第 #${ev.frame} 帧并打开 PDML 协议树`}
                            className="p-1 rounded-full text-[#536471] hover:text-[#1D9BF0] hover:bg-[rgba(29,155,240,0.12)] cursor-pointer"
                          >
                            <FileSearch className="h-3.5 w-3.5" />
                          </button>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </Card>
  );
}
