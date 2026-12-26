import { motion } from "motion/react";
import { ExternalLink, Info, Radio } from "lucide-react";
import type { SignalingOverview } from "../../api/types";
import { Badge, Button, Card, CountUp, StaggerSection, basename, cn } from "../ui/primitives";

const UNKNOWN_CAUSE_HINT = "协议释放消息未显式附带 Cause 字段（归为常规参考，不代表异常掉线）";

function ProportionBars({
  title,
  entries,
  barColor,
  emptyText,
  friendlyUnknown = false,
}: {
  title: string;
  entries: [string, number][];
  barColor: string;
  emptyText: string;
  friendlyUnknown?: boolean;
}) {
  const sorted = [...entries].filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
  const total = sorted.reduce((acc, [, v]) => acc + v, 0);

  return (
    <Card className="space-y-3">
      <div className="flex items-center justify-between">
        <h3 className="text-[14.5px] font-bold text-[#0F1419]">{title}</h3>
        <span className="text-[12px] text-[#536471] tabular-nums">合计 {total} 次</span>
      </div>
      {sorted.length === 0 ? (
        <p className="text-[13px] text-[#536471] py-2">{emptyText}</p>
      ) : (
        <div className="space-y-2.5">
          {sorted.map(([rawLabel, count]) => {
            const pct = total > 0 ? Math.round((count / total) * 100) : 0;
            const isUnknown = friendlyUnknown && rawLabel.trim().toLowerCase() === "unknown";
            const displayLabel = isUnknown ? "未携带原因（协议未附带 Cause）" : rawLabel;
            return (
              <div key={rawLabel} className="space-y-1">
                <div className="flex items-center justify-between gap-2 text-[13px]">
                  <span
                    className={cn(
                      "truncate",
                      isUnknown ? "text-[#0F1419] font-medium" : "font-mono-code text-[#0F1419]",
                    )}
                    title={isUnknown ? UNKNOWN_CAUSE_HINT : rawLabel}
                  >
                    {displayLabel}
                  </span>
                  <span className="text-[#536471] tabular-nums shrink-0">
                    {count} 次 ({pct}%)
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-[#EFF3F4] overflow-hidden">
                  <motion.div
                    initial={{ width: 0 }}
                    animate={{ width: count === 0 || pct === 0 ? "0%" : `${Math.max(3, pct)}%` }}
                    transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
                    className={cn("h-full rounded-full", barColor)}
                  />
                </div>
                {isUnknown && (
                  <p className="text-[11.5px] text-[#64748B] leading-snug">{UNKNOWN_CAUSE_HINT}</p>
                )}
              </div>
            );
          })}
        </div>
      )}
    </Card>
  );
}

export function SignalingTab({
  overview,
  pcapFiles,
  openingDecoder,
  onOpenDecoder,
  embedded = false,
}: {
  overview: SignalingOverview | null;
  pcapFiles: string[];
  openingDecoder: boolean;
  onOpenDecoder: () => void;
  embedded?: boolean;
}) {
  const firstPcap = pcapFiles[0];

  const successRatePct =
    overview && overview.total_attempts > 0
      ? (overview.success_count / overview.total_attempts) * 100
      : null;
  const successRateTone =
    successRatePct === null
      ? "neutral"
      : successRatePct >= 95
        ? "green"
        : successRatePct >= 80
          ? "amber"
          : "rose";

  const kpis: { label: string; value: number; accent?: string; tooltip?: string; rateBadge?: string }[] = overview
    ? [
        { label: "接入总尝试", value: overview.total_attempts },
        {
          label: "接入成功",
          value: overview.success_count,
          accent: "text-[#00754F]",
          rateBadge: successRatePct !== null ? `成功率 ${successRatePct.toFixed(1)}%` : undefined,
        },
        { label: "原始失败数", value: overview.failure_total, accent: overview.failure_total > 0 ? "text-[#9A6206]" : undefined },
        {
          label: "可信失败数",
          value: overview.reliable_failure_total,
          accent: overview.reliable_failure_total > 0 ? "text-[#C4006B]" : "text-[#00754F]",
        },
        { label: "识别用户 IMSI", value: overview.imsi_stats.total_unique },
        {
          label: "全程失败用户 IMSI",
          value: overview.imsi_stats.failed_only_unique,
          accent: overview.imsi_stats.failed_only_unique > 0 ? "text-[#C4006B]" : undefined,
          tooltip: "抓包全时段仅失败、未成功建链的唯一用户数",
        },
        { label: "UE 释放总数", value: overview.release_count },
        { label: "主动注销请求", value: overview.deregister_req },
        {
          label: "显式拒绝 / 失败",
          value: overview.explicit_reject_count,
          accent: overview.explicit_reject_count > 0 ? "text-[#C4006B]" : undefined,
        },
      ]
    : [];

  const hasReliableSub = overview
    ? Object.keys(overview.reliable_failure_subtypes || {}).length > 0
    : false;
  const failureEntries = overview
    ? Object.entries(
        hasReliableSub ? overview.reliable_failure_subtypes : overview.failure_subtypes || {},
      )
    : [];

  return (
    <div className={cn("space-y-5 min-w-0", !embedded && "pb-6")}>
      {/* 页头 + 主操作按钮（嵌入信令工作区子视图时隐藏外层标题） */}
      {!embedded && (
        <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
          <div>
            <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">信令解码器</h1>
            <p className="text-[13px] text-[#536471] mt-0.5">
              {firstPcap
                ? `已关联主槽抓包：${basename(firstPcap)}（唤起独立专业解码器时自动带入）`
                : "查看控制面信令接入群体概览，或唤起独立 5G 信令专业解码器深入排查帧级 PDML。"}
            </p>
          </div>
          <Button variant="primary" size="md" disabled={openingDecoder} onClick={onOpenDecoder}>
            <Radio className="h-4 w-4" />
            启动专业信令解码器
            <ExternalLink className="h-3.5 w-3.5" />
          </Button>
        </StaggerSection>
      )}

      {!overview ? (
        <StaggerSection index={1}>
          <Card className="p-6 space-y-4">
            <div className="flex items-start gap-4">
              <div className="h-12 w-12 rounded-[14px] bg-[rgba(29,155,240,0.10)] text-[#1D9BF0] flex items-center justify-center shrink-0">
                <Radio className="h-6 w-6" />
              </div>
              <div className="space-y-1.5 min-w-0">
                <h2 className="text-[16px] font-bold text-[#0F1419]">尚未产出信令群体概览</h2>
                <p className="text-[13.5px] text-[#536471] leading-relaxed">
                  在「诊断总览」导入 <code>.pcap / .pcapng</code> 抓包并运行诊断后，此处将自动展示接入成功率、可信失败口径、IMSI 去重统计与释放原因分布；
                  您也可直接点击右上角按钮启动独立专业信令解码器，查看完整 TShark PDML 逐帧信令、多 UE 接入流程树与原因码解析。
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2.5 flex-wrap pt-1">
              <Badge tone="blue">NGAP / F1AP / XnAP / NAS-5GS</Badge>
              <Badge tone="green">多 PDU 拆包与 128UE 并发接入分析</Badge>
              <Badge tone="neutral">独立进程无侵入运行</Badge>
            </div>
          </Card>
        </StaggerSection>
      ) : (
        <>
          <StaggerSection index={1} className="grid grid-cols-3 gap-3">
            {kpis.map((item) => (
              <Card key={item.label} className="p-4">
                <div
                  className="text-[12.5px] text-[#536471] inline-flex items-center gap-1"
                  title={item.tooltip}
                >
                  <span>{item.label}</span>
                  {item.tooltip && <Info className="h-3.5 w-3.5 text-[#64748B] shrink-0" />}
                </div>
                <div className="mt-1.5 flex items-baseline justify-between gap-2 flex-wrap">
                  <div className={cn("text-[24px] font-extrabold leading-none text-[#0F1419]", item.accent)}>
                    <CountUp value={item.value} />
                  </div>
                  {item.rateBadge && (
                    <Badge tone={successRateTone} className="tabular-nums text-[11.5px] px-2 py-0">
                      {item.rateBadge}
                    </Badge>
                  )}
                </div>
              </Card>
            ))}
          </StaggerSection>

          <StaggerSection index={2} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <ProportionBars
              title="释放原因分布"
              entries={Object.entries(overview.release_causes || {})}
              barColor="bg-[#1D9BF0]"
              emptyText="未记录释放原因分布"
              friendlyUnknown
            />
            <ProportionBars
              title={hasReliableSub ? "可信失败阶段分布" : "失败阶段分布"}
              entries={failureEntries}
              barColor="bg-[#F91880]"
              emptyText="本次未出现接入失败阶段记录"
            />
          </StaggerSection>
        </>
      )}
    </div>
  );
}
