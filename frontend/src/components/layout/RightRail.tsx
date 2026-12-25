import { ExternalLink, FolderOpen, ShieldAlert, ShieldCheck, ShieldQuestion } from "lucide-react";
import type { DiagnosisResultPayload, PipelineStep, SlotPaths } from "../../api/types";
import { Badge, Button, cn } from "../ui/primitives";
import { PipelineStepperCard } from "./PipelineStepperCard";

export function RightRail({
  width,
  slots,
  result,
  running,
  diagError,
  diagMode,
  elapsedSec,
  pipelineSteps,
  onOpenReport,
  onOpenOutputDir,
}: {
  width: number;
  slots: SlotPaths;
  result: DiagnosisResultPayload | null;
  running: boolean;
  diagError: string | null;
  diagMode: "mock" | "api";
  elapsedSec: number;
  pipelineSteps: PipelineStep[];
  onOpenReport: () => void;
  onOpenOutputDir: () => void;
}) {
  const statusInfo = running
    ? { label: "诊断中", dot: "bg-[#1D9BF0] animate-pulse", text: "text-[#1A8CD8]" }
    : diagError
      ? { label: "失败", dot: "bg-[#F91880]", text: "text-[#C4006B]" }
      : result
        ? { label: "已完成", dot: "bg-[#00BA7C]", text: "text-[#00754F]" }
        : { label: "空闲", dot: "bg-[#8B98A5]", text: "text-[#536471]" };

  const shieldTone = !result
    ? "neutral"
    : result.shield_state === "NORMAL"
      ? "green"
      : result.shield_state === "CRITICAL"
        ? "rose"
        : "amber";

  const ShieldIcon = !result
    ? ShieldQuestion
    : result.shield_state === "NORMAL"
      ? ShieldCheck
      : result.shield_state === "CRITICAL"
        ? ShieldAlert
        : ShieldQuestion;

  const cuCount = slots.cu_debug.length + slots.cu_stats.length;
  const totalSamples = slots.pcap.length + slots.du.length + cuCount + slots.phy.length;

  return (
    <aside
      style={{ width }}
      className="shrink-0 h-full border-l border-[#E6EBEE] bg-white overflow-y-auto px-4 py-5 space-y-3.5"
    >
      {/* 卡片 1：诊断状态 */}
      <section className="rounded-[18px] bg-[#F7F9F9] p-4 space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-[14px] font-bold text-[#0F1419]">诊断状态</h3>
          <span className={cn("inline-flex items-center gap-1.5 text-[12.5px] font-semibold", statusInfo.text)}>
            <span className={cn("h-2 w-2 rounded-full", statusInfo.dot)} />
            {statusInfo.label}
          </span>
        </div>

        <div className="space-y-2 text-[13px]">
          <div className="flex items-center justify-between">
            <span className="text-[#536471]">耗时</span>
            <span className="font-semibold text-[#0F1419] tabular-nums">
              {running
                ? `${elapsedSec.toFixed(1)} s`
                : result
                  ? `${result.elapsed.toFixed(2)} s`
                  : "—"}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span className="text-[#536471]">当前模式</span>
            <Badge tone={diagMode === "api" ? "purple" : "blue"}>
              {diagMode === "api" ? "AI 分析" : "离线规则"}
            </Badge>
          </div>
          <div className="flex items-center justify-between gap-2">
            <span className="text-[#536471]">日志核验状态</span>
            <Badge tone={shieldTone}>
              <ShieldIcon className="h-3.5 w-3.5" />
              {result ? result.shield_message : "等待诊断"}
            </Badge>
          </div>
        </div>
      </section>

      {/* 卡片 2：当前样本与产出 */}
      <section className="rounded-[18px] bg-[#F7F9F9] p-4 space-y-3">
        <h3 className="text-[14px] font-bold text-[#0F1419]">当前样本与产出</h3>

        <div className="grid grid-cols-2 gap-2">
          {[
            ["信令抓包", slots.pcap.length],
            ["DU 调测", slots.du.length],
            ["CU 日志", cuCount],
            ["PHY 频偏", slots.phy.length],
          ].map(([label, cnt]) => (
            <div
              key={label as string}
              className="rounded-[12px] bg-white border border-[#EFF3F4] px-3 py-2 flex items-center justify-between"
            >
              <span className="text-[12px] text-[#536471]">{label}</span>
              <span className="text-[13.5px] font-bold text-[#0F1419] tabular-nums">{cnt}</span>
            </div>
          ))}
        </div>

        <div className="flex items-center justify-between text-[13px] pt-1 border-t border-[#E6EBEE]">
          <span className="text-[#536471]">
            证据 <strong className="text-[#0F1419] tabular-nums">{result?.evidences.length ?? 0}</strong> 条
          </span>
          <span className="text-[#536471]">
            图表 <strong className="text-[#0F1419] tabular-nums">{result?.charts.length ?? 0}</strong> 张
          </span>
        </div>

        <div className="flex flex-col gap-2 pt-0.5">
          <Button
            size="sm"
            variant="secondary"
            disabled={!result?.output_ready}
            onClick={onOpenReport}
            className="w-full"
          >
            <ExternalLink className="h-3.5 w-3.5" />
            打开网页报告
          </Button>
          <Button
            size="sm"
            variant="secondary"
            disabled={!result?.output_ready}
            onClick={onOpenOutputDir}
            className="w-full"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            打开输出目录
          </Button>
        </div>
      </section>

      {/* 卡片 3：四步真实诊断推理过程步进卡（替换原异常分布） */}
      <PipelineStepperCard
        steps={pipelineSteps}
        running={running}
        mode={diagMode}
        sampleCount={totalSamples}
      />
    </aside>
  );
}
