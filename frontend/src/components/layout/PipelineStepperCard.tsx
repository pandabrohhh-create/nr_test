import { useEffect, useMemo, useRef, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Clock,
  Cpu,
  FileText,
  Gauge,
  Layers,
  ListChecks,
  Loader2,
  Radio,
  ShieldCheck,
  Sparkles,
  Waves,
  Workflow,
} from "lucide-react";
import type { PipelineStep } from "../../api/types";
import { Badge, SPRING_SEGMENT, cn } from "../ui/primitives";

const DEFAULT_STEPS: PipelineStep[] = [
  { index: 1, key: "parse", label: "解析", verb: "正在解析多源日志", status: "pending", elapsed: null, items: [] },
  { index: 2, key: "correlate", label: "归因", verb: "正在对齐跨网元证据", status: "pending", elapsed: null, items: [] },
  { index: 3, key: "reason", label: "推理", verb: "本地规则引擎推理", status: "pending", elapsed: null, items: [] },
  { index: 4, key: "verify", label: "核验", verb: "正在核验门禁并生成报告", status: "pending", elapsed: null, items: [] },
];

function StepIcon({ name, status }: { name: string; status: string }) {
  if (status === "running") {
    return <Loader2 className="h-3.5 w-3.5 animate-spin text-[#1D9BF0] shrink-0" />;
  }
  if (status === "warn") {
    return <AlertTriangle className="h-3.5 w-3.5 text-[#F5A623] shrink-0" />;
  }
  const cls = "h-3.5 w-3.5 text-[#00BA7C] shrink-0";
  switch (name) {
    case "radio":
      return <Radio className={cls} />;
    case "cpu":
      return <Cpu className={cls} />;
    case "layers":
      return <Layers className={cls} />;
    case "waves":
      return <Waves className={cls} />;
    case "gauge":
      return <Gauge className={cls} />;
    case "clock":
      return <Clock className={cls} />;
    case "list":
      return <ListChecks className={cls} />;
    case "shield":
      return <ShieldCheck className={cls} />;
    case "sparkles":
      return <Sparkles className={cls} />;
    case "file":
      return <FileText className={cls} />;
    default:
      return <CheckCircle2 className={cls} />;
  }
}

function fmtSec(sec: number | null): string {
  if (sec === null || Number.isNaN(sec)) return "";
  if (sec < 0.05) return "<0.1s";
  return `${sec.toFixed(1)}s`;
}

export function PipelineStepperCard({
  steps,
  running,
  mode,
  sampleCount,
}: {
  steps: PipelineStep[];
  running: boolean;
  mode: "mock" | "api";
  sampleCount: number;
}) {
  const isAi = mode === "api";
  const reducedMotion = useReducedMotion();
  const effectiveSteps = useMemo(() => {
    if (steps.length === 4) return steps;
    return DEFAULT_STEPS.map((s) =>
      s.key === "reason" && isAi ? { ...s, verb: "AI 模型推理分析" } : s,
    );
  }, [steps, isAi]);

  const hasActivity = effectiveSteps.some((s) => s.status !== "pending");
  const allDone = effectiveSteps.every((s) => s.status === "done");
  const runningStep = effectiveSteps.find((s) => s.status === "running") ?? null;
  const activeRunIdx = runningStep ? runningStep.index : allDone ? 4 : 1;

  const [selectedIdx, setSelectedIdx] = useState<number>(1);
  const [stepLiveSec, setStepLiveSec] = useState<number>(0);
  const stepStartRef = useRef<{ idx: number; startedAt: number } | null>(null);

  // 运行中自动跟随当前进行中的步骤；完成后允许自由点击回放 4 个阶段
  useEffect(() => {
    if (running && runningStep) {
      setSelectedIdx(runningStep.index);
    } else if (allDone && !running) {
      setSelectedIdx((prev) => (prev >= 1 && prev <= 4 ? prev : 4));
    }
  }, [running, runningStep, allDone]);

  // 实时单步秒表（正常 0.1s 跳动，reducedMotion 时按整秒刷新，完成后定格真实 step.elapsed）
  useEffect(() => {
    if (!running || !runningStep) {
      stepStartRef.current = null;
      return;
    }
    if (!stepStartRef.current || stepStartRef.current.idx !== runningStep.index) {
      stepStartRef.current = { idx: runningStep.index, startedAt: performance.now() };
      setStepLiveSec(0);
    }
    const tickMs = reducedMotion ? 1000 : 100;
    const timer = window.setInterval(() => {
      if (stepStartRef.current) {
        setStepLiveSec((performance.now() - stepStartRef.current.startedAt) / 1000);
      }
    }, tickMs);
    return () => window.clearInterval(timer);
  }, [running, runningStep, reducedMotion]);

  const inspected = effectiveSteps[selectedIdx - 1] ?? effectiveSteps[0];
  const liveSecText = reducedMotion ? `${Math.floor(stepLiveSec)}s` : `${stepLiveSec.toFixed(1)}s`;
  const inspectedTime =
    inspected.status === "done"
      ? fmtSec(inspected.elapsed)
      : inspected.status === "running"
        ? liveSecText
        : "—";

  const accentColor = isAi ? "#7856FF" : "#1D9BF0";

  return (
    <section className="rounded-[18px] bg-[#F7F9F9] border border-[#E6EBEE]/80 p-4 space-y-3.5">
      {/* 顶栏：图标 + 标题 + 副标题 + 状态胶囊 */}
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={cn(
              "h-8 w-8 rounded-[10px] flex items-center justify-center shrink-0",
              isAi
                ? "bg-[rgba(120,86,255,0.12)] text-[#7856FF]"
                : "bg-[rgba(29,155,240,0.12)] text-[#1D9BF0]",
            )}
          >
            {isAi ? <Sparkles className="h-4 w-4" /> : <Workflow className="h-4 w-4" />}
          </div>
          <div className="min-w-0">
            <h3 className="text-[14px] font-bold text-[#0F1419] leading-tight truncate">
              {isAi ? "AI 推理过程" : "推演过程"}
            </h3>
            <p className="text-[11.5px] text-[#536471] tabular-nums truncate mt-0.5">
              {sampleCount > 0 ? `${sampleCount} 份样本 · ` : ""}
              {isAi ? "AI 模型模式" : "本地规则模式"}
            </p>
          </div>
        </div>

        {running ? (
          <Badge tone={isAi ? "purple" : "blue"} className="tabular-nums shrink-0">
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full animate-pulse",
                isAi ? "bg-[#7856FF]" : "bg-[#1D9BF0]",
              )}
            />
            Step {activeRunIdx}/4
          </Badge>
        ) : allDone ? (
          <Badge tone="green" className="tabular-nums shrink-0">
            已完成 4/4
          </Badge>
        ) : (
          <Badge tone="neutral" className="shrink-0">
            待命
          </Badge>
        )}
      </div>

      {/* 横向 4 节点步进轨 */}
      <div className="relative pt-1 pb-0.5">
        <div className="grid grid-cols-4 gap-1 relative">
          {effectiveSteps.map((step, i) => {
            const isDone = step.status === "done";
            const isRun = step.status === "running";
            const hasWarn = step.items.some((it) => it.status === "warn");
            const isSelected = selectedIdx === step.index && (hasActivity || hasWarn);
            const clickable = isDone || isRun || hasWarn;
            const prevDone = i > 0 && effectiveSteps[i - 1].status === "done";

            return (
              <div key={step.key} className="relative flex flex-col items-center">
                {/* 左侧连接线 */}
                {i > 0 && (
                  <div className="absolute top-[13px] -left-1/2 w-full h-[2px] bg-[#E6EBEE] overflow-hidden pointer-events-none">
                    <div
                      className={cn(
                        "h-full transition-all duration-300 ease-out",
                        prevDone ? "w-full bg-[#00BA7C]" : "w-0",
                      )}
                    />
                  </div>
                )}

                <button
                  type="button"
                  disabled={!clickable}
                  onClick={() => clickable && setSelectedIdx(step.index)}
                  title={clickable ? `查看「${step.label}」阶段明细` : step.label}
                  className={cn(
                    "relative z-10 flex flex-col items-center gap-1 rounded-[12px] px-1 py-0.5 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45",
                    clickable ? "cursor-pointer spring-press active:scale-95" : "cursor-default",
                  )}
                >
                  <span
                    className={cn(
                      "h-7 w-7 rounded-full flex items-center justify-center text-[12px] font-bold tabular-nums border-2 transition-all",
                      isDone
                        ? hasWarn
                          ? "bg-[#F5A623] border-[#F5A623] text-white"
                          : "bg-[#00BA7C] border-[#00BA7C] text-white"
                        : isRun
                          ? isAi
                            ? "bg-white border-[#7856FF] text-[#7856FF] shadow-[0_0_0_4px_rgba(120,86,255,0.14)] animate-pulse"
                            : "bg-white border-[#1D9BF0] text-[#1D9BF0] shadow-[0_0_0_4px_rgba(29,155,240,0.14)] animate-pulse"
                          : hasWarn
                            ? "bg-white border-[#F5A623] text-[#9A6206]"
                            : "bg-white border-[#D7E0E5] text-[#64748B]",
                      isSelected && (isDone || hasWarn) && "ring-2 ring-offset-1 ring-[#00BA7C]/40",
                    )}
                  >
                    {isDone ? <Check className="h-3.5 w-3.5" strokeWidth={2.8} /> : step.index}
                  </span>

                  <span
                    className={cn(
                      "text-[12px] leading-tight whitespace-nowrap",
                      isSelected || isRun
                        ? "font-bold text-[#0F1419]"
                        : isDone || hasWarn
                          ? "font-semibold text-[#0F1419]"
                          : "font-medium text-[#64748B]",
                    )}
                  >
                    {step.label}
                  </span>

                  <span className="h-3.5 text-[10.5px] text-[#536471] tabular-nums leading-none">
                    {isDone ? fmtSec(step.elapsed) : isRun ? liveSecText : ""}
                  </span>
                </button>
              </div>
            );
          })}
        </div>
      </div>

      {/* 底部当前步明细内卡（待命态保持紧凑，不展示引导文字卡） */}
      {hasActivity && (
        <div className="relative rounded-[14px] bg-white border border-[#E6EBEE] overflow-hidden">
          {/* 顶边平滑滑动高亮短条 */}
          <div className="relative h-[3px] w-full bg-[#EFF3F4]">
            <motion.div
              animate={{ left: `${(selectedIdx - 1) * 25}%` }}
              transition={SPRING_SEGMENT}
              style={{ width: "25%", backgroundColor: inspected.status === "done" ? "#00BA7C" : accentColor }}
              className="absolute top-0 bottom-0 rounded-full"
            />
          </div>

          <div className="p-3 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[12.5px] font-bold text-[#0F1419] truncate">{inspected.verb}</span>
              <span className="text-[11.5px] font-mono-code font-semibold text-[#536471] tabular-nums shrink-0">
                {inspectedTime}
              </span>
            </div>

            {inspected.items.length === 0 ? (
              <div className="text-[12px] text-[#64748B] py-1">等待该阶段执行明细…</div>
            ) : (
              <div className="space-y-1.5">
                {inspected.items.map((item) => (
                  <motion.div
                    key={`${inspected.key}-${item.id}`}
                    initial={{ opacity: 0, y: 4 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ duration: 0.18 }}
                    className="flex items-center justify-between gap-2 rounded-[10px] bg-[#F7F9F9] px-2.5 py-1.5 text-[12px]"
                  >
                    <span className="flex items-center gap-1.5 min-w-0 text-[#0F1419]">
                      <StepIcon name={item.icon} status={item.status} />
                      <span className="truncate" title={item.text}>
                        {item.text}
                      </span>
                    </span>
                    <span
                      className={cn(
                        "font-mono-code text-[11.5px] font-semibold tabular-nums shrink-0",
                        item.status === "warn"
                          ? "text-[#9A6206]"
                          : item.status === "running"
                            ? "text-[#1A8CD8]"
                            : "text-[#00754F]",
                      )}
                    >
                      {item.value}
                    </span>
                  </motion.div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </section>
  );
}
