import { useMemo, useState } from "react";
import { motion } from "motion/react";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FolderInput,
  FolderOpen,
  Loader2,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  Sparkles,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { DiagnosisResultPayload, FindingItem, SlotPaths } from "../../api/types";
import { PastePathsModal } from "../ui/overlays";
import {
  Badge,
  Button,
  Card,
  CountUp,
  EmptyState,
  SegmentedControl,
  StaggerSection,
  Switch,
  cn,
} from "../ui/primitives";
import { SlotGrid, type UiSlotKey } from "./SlotGrid";

function CitationPills({
  ids,
  onJump,
  inline = false,
}: {
  ids: string[];
  onJump: (id: string) => void;
  inline?: boolean;
}) {
  const [expanded, setExpanded] = useState(false);
  const unique = useMemo(() => Array.from(new Set(ids)), [ids]);
  if (!unique.length) return null;
  const maxVisible = 6;
  const hiddenCount = unique.length - maxVisible;
  const shown = expanded || hiddenCount <= 0 ? unique : unique.slice(0, maxVisible);

  return (
    <div className={cn("flex items-center flex-wrap gap-1.5", !inline && "mt-2")}>
      {!inline && <span className="text-[12px] text-[#536471]">依据：</span>}
      {shown.map((id) => (
        <button
          key={id}
          type="button"
          onClick={() => onJump(id)}
          className="px-2.5 py-0.5 rounded-full bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] hover:bg-[#1D9BF0] hover:text-white border border-[rgba(29,155,240,0.22)] font-mono-code text-[12px] font-semibold tabular-nums cursor-pointer spring-press active:scale-95"
        >
          [{id}]
        </button>
      ))}
      {hiddenCount > 0 && (
        <button
          type="button"
          onClick={() => setExpanded((v) => !v)}
          className="px-2.5 py-0.5 rounded-full bg-[#F7F9F9] text-[#536471] hover:bg-[#F0F3F4] hover:text-[#0F1419] border border-[#E6EBEE] text-[11.5px] font-semibold tabular-nums cursor-pointer spring-press active:scale-95"
        >
          {expanded ? "收起" : `+展开其余 ${hiddenCount} 条`}
        </button>
      )}
    </div>
  );
}

/** 将含顿号列举（>=2 项）的语句拆为前缀 + 轻量胶囊组，保留完整原文信息。 */
function StructuredClause({ text }: { text: string }) {
  const colonIdx = text.indexOf("：");
  let prefix = "";
  let body = text;
  if (colonIdx > 0 && colonIdx <= 18) {
    prefix = text.slice(0, colonIdx + 1);
    body = text.slice(colonIdx + 1).trim();
  }
  const chips = body.split("、").map((s) => s.trim()).filter(Boolean);
  if (chips.length >= 2) {
    return (
      <div className="space-y-1.5">
        {prefix && <div className="text-[12.5px] font-semibold text-[#536471]">{prefix}</div>}
        <div className="flex items-center flex-wrap gap-1.5">
          {chips.map((chip, i) => (
            <span
              key={i}
              className="inline-flex items-center px-2.5 py-0.5 rounded-full bg-[#F7F9F9] border border-[#E6EBEE] text-[12px] text-[#0F1419] tabular-nums"
            >
              {chip}
            </span>
          ))}
        </div>
      </div>
    );
  }
  return <span className="text-[13.5px] text-[#0F1419] leading-6">{text}</span>;
}

function VerdictContent({ text }: { text: string }) {
  const trimmed = text.trim();
  const firstPeriod = trimmed.indexOf("。");
  if (firstPeriod <= 0 || firstPeriod >= trimmed.length - 1) {
    return <p className="text-[16px] font-bold text-[#0F1419] leading-relaxed">{trimmed}</p>;
  }
  const headline = trimmed.slice(0, firstPeriod + 1);
  const rest = trimmed.slice(firstPeriod + 1).trim();
  const points = rest
    .split(/[；。]/)
    .map((s) => s.trim())
    .filter(Boolean);

  return (
    <div className="space-y-2.5">
      <p className="text-[16px] font-bold text-[#0F1419] leading-snug">{headline}</p>
      {points.length > 0 && (
        <ul className="space-y-2 pl-4 list-disc marker:text-[#1D9BF0]">
          {points.map((pt, i) => (
            <li key={i} className="leading-6">
              <StructuredClause text={pt} />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function renderUeLine(line: string) {
  const match = line.match(/^(.*?)(RNTI\s*\d+)(.*)$/i);
  if (!match) return <span className="text-[13px] text-[#0F1419]">{line}</span>;
  return (
    <div className="flex items-baseline gap-2 flex-wrap text-[13px] text-[#0F1419] leading-6">
      {match[1] && <span>{match[1].replace(/[（(]\s*$/, "")}</span>}
      <span className="px-2 py-0.5 rounded-full bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] font-mono-code text-[11.5px] font-bold tabular-nums">
        {match[2]}
      </span>
      <span>{match[3].replace(/^[）)]/, "")}</span>
    </div>
  );
}

function FindingCard({ item, onJump }: { item: FindingItem; onJump: (id: string) => void }) {
  const toneClass =
    item.style === "urgent"
      ? "border-l-[#F91880] bg-[rgba(249,24,128,0.05)]"
      : item.style === "warning"
        ? "border-l-[#F5A623] bg-[rgba(245,166,35,0.07)]"
        : item.style === "excluded"
          ? "border-l-[#00BA7C] bg-[rgba(0,186,124,0.06)]"
          : "border-l-[#1D9BF0] bg-[#F7F9F9]";

  const isCohort = item.text.includes("群体汇总") || item.text.includes("DU 日志时段覆盖");
  const isRep = item.text.includes("典型代表样本");
  const isCompact =
    !isCohort &&
    !isRep &&
    !item.detail &&
    (item.text.includes("同类事件已折叠") || item.text.length <= 72);

  if (isCompact) {
    return (
      <div
        className={cn(
          "rounded-[12px] border border-[#EFF3F4] border-l-[3px] px-3.5 py-2 flex items-center justify-between gap-3 flex-wrap",
          toneClass,
        )}
      >
        <span className="text-[13px] text-[#0F1419]">{item.text}</span>
        <CitationPills ids={item.cited_ids} onJump={onJump} inline />
      </div>
    );
  }

  if (isCohort) {
    const clean = item.text.replace(/^群体汇总[：:]\s*/, "");
    const clauses = clean.split("；").map((s) => s.trim()).filter(Boolean);
    return (
      <div className={cn("rounded-[16px] border border-[#EFF3F4] border-l-[3px] px-4 py-3.5 space-y-2", toneClass)}>
        <div className="flex items-center gap-2">
          <Badge tone={item.style === "urgent" ? "rose" : "amber"}>群体汇总</Badge>
        </div>
        <div className="space-y-2">
          {clauses.map((c, i) => (
            <div key={i}>
              <StructuredClause text={c} />
            </div>
          ))}
        </div>
        <CitationPills ids={item.cited_ids} onJump={onJump} />
      </div>
    );
  }

  if (isRep) {
    const body = item.text.replace(/^典型代表样本[：:]\s*/, "");
    const samples = body.split("；").map((s) => s.trim()).filter(Boolean);
    return (
      <div className={cn("rounded-[14px] border border-[#EFF3F4] border-l-[3px] px-4 py-3 space-y-2", toneClass)}>
        <div className="text-[12.5px] font-bold text-[#536471]">典型代表样本</div>
        <div className="divide-y divide-[#EFF3F4]">
          {samples.map((s, i) => (
            <div key={i} className="py-1.5 first:pt-0 last:pb-0">
              {renderUeLine(s)}
            </div>
          ))}
        </div>
        <CitationPills ids={item.cited_ids} onJump={onJump} />
      </div>
    );
  }

  return (
    <div className={cn("rounded-[14px] border border-[#EFF3F4] border-l-[3px] px-4 py-3", toneClass)}>
      <p className="text-[13.5px] text-[#0F1419] leading-6">{item.text}</p>
      {item.detail && (
        <details className="mt-1.5">
          <summary className="text-[12px] text-[#536471] cursor-pointer hover:text-[#0F1419] font-medium">
            查看日志明细
          </summary>
          <pre className="mt-1.5 text-[12px] text-[#536471] whitespace-pre-wrap font-mono-code leading-5">
            {item.detail}
          </pre>
        </details>
      )}
      <CitationPills ids={item.cited_ids} onJump={onJump} />
    </div>
  );
}

export function OverviewTab({
  slots,
  result,
  running,
  progressPct,
  progressMsg,
  elapsedSec,
  staleInput,
  apiKeySet,
  diagMode,
  maskIp,
  slotsCollapsed,
  onChangeMode,
  onChangeMaskIp,
  onToggleSlotsCollapsed,
  onChangeSlots,
  onClearAllSlots,
  onStartDiagnose,
  onJumpEvidence,
  onOpenDecoder,
  onOpenReport,
  onOpenOutputDir,
  onGoSettings,
  onOpenAssistant,
  onNotify,
}: {
  slots: SlotPaths;
  result: DiagnosisResultPayload | null;
  running: boolean;
  progressPct: number;
  progressMsg: string;
  elapsedSec: number;
  staleInput: boolean;
  apiKeySet: boolean;
  diagMode: "mock" | "api";
  maskIp: boolean;
  slotsCollapsed: boolean;
  onChangeMode: (m: "mock" | "api") => void;
  onChangeMaskIp: (v: boolean) => void;
  onToggleSlotsCollapsed: () => void;
  onChangeSlots: (next: SlotPaths, markStale?: boolean) => void;
  onClearAllSlots: () => void;
  onStartDiagnose: () => void;
  onJumpEvidence: (id: string) => void;
  onOpenDecoder: () => void;
  onOpenReport: () => void;
  onOpenOutputDir: () => void;
  onGoSettings: () => void;
  onOpenAssistant: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [pasteSlot, setPasteSlot] = useState<UiSlotKey | null>(null);
  const [importing, setImporting] = useState(false);

  const hasInputs =
    slots.pcap.length > 0 ||
    slots.du.length > 0 ||
    slots.cu_debug.length > 0 ||
    slots.cu_stats.length > 0 ||
    slots.phy.length > 0;

  const sortedAnomalies = useMemo(() => {
    if (!result) return [];
    const rank = (item: FindingItem) => {
      if (item.text.includes("群体汇总") || item.text.includes("DU 日志时段覆盖")) return 0;
      if (item.text.includes("典型代表样本")) return 1;
      if (item.text.includes("同类事件已折叠")) return 3;
      return 2;
    };
    return [...result.findings.anomalies].sort((a, b) => rank(a) - rank(b));
  }, [result]);

  const handleImportDir = async () => {
    if (running || importing) return;
    setImporting(true);
    try {
      const pick = await api.pickDialog({ mode: "dir", title: "选择日志目录（仅扫描当前层）" });
      if (pick.cancelled || !pick.paths.length) return;
      const classified = await api.classifyDir(pick.paths[0]);
      const total =
        classified.pcap.length +
        classified.du.length +
        classified.cu_debug.length +
        classified.cu_stats.length +
        classified.phy.length;
      if (total === 0) {
        onNotify("未找到 5G 日志，已保留原选择。如需分析 Ping 日志请前往左侧「Ping 画图」。", "warn", 4600);
        return;
      }
      onChangeSlots(classified, true);
      if (slotsCollapsed) onToggleSlotsCollapsed();
      onNotify(`已自动导入 ${total} 份日志（仅扫描目录第一层）`, "success");
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "导入目录失败", "error");
    } finally {
      setImporting(false);
    }
  };

  const assignFiles = async (key: UiSlotKey, files: string[]) => {
    if (key === "cu") {
      try {
        const split = await api.classifyCu(files);
        onChangeSlots({ ...slots, cu_debug: split.cu_debug, cu_stats: split.cu_stats }, true);
      } catch (err) {
        onNotify(err instanceof ApiError ? err.message : "CU 日志分流失败", "error");
      }
      return;
    }
    onChangeSlots({ ...slots, [key]: files }, true);
  };

  const handlePickSlot = async (key: UiSlotKey) => {
    const filterMap: Record<UiSlotKey, [string, string][]> = {
      pcap: [["信令抓包", "*.pcap *.pcapng"], ["全部文件", "*.*"]],
      du: [["DU 调测日志", "*.log"], ["全部文件", "*.*"]],
      cu: [["CU 日志", "*.log"], ["全部文件", "*.*"]],
      phy: [["PHY 频偏日志", "*.log *.txt"], ["全部文件", "*.*"]],
    };
    const titleMap: Record<UiSlotKey, string> = {
      pcap: "选择信令抓包",
      du: "选择 DU 调测日志",
      cu: "选择 CU 调测/统计日志",
      phy: "选择 PHY 频偏日志",
    };
    try {
      const pick = await api.pickDialog({ mode: "files", title: titleMap[key], filters: filterMap[key] });
      if (!pick.cancelled && pick.paths.length) await assignFiles(key, pick.paths);
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "文件选择失败", "error");
    }
  };

  const handleClearSlot = (key: UiSlotKey) => {
    if (key === "cu") onChangeSlots({ ...slots, cu_debug: [], cu_stats: [] }, true);
    else onChangeSlots({ ...slots, [key]: [] }, true);
  };

  const handleRunClick = () => {
    if (running || !hasInputs) return;
    if (diagMode === "api" && !apiKeySet) {
      onNotify("AI 分析模式需先配置并保存接口密钥，请前往「AI 接口设置」。", "warn", 4600);
      return;
    }
    onStartDiagnose();
  };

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

  const alertEvCount = result
    ? result.evidences.filter((e) => e.severity === "CRITICAL" || e.severity === "WARN").length
    : 0;
  const confPct = result ? Math.max(0, Math.min(100, Math.round(result.confidence * 100))) : 0;
  const clampedPct = Math.max(0, Math.min(100, Math.round(progressPct)));

  return (
    <div className="space-y-5 min-w-0 pb-6">
      {/* 页头 */}
      <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-3 flex-wrap">
          <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">诊断总览</h1>
          {running ? (
            <Badge tone="blue" className="tabular-nums">
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              诊断中 {clampedPct}%
            </Badge>
          ) : result ? (
            <Badge tone={shieldTone}>
              <ShieldIcon className="h-3.5 w-3.5" />
              {result.shield_message}
            </Badge>
          ) : (
            <Badge tone="neutral">待导入日志</Badge>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <Button size="sm" variant="secondary" disabled={!result?.output_ready} onClick={onOpenReport}>
            <ExternalLink className="h-3.5 w-3.5" />
            打开网页报告
          </Button>
          <Button size="sm" variant="secondary" disabled={!result?.output_ready} onClick={onOpenOutputDir}>
            <FolderOpen className="h-3.5 w-3.5" />
            打开输出目录
          </Button>
        </div>
      </StaggerSection>

      {/* 输入与控制卡片 */}
      <StaggerSection index={1}>
        <Card className="space-y-4">
          <div className="flex items-center justify-between gap-2.5 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <Button
                variant="secondary"
                size="md"
                disabled={running || importing}
                onClick={handleImportDir}
                className="bg-[rgba(0,186,124,0.12)] border-[rgba(0,186,124,0.32)] text-[#00754F] hover:bg-[rgba(0,186,124,0.20)] hover:border-[rgba(0,186,124,0.44)]"
              >
                {importing ? (
                  <Loader2 className="h-4 w-4 animate-spin text-[#00754F]" />
                ) : (
                  <FolderInput className="h-4 w-4 text-[#00754F]" />
                )}
                一键导入目录
              </Button>
              <Button variant="ghost" size="md" disabled={running || !hasInputs} onClick={onClearAllSlots}>
                <RotateCcw className="h-4 w-4" />
                清空槽位
              </Button>
              <SegmentedControl
                layoutId="diag-mode-seg"
                value={diagMode}
                disabled={running}
                onChange={onChangeMode}
                options={[
                  { value: "mock", label: "离线模式" },
                  {
                    value: "api",
                    tone: "purple",
                    label: (
                      <>
                        <Sparkles className="h-3.5 w-3.5 text-[#7856FF]" />
                        AI 分析
                      </>
                    ),
                  },
                ]}
              />
            </div>

            <div className="flex items-center gap-3 flex-wrap">
              <Switch checked={maskIp} onChange={onChangeMaskIp} disabled={running} label="隐藏真实 IP" />
              <Button
                variant={diagMode === "api" ? "ai" : "primary"}
                size="md"
                disabled={running || !hasInputs}
                onClick={handleRunClick}
              >
                {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
                {running ? <span className="tabular-nums">诊断中 {elapsedSec.toFixed(1)}s</span> : "开始智能诊断"}
              </Button>
            </div>
          </div>

          {diagMode === "api" && !apiKeySet && (
            <div className="flex items-center justify-between gap-2 text-[12.5px] text-[#3D2F7A] bg-[rgba(120,86,255,0.10)] px-3.5 py-2 rounded-[12px]">
              <span>当前尚未配置 AI 接口密钥，需先保存有效密钥后方可执行 AI 分析。</span>
              <button
                type="button"
                onClick={onGoSettings}
                className="underline font-bold cursor-pointer hover:text-[#7856FF] shrink-0"
              >
                前往设置
              </button>
            </div>
          )}

          {/* 真实单向从左向右推进进度条 */}
          {running && (
            <div className="space-y-2 rounded-[14px] bg-[rgba(29,155,240,0.08)] border border-[rgba(29,155,240,0.18)] px-4 py-3">
              <div className="flex items-center justify-between gap-2 text-[13px] text-[#1A8CD8] font-medium">
                <span className="inline-flex items-center gap-2 min-w-0">
                  <Loader2 className="h-4 w-4 animate-spin shrink-0" />
                  <span className="truncate">{progressMsg || "正在执行跨源日志解析与智能诊断..."}</span>
                </span>
                <span className="tabular-nums font-mono-code font-semibold shrink-0">
                  {clampedPct}% · {elapsedSec.toFixed(1)} s
                </span>
              </div>
              <div className="h-2 w-full rounded-full bg-white/90 overflow-hidden">
                <div
                  style={{ width: `${Math.max(3, clampedPct)}%` }}
                  className={cn(
                    "h-full rounded-full transition-[width] duration-350 ease-out",
                    diagMode === "api" ? "bg-[#7856FF]" : "bg-[#1D9BF0]",
                  )}
                />
              </div>
            </div>
          )}

          <SlotGrid
            slots={slots}
            locked={running}
            collapsed={slotsCollapsed}
            canCollapse={Boolean(result)}
            followups={result?.followup_recommendations ?? []}
            onToggleCollapse={onToggleSlotsCollapsed}
            onPickSlot={handlePickSlot}
            onPasteSlot={setPasteSlot}
            onClearSlot={handleClearSlot}
            onOpenDecoder={onOpenDecoder}
          />
        </Card>
      </StaggerSection>

      {/* 输入已更新提醒 */}
      {result && staleInput && !running && (
        <div className="flex items-center gap-2.5 px-4 py-3 rounded-[16px] bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.28)] text-[13px] text-[#9A6206] font-medium">
          <AlertTriangle className="h-4 w-4 text-[#F5A623] shrink-0" />
          输入已更新，下方仍为上次诊断结果，请重新诊断。
        </div>
      )}

      {result ? (
        <>
          {!result.guard_passed && (
            <div className="px-4 py-3 rounded-[16px] bg-[rgba(249,24,128,0.10)] border border-[rgba(249,24,128,0.24)] text-[13px] text-[#C4006B] space-y-1">
              <div className="font-bold flex items-center gap-1.5">
                <AlertTriangle className="h-4 w-4 text-[#F91880]" />
                防幻觉门禁未完全通过，请人工核验以下项目
              </div>
              {result.guard.invalid_evidence_ids.length > 0 && (
                <div>无效证据编号：{result.guard.invalid_evidence_ids.join("、")}</div>
              )}
              {result.guard.ghost_refs.length > 0 && <div>幽灵参考点：{result.guard.ghost_refs.join("、")}</div>}
              {result.guard.warnings.length > 0 && <div>校验警告：{result.guard.warnings.join("；")}</div>}
            </div>
          )}

          {/* 总体结论突出卡（清爽排版：首句主结论 + 分条要点 + 顿号胶囊） */}
          <StaggerSection index={2}>
            <Card className="verdict-card-surface border-[rgba(29,155,240,0.28)] space-y-3">
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-2 flex-wrap">
                  <Badge tone="blue">{result.root_cause_domain_label}</Badge>
                  <Badge tone="neutral">{result.scenario_label}</Badge>
                  {result.mode === "api" && <Badge tone="purple">AI · {result.model}</Badge>}
                </div>
                <span className="text-[12.5px] text-[#536471] tabular-nums">
                  耗时 {result.elapsed.toFixed(2)} s · 置信度 {confPct}%
                </span>
              </div>
              <VerdictContent text={result.overall_verdict} />
              <div className="h-1.5 w-full rounded-full bg-[#EFF3F4] overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${Math.max(4, confPct)}%` }}
                  transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
                  className="h-full rounded-full bg-[#1D9BF0]"
                />
              </div>
              <div className="flex items-center justify-between gap-2.5 flex-wrap pt-0.5">
                <CitationPills ids={result.verdict_citations} onJump={onJumpEvidence} inline />
                <button
                  type="button"
                  onClick={onOpenAssistant}
                  className="ml-auto inline-flex items-center gap-1.5 h-8 px-3.5 rounded-full bg-[rgba(120,86,255,0.10)] border border-[rgba(120,86,255,0.28)] text-[#3D2F7A] hover:bg-[#7856FF] hover:text-white hover:border-[#7856FF] text-[12.5px] font-semibold whitespace-nowrap cursor-pointer transition-colors duration-[160ms] spring-press active:scale-[0.95] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7856FF]/40"
                >
                  <Sparkles className="h-3.5 w-3.5 shrink-0" />
                  向 AI 追问本次诊断
                </button>
              </div>
            </Card>
          </StaggerSection>

          {/* 4 张轻快上滚 KPI 卡 */}
          <StaggerSection index={3} className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            {[
              { label: "证据总数", val: result.evidences.length, accent: "text-[#0F1419]" },
              {
                label: "异常 / 警告",
                val: alertEvCount,
                accent: alertEvCount > 0 ? "text-[#C4006B]" : "text-[#00754F]",
              },
              { label: "排除误报", val: result.findings.excluded.length, accent: "text-[#00754F]" },
              { label: "可视化图表", val: result.charts.length, accent: "text-[#1A8CD8]" },
            ].map((k) => (
              <Card key={k.label} className="p-4">
                <div className="text-[12.5px] text-[#536471]">{k.label}</div>
                <div className={cn("mt-1.5 text-[24px] font-extrabold leading-none", k.accent)}>
                  <CountUp value={k.val} />
                </div>
              </Card>
            ))}
          </StaggerSection>

          {/* 发现的异常问题（单列清晰分层：群体汇总置顶 -> 代表样本 -> 折叠短条） */}
          <StaggerSection index={4}>
            <Card className="space-y-3">
              <h2 className="text-[15px] font-bold text-[#0F1419]">
                发现的异常问题{" "}
                <span className="text-[#536471] font-medium tabular-nums">
                  ({sortedAnomalies.length})
                </span>
              </h2>
              {sortedAnomalies.length > 0 ? (
                <div className="space-y-2.5">
                  {sortedAnomalies.map((item, idx) => (
                    <FindingCard key={idx} item={item} onJump={onJumpEvidence} />
                  ))}
                </div>
              ) : (
                <div className="text-[13.5px] text-[#00754F] flex items-center gap-2 py-1 font-medium">
                  <CheckCircle2 className="h-4 w-4 text-[#00BA7C]" />
                  本次未发现需立即处置的异常告警。
                </div>
              )}
            </Card>
          </StaggerSection>

          {/* 已自动排除误报 + 建议补充日志 */}
          <StaggerSection index={5} className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <Card className="space-y-3">
              <h2 className="text-[15px] font-bold text-[#00754F]">
                已自动排除的误报{" "}
                <span className="text-[#536471] font-medium tabular-nums">
                  ({result.findings.excluded.length})
                </span>
              </h2>
              {result.findings.excluded.length > 0 ? (
                <div className="space-y-2.5">
                  {result.findings.excluded.map((item, idx) => (
                    <FindingCard key={idx} item={item} onJump={onJumpEvidence} />
                  ))}
                </div>
              ) : (
                <p className="text-[13px] text-[#536471]">暂无排除记录</p>
              )}
            </Card>

            <Card className="space-y-3">
              <h2 className="text-[15px] font-bold text-[#0F1419]">建议补充的日志</h2>
              {result.followup_recommendations.length > 0 ? (
                <div className="space-y-2.5">
                  {result.followup_recommendations.map((rec, idx) => {
                    const priTone = rec.priority === "HIGH" ? "rose" : rec.priority === "MEDIUM" ? "amber" : "neutral";
                    const priText = rec.priority === "HIGH" ? "高优先级" : rec.priority === "MEDIUM" ? "中优先级" : "可选";
                    return (
                      <div key={idx} className="rounded-[14px] border border-[#EFF3F4] bg-[#F7F9F9] px-3.5 py-2.5">
                        <div className="flex items-center gap-1.5 flex-wrap mb-1">
                          <Badge tone={priTone}>{priText}</Badge>
                          <Badge tone="blue">{rec.target_label}</Badge>
                        </div>
                        <p className="text-[13px] text-[#0F1419]">{rec.reason}</p>
                        <CitationPills ids={rec.trigger_evidence_ids} onJump={onJumpEvidence} />
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-[13px] text-[#00754F] font-medium">当前排查维度证据齐备，无需补传。</p>
              )}
            </Card>
          </StaggerSection>

          {result.findings.other.length > 0 && (
            <Card className="space-y-3">
              <h2 className="text-[15px] font-bold text-[#0F1419]">其他诊断依据</h2>
              <div className="space-y-2.5">
                {result.findings.other.map((item, idx) => (
                  <FindingCard key={idx} item={item} onJump={onJumpEvidence} />
                ))}
              </div>
            </Card>
          )}

          <Card className="space-y-2">
            <h2 className="text-[15px] font-bold text-[#0F1419]">下一步排查建议</h2>
            {result.next_actions.length > 0 ? (
              <ul className="list-disc pl-5 space-y-1.5 text-[13.5px] text-[#0F1419]">
                {result.next_actions.map((act, idx) => (
                  <li key={idx}>{act}</li>
                ))}
              </ul>
            ) : (
              <p className="text-[13px] text-[#536471]">暂无额外建议</p>
            )}
          </Card>

          {result.failed_modules.length > 0 && (
            <Card className="border-[rgba(249,24,128,0.26)] bg-[rgba(249,24,128,0.05)] space-y-2">
              <h2 className="text-[15px] font-bold text-[#C4006B] flex items-center gap-1.5">
                <AlertTriangle className="h-4 w-4 text-[#F91880]" />
                解析失败模块 ({result.failed_modules.length})
              </h2>
              {result.failed_modules.map((mod, idx) => (
                <div key={idx} className="text-[13px] text-[#C4006B]">
                  <strong>{mod.source_label}</strong>
                  {mod.warnings.length > 0 ? `：${mod.warnings.join("；")}` : "：日志解析失败"}
                </div>
              ))}
            </Card>
          )}
        </>
      ) : (
        <StaggerSection index={2}>
          <EmptyState
            icon={<FolderInput className="h-6 w-6" />}
            title="导入日志后开始跨源诊断"
            description="支持一键扫描目录第一层，或在上方 2×2 槽位中自由组合信令、DU、CU、PHY 日志。"
          />
        </StaggerSection>
      )}

      <PastePathsModal
        open={pasteSlot !== null}
        title={
          pasteSlot === "pcap"
            ? "粘贴信令抓包路径"
            : pasteSlot === "du"
              ? "粘贴 DU 调测日志路径"
              : pasteSlot === "cu"
                ? "粘贴 CU 调测/统计日志路径（自动分流）"
                : "粘贴 PHY 频偏日志路径"
        }
        onClose={() => setPasteSlot(null)}
        onConfirm={(paths) => {
          if (pasteSlot) void assignFiles(pasteSlot, paths);
        }}
      />
    </div>
  );
}
