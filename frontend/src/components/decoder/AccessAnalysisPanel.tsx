import { useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  ChevronDown,
  Copy,
  FilterX,
  Loader2,
  Play,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import type {
  AccessAnalysisReport,
  AccessAttemptItem,
  AccessFilterOption,
  DecoderStatus,
  RadioRecoveryItem,
} from "../../api/types";
import { Badge, Button, Card, EmptyState, SegmentedControl, cn, copyText } from "../ui/primitives";
import { AccessAttemptDetail } from "./AccessAttemptDetail";
import { FAILURE_CATEGORY_META, outcomeBadgeTone, pduBadgeTone } from "./decoderUtils";

type ScopeTab = "all" | "failure" | "success" | "unclassified" | "recovery";
type SortDir = "asc" | "desc";
type AttemptSortCol =
  | "attempt_id"
  | "ue_label"
  | "flow_label"
  | "outcome_label"
  | "failure_category_label"
  | "failed_stage_label"
  | "pdu_status_label"
  | "start_frame"
  | "duration_ms";
type RecoverySortCol = "event_id" | "ue_key" | "outcome_label" | "start_frame" | "duration_ms" | "description";

function SortHeader({
  label,
  active,
  dir,
  alignRight = false,
  onClick,
}: {
  label: string;
  active: boolean;
  dir: SortDir;
  alignRight?: boolean;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "inline-flex items-center gap-1 font-semibold hover:text-[#0F1419] cursor-pointer select-none",
        active ? "text-[#1A8CD8]" : "text-[#536471]",
        alignRight && "ml-auto",
      )}
    >
      <span>{label}</span>
      {active ? (
        dir === "asc" ? (
          <ArrowUp className="h-3 w-3 shrink-0" />
        ) : (
          <ArrowDown className="h-3 w-3 shrink-0" />
        )
      ) : (
        <ArrowUpDown className="h-3 w-3 shrink-0 opacity-45" />
      )}
    </button>
  );
}

function cmpVal(a: string | number, b: string | number): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a || "").localeCompare(String(b || ""), "zh-CN", { numeric: true });
}

function formatRatePct(rate: number | null | undefined, digits = 1): string {
  if (rate === null || rate === undefined || !Number.isFinite(rate)) return "—";
  return `${(rate * 100).toFixed(digits)}%`;
}

function MultiSelectPopover({
  label,
  options,
  selected,
  onChange,
}: {
  label: string;
  options: AccessFilterOption[];
  selected: string[];
  onChange: (next: string[]) => void;
}) {
  const [open, setOpen] = useState(false);
  const boxRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false);
    };
    window.addEventListener("mousedown", onDown);
    return () => window.removeEventListener("mousedown", onDown);
  }, [open]);

  const toggle = (val: string) => {
    onChange(selected.includes(val) ? selected.filter((v) => v !== val) : [...selected, val]);
  };

  return (
    <div ref={boxRef} className="relative">
      <button
        type="button"
        disabled={options.length === 0}
        onClick={() => setOpen((v) => !v)}
        className={cn(
          "inline-flex items-center gap-1.5 h-8 px-3 rounded-full border text-[12.5px] font-semibold cursor-pointer spring-press active:scale-95 disabled:opacity-50 disabled:cursor-not-allowed",
          selected.length > 0
            ? "bg-[rgba(29,155,240,0.10)] border-[rgba(29,155,240,0.30)] text-[#1A8CD8]"
            : "bg-[#F7F9F9] border-[#E6EBEE] text-[#0F1419] hover:bg-[#F0F3F4]",
        )}
      >
        <span>{label}</span>
        {selected.length > 0 && (
          <span className="px-1.5 py-0 rounded-full bg-[#1D9BF0] text-white text-[11px] leading-4 tabular-nums">
            {selected.length}
          </span>
        )}
        <ChevronDown className="h-3.5 w-3.5 text-[#536471]" />
      </button>

      {open && (
        <div className="absolute left-0 top-full mt-1.5 z-30 min-w-[200px] max-h-60 overflow-y-auto rounded-[16px] bg-white border border-[#E6EBEE] shadow-[0_12px_30px_rgba(15,20,25,0.12)] p-1.5 space-y-0.5">
          {options.map((opt) => {
            const active = selected.includes(opt.value);
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => toggle(opt.value)}
                className={cn(
                  "w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-[10px] text-left text-[12.5px] cursor-pointer",
                  active ? "bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] font-semibold" : "text-[#0F1419] hover:bg-[#F7F9F9]",
                )}
              >
                <span className="truncate">{opt.label}</span>
                {active && <Check className="h-3.5 w-3.5 shrink-0" />}
              </button>
            );
          })}
          {selected.length > 0 && (
            <button
              type="button"
              onClick={() => onChange([])}
              className="w-full mt-1 pt-1 border-t border-[#EFF3F4] text-center text-[12px] text-[#536471] hover:text-[#0F1419] py-1 cursor-pointer"
            >
              清空此列筛选
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export function AccessAnalysisPanel({
  status,
  report,
  onRunAccess,
  onFilterFrames,
  onJumpFrame,
  onNotify,
}: {
  status: DecoderStatus;
  report: AccessAnalysisReport | null;
  onRunAccess: (force: boolean) => void;
  onFilterFrames: (patch: { attempt_id?: string; crnti?: string; imsi?: string }) => void;
  onJumpFrame: (frame: number, openDrawer?: boolean) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const [scope, setScope] = useState<ScopeTab>("all");
  const [selFailCats, setSelFailCats] = useState<string[]>([]);
  const [selStages, setSelStages] = useState<string[]>([]);
  const [selPdus, setSelPdus] = useState<string[]>([]);
  const [search, setSearch] = useState("");
  const [selectedAttemptId, setSelectedAttemptId] = useState<string | null>(null);
  const [selectedRecoveryId, setSelectedRecoveryId] = useState<string | null>(null);
  const [attSort, setAttSort] = useState<{ col: AttemptSortCol; dir: SortDir }>({ col: "start_frame", dir: "asc" });
  const [recSort, setRecSort] = useState<{ col: RecoverySortCol; dir: SortDir }>({ col: "start_frame", dir: "asc" });

  const toggleAttemptSort = (col: AttemptSortCol) => {
    setAttSort((prev) => (prev.col === col ? { col, dir: prev.dir === "asc" ? "desc" : "asc" } : { col, dir: "asc" }));
  };

  const toggleRecoverySort = (col: RecoverySortCol) => {
    setRecSort((prev) => (prev.col === col ? { col, dir: prev.dir === "asc" ? "desc" : "asc" } : { col, dir: "asc" }));
  };

  const filteredAttempts = useMemo(() => {
    if (!report) return [];
    const kw = search.trim().toLowerCase();
    const list = report.attempts.filter((a) => {
      if (
        scope === "failure" &&
        a.result !== "failure" &&
        !["explicit_failure", "timeout_failure", "ue_terminated", "incomplete_capture"].includes(a.outcome)
      ) {
        return false;
      }
      if (scope === "success" && a.outcome !== "success") return false;
      if (scope === "unclassified" && a.result !== "unclassified") return false;
      if (selFailCats.length > 0 && !selFailCats.includes(a.failure_category)) return false;
      if (selStages.length > 0 && !selStages.includes(a.failed_stage)) return false;
      if (selPdus.length > 0 && !selPdus.includes(a.pdu_status)) return false;
      if (kw) {
        const hay = [
          a.attempt_id,
          a.c_rnti,
          a.imsi,
          a.ue_label,
          a.flow_label,
          a.failure_subtype,
          a.diagnosis?.title ?? "",
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
    const sign = attSort.dir === "asc" ? 1 : -1;
    const keyFn = (a: AccessAttemptItem): string | number => {
      switch (attSort.col) {
        case "start_frame":
          return a.start_frame;
        case "duration_ms":
          return a.duration_ms;
        default:
          return a[attSort.col] || "";
      }
    };
    return [...list].sort((x, y) => sign * cmpVal(keyFn(x), keyFn(y)));
  }, [report, scope, selFailCats, selStages, selPdus, search, attSort]);

  const filteredRecoveries = useMemo(() => {
    if (!report) return [];
    const kw = search.trim().toLowerCase();
    const list = !kw
      ? report.recoveries
      : report.recoveries.filter((r) =>
          `${r.event_id} ${r.ue_key} ${r.outcome_label} ${r.description}`.toLowerCase().includes(kw),
        );
    const sign = recSort.dir === "asc" ? 1 : -1;
    const keyFn = (r: RadioRecoveryItem): string | number => {
      switch (recSort.col) {
        case "start_frame":
          return r.start_frame;
        case "duration_ms":
          return r.duration_ms;
        default:
          return r[recSort.col] || "";
      }
    };
    return [...list].sort((x, y) => sign * cmpVal(keyFn(x), keyFn(y)));
  }, [report, search, recSort]);

  const handleCopyTable = async () => {
    if (scope === "recovery") {
      const header = ["编号", "UE标识", "结果", "起止帧", "耗时(ms)", "说明"].join("\t");
      const lines = filteredRecoveries.map((r) =>
        [r.event_id, r.ue_key || "", r.outcome_label, `#${r.start_frame}->#${r.end_frame}`, r.duration_ms.toFixed(1), r.description].join("\t"),
      );
      const ok = await copyText([header, ...lines].join("\n"));
      onNotify(ok ? `已复制 ${filteredRecoveries.length} 条无线重建立记录` : "复制失败", ok ? "success" : "error");
      return;
    }
    const header = ["编号", "C-RNTI", "IMSI", "流程类型", "结果", "失败分类", "阶段", "PDU状态", "起止帧", "耗时(ms)"].join("\t");
    const lines = filteredAttempts.map((a) =>
      [
        a.attempt_id,
        a.c_rnti || "",
        a.imsi || "",
        a.flow_label,
        a.outcome_label,
        a.failure_category_label || "",
        a.failed_stage_label || "",
        a.pdu_status_label,
        `#${a.start_frame}->#${a.end_frame}`,
        a.duration_ms.toFixed(1),
      ].join("\t"),
    );
    const ok = await copyText([header, ...lines].join("\n"));
    onNotify(ok ? `已复制 ${filteredAttempts.length} 条接入分析记录` : "复制失败", ok ? "success" : "error");
  };

  useEffect(() => {
    if (scope === "recovery") {
      if (filteredRecoveries.length === 0) setSelectedRecoveryId(null);
      else if (!filteredRecoveries.some((r) => r.event_id === selectedRecoveryId)) {
        setSelectedRecoveryId(filteredRecoveries[0].event_id);
      }
      return;
    }
    if (filteredAttempts.length === 0) setSelectedAttemptId(null);
    else if (!filteredAttempts.some((a) => a.attempt_id === selectedAttemptId)) {
      setSelectedAttemptId(filteredAttempts[0].attempt_id);
    }
  }, [scope, filteredAttempts, filteredRecoveries, selectedAttemptId, selectedRecoveryId]);

  if (status.analyzing) {
    return (
      <Card className="py-12 flex flex-col items-center justify-center gap-3 text-center">
        <Loader2 className="h-7 w-7 animate-spin text-[#1D9BF0]" />
        <div className="text-[15px] font-bold text-[#0F1419]">正在执行 5G 接入流程深度分析…</div>
        <p className="text-[13px] text-[#536471]">正在提取全量 NGAP/F1AP/NR-RRC/NAS-5GS 事务状态机、PDU 会话与 C-RNTI/IMSI 归属</p>
      </Card>
    );
  }

  if (!report) {
    return (
      <EmptyState
        icon={<Activity className="h-5 w-5" />}
        title="尚未运行接入流程深度分析"
        description={
          status.total_rows > 0
            ? "对当前已解码抓包执行全量多 UE 接入状态机分析，自动识别失败阶段、原因码、PDU 建立结果与无线重建立事件，并回填 C-RNTI / IMSI 到信令主表。"
            : "请先选择抓包文件并完成信令解码，然后再运行接入流程深度分析。"
        }
        action={
          <Button variant="primary" size="md" disabled={status.total_rows === 0 || status.decoding} onClick={() => onRunAccess(false)}>
            <Play className="h-4 w-4" />
            运行接入流程深度分析
          </Button>
        }
      />
    );
  }

  const s = report.summary;
  const ratePctNum = s.success_rate !== null && Number.isFinite(s.success_rate) ? s.success_rate * 100 : null;
  const rateTone = ratePctNum === null ? "neutral" : ratePctNum >= 95 ? "green" : ratePctNum >= 80 ? "amber" : "rose";
  const failEntries = FAILURE_CATEGORY_META.map((m) => ({ ...m, count: s.failure_categories[m.key] ?? 0 })).filter((e) => e.count > 0);
  const failSum = failEntries.reduce((acc, e) => acc + e.count, 0);
  const hasMultiFilters = selFailCats.length > 0 || selStages.length > 0 || selPdus.length > 0 || Boolean(search.trim());
  const selectedAttempt = scope === "recovery" ? null : filteredAttempts.find((a) => a.attempt_id === selectedAttemptId) ?? null;
  const selectedRecovery = scope === "recovery" ? filteredRecoveries.find((r) => r.event_id === selectedRecoveryId) ?? null : null;

  return (
    <div className="space-y-4">
      {/* 三段概览卡 */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-3.5">
        <Card className="p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13.5px] font-bold text-[#0F1419]">接入概览</span>
            <Badge tone={rateTone} className="px-3 py-1 text-[13.5px] font-extrabold tabular-nums">
              成功率 {formatRatePct(s.success_rate, 1)}
            </Badge>
          </div>
          <div className="grid grid-cols-3 gap-2">
            <div className="rounded-[12px] bg-[#F7F9F9] px-3 py-2">
              <div className="text-[11.5px] text-[#536471]">总尝试</div>
              <div className="text-[20px] font-extrabold text-[#0F1419] tabular-nums">{s.total_attempts}</div>
            </div>
            <div className="rounded-[12px] bg-[rgba(0,186,124,0.08)] px-3 py-2">
              <div className="text-[11.5px] text-[#00754F]">成功</div>
              <div className="text-[20px] font-extrabold text-[#00754F] tabular-nums">{s.success_count}</div>
            </div>
            <div className="rounded-[12px] bg-[rgba(249,24,128,0.08)] px-3 py-2">
              <div className="text-[11.5px] text-[#C4006B]">失败</div>
              <div className="text-[20px] font-extrabold text-[#C4006B] tabular-nums">{s.failure_total}</div>
            </div>
          </div>
          <div className="text-[12px] text-[#536471] tabular-nums flex items-center justify-between gap-2 flex-wrap">
            <span>失败细分：显式 {s.explicit_failure_count} · 超时 {s.timeout_failure_count} · 不完整 {s.incomplete_count} · 终端中止 {s.ue_terminated_count}</span>
          </div>
        </Card>

        <Card className="p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13.5px] font-bold text-[#0F1419]">失败构成</span>
            <span className="text-[12px] text-[#536471] tabular-nums">合计 {failSum} 次</span>
          </div>
          {failEntries.length === 0 ? (
            <p className="text-[12.5px] text-[#00754F] py-3">本次分析未检出失败接入尝试</p>
          ) : (
            <div className="space-y-2">
              {failEntries.slice(0, 5).map((item) => {
                const pct = failSum > 0 ? Math.round((item.count / failSum) * 100) : 0;
                return (
                  <div key={item.key} className="space-y-0.5">
                    <div className="flex items-center justify-between text-[12px]">
                      <span className="text-[#0F1419] font-medium">{item.label}</span>
                      <span className="text-[#536471] tabular-nums">{item.count} ({pct}%)</span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-[#EFF3F4] overflow-hidden">
                      <div className={cn("h-full rounded-full transition-all duration-300", item.bar)} style={{ width: `${Math.max(4, pct)}%` }} />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Card>

        <Card className="p-4 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13.5px] font-bold text-[#0F1419]">业务面与无线恢复</span>
            <Button size="xs" variant="secondary" onClick={() => onRunAccess(true)} title="强制重新运行接入流程分析">
              <RefreshCw className="h-3 w-3" />
              重新分析
            </Button>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="rounded-[12px] bg-[#F7F9F9] px-3 py-2 space-y-0.5">
              <div className="text-[11.5px] text-[#536471]">PDU 会话建立</div>
              <div className="text-[17px] font-extrabold text-[#00754F] tabular-nums">
                {s.pdu_established_count}
                <span className="text-[12px] font-semibold text-[#536471] ml-1.5">
                  ({formatRatePct(s.pdu_success_rate, 0)})
                </span>
              </div>
              <div className="text-[11px] text-[#536471] tabular-nums">拒绝 {s.pdu_rejected_count} · 进行中 {s.pdu_in_progress_count}</div>
            </div>
            <div className="rounded-[12px] bg-[#F7F9F9] px-3 py-2 space-y-0.5">
              <div className="text-[11.5px] text-[#536471]">无线重建立</div>
              <div className="text-[17px] font-extrabold text-[#0F1419] tabular-nums">{s.recovery_total}</div>
              <div className="text-[11px] text-[#536471] tabular-nums">
                成功 {s.recovery_success} · 失败 {s.recovery_failed} · 未完成 {s.recovery_incomplete}
              </div>
            </div>
          </div>
          <div className="text-[11.5px] text-[#64748B] tabular-nums flex items-center justify-between">
            <span>分析耗时 {s.analysis_time_s.toFixed(2)}s</span>
            {s.capture && <span>物理帧 {s.capture.total_frames}</span>}
          </div>
        </Card>
      </div>

      {/* 筛选工具条 + 主表 */}
      <Card className="p-4 space-y-3">
        <div className="flex items-center gap-2.5 flex-wrap">
          <SegmentedControl
            layoutId="decoder-access-scope"
            size="sm"
            value={scope}
            onChange={setScope}
            options={[
              { value: "all", label: `全部 (${s.total_attempts})` },
              { value: "failure", label: `失败 (${s.failure_total})` },
              { value: "success", label: `成功 (${s.success_count})` },
              { value: "unclassified", label: `未分类 (${s.unclassified_count})` },
              { value: "recovery", label: `无线重建立 (${s.recovery_total})` },
            ]}
          />

          <div className="relative flex-1 min-w-[200px]">
            <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="搜索 Attempt、C-RNTI、IMSI、UE 标识、诊断标题…"
              className="w-full h-8 pl-8 pr-7 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none"
            />
            {search && (
              <button type="button" onClick={() => setSearch("")} className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] cursor-pointer">
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          <Button
            size="xs"
            variant="secondary"
            disabled={scope === "recovery" ? filteredRecoveries.length === 0 : filteredAttempts.length === 0}
            onClick={() => void handleCopyTable()}
            title="复制当前筛选与排序后的表格（TSV 格式，可直接粘贴到 Excel）"
          >
            <Copy className="h-3.5 w-3.5" />
            复制当前表
          </Button>
        </div>

        {scope !== "recovery" && (
          <div className="flex items-center gap-2 flex-wrap">
            <MultiSelectPopover label="失败分类" options={report.filter_options.failure_categories} selected={selFailCats} onChange={setSelFailCats} />
            <MultiSelectPopover label="失败阶段" options={report.filter_options.stages} selected={selStages} onChange={setSelStages} />
            <MultiSelectPopover label="PDU 状态" options={report.filter_options.pdu_statuses} selected={selPdus} onChange={setSelPdus} />
            {hasMultiFilters && (
              <Button
                size="xs"
                variant="ghost"
                onClick={() => {
                  setSelFailCats([]);
                  setSelStages([]);
                  setSelPdus([]);
                  setSearch("");
                }}
              >
                <FilterX className="h-3.5 w-3.5" />
                重置筛选
              </Button>
            )}
            <span className="ml-auto text-[12px] text-[#536471] tabular-nums">
              当前展示 <strong className="text-[#0F1419]">{filteredAttempts.length}</strong> / {report.attempts.length} 条
            </span>
          </div>
        )}

        <div className="rounded-[14px] border border-[#E6EBEE] overflow-hidden">
          <div className="max-h-[290px] overflow-y-auto overflow-x-auto">
            {scope === "recovery" ? (
              <table className="w-full border-collapse text-left text-[12.5px]">
                <thead className="sticky top-0 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
                  <tr>
                    <th className="py-2 pl-3 pr-2 w-[78px]"><SortHeader label="编号" active={recSort.col === "event_id"} dir={recSort.dir} onClick={() => toggleRecoverySort("event_id")} /></th>
                    <th className="py-2 px-2 w-[160px]"><SortHeader label="UE 标识" active={recSort.col === "ue_key"} dir={recSort.dir} onClick={() => toggleRecoverySort("ue_key")} /></th>
                    <th className="py-2 px-2 w-[110px]"><SortHeader label="结果" active={recSort.col === "outcome_label"} dir={recSort.dir} onClick={() => toggleRecoverySort("outcome_label")} /></th>
                    <th className="py-2 px-2 w-[124px]"><SortHeader label="起止帧" active={recSort.col === "start_frame"} dir={recSort.dir} onClick={() => toggleRecoverySort("start_frame")} /></th>
                    <th className="py-2 px-2 w-[92px]"><SortHeader label="耗时" active={recSort.col === "duration_ms"} dir={recSort.dir} onClick={() => toggleRecoverySort("duration_ms")} /></th>
                    <th className="py-2 pl-2 pr-3"><SortHeader label="事件说明" active={recSort.col === "description"} dir={recSort.dir} onClick={() => toggleRecoverySort("description")} /></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EFF3F4] bg-white">
                  {filteredRecoveries.length === 0 ? (
                    <tr><td colSpan={6} className="py-8 text-center text-[#64748B]">暂无无线重建立记录</td></tr>
                  ) : (
                    filteredRecoveries.map((r) => (
                      <tr
                        key={r.event_id}
                        onClick={() => setSelectedRecoveryId(r.event_id)}
                        onDoubleClick={() => onJumpFrame(r.start_frame, false)}
                        title="双击跳转到起始帧"
                        className={cn("h-[36px] cursor-pointer transition-colors", selectedRecoveryId === r.event_id ? "bg-[rgba(29,155,240,0.09)]" : "hover:bg-[#F7F9F9]")}
                      >
                        <td className="py-1.5 pl-3 pr-2 font-mono-code font-bold text-[#0F1419] tabular-nums">{r.event_id}</td>
                        <td className="py-1.5 px-2 font-mono-code text-[#536471] truncate max-w-[180px]">{r.ue_key || "—"}</td>
                        <td className="py-1.5 px-2"><Badge tone={outcomeBadgeTone(r.outcome)} className="px-2 py-0 text-[11px]">{r.outcome_label}</Badge></td>
                        <td className="py-1.5 px-2 font-mono-code tabular-nums text-[#536471]">#{r.start_frame} → #{r.end_frame}</td>
                        <td className="py-1.5 px-2 font-mono-code tabular-nums text-[#536471]">{r.duration_ms.toFixed(1)} ms</td>
                        <td className="py-1.5 pl-2 pr-3 text-[#0F1419] truncate max-w-[320px]" title={r.description}>{r.description || "—"}</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            ) : (
              <table className="w-full border-collapse text-left text-[12.5px]">
                <thead className="sticky top-0 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
                  <tr>
                    <th className="py-2 pl-3 pr-2 w-[66px] whitespace-nowrap"><SortHeader label="编号" active={attSort.col === "attempt_id"} dir={attSort.dir} onClick={() => toggleAttemptSort("attempt_id")} /></th>
                    <th className="py-2 px-2 min-w-[155px] min-[1180px]:min-w-[235px] whitespace-nowrap"><SortHeader label="UE 标识（C-RNTI · IMSI）" active={attSort.col === "ue_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("ue_label")} /></th>
                    <th className="py-2 px-2 w-[100px] whitespace-nowrap hidden min-[1180px]:table-cell"><SortHeader label="流程类型" active={attSort.col === "flow_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("flow_label")} /></th>
                    <th className="py-2 px-2 w-[82px] whitespace-nowrap"><SortHeader label="结果" active={attSort.col === "outcome_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("outcome_label")} /></th>
                    <th className="py-2 px-2 w-[86px] whitespace-nowrap"><SortHeader label="失败分类" active={attSort.col === "failure_category_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("failure_category_label")} /></th>
                    <th className="py-2 px-2 w-[100px] whitespace-nowrap"><SortHeader label="阶段" active={attSort.col === "failed_stage_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("failed_stage_label")} /></th>
                    <th className="py-2 px-2 w-[92px] whitespace-nowrap"><SortHeader label="PDU 状态" active={attSort.col === "pdu_status_label"} dir={attSort.dir} onClick={() => toggleAttemptSort("pdu_status_label")} /></th>
                    <th className="py-2 px-2 w-[104px] whitespace-nowrap"><SortHeader label="起止帧" active={attSort.col === "start_frame"} dir={attSort.dir} onClick={() => toggleAttemptSort("start_frame")} /></th>
                    <th className="py-2 pl-2 pr-3 w-[80px] text-right whitespace-nowrap hidden min-[1180px]:table-cell"><SortHeader label="耗时" active={attSort.col === "duration_ms"} dir={attSort.dir} alignRight onClick={() => toggleAttemptSort("duration_ms")} /></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#EFF3F4] bg-white">
                  {filteredAttempts.length === 0 ? (
                    <tr><td colSpan={9} className="py-8 text-center text-[#64748B]">当前筛选条件下无匹配接入记录</td></tr>
                  ) : (
                    filteredAttempts.map((a) => (
                      <tr
                        key={a.attempt_id}
                        onClick={() => setSelectedAttemptId(a.attempt_id)}
                        onDoubleClick={() => onJumpFrame(a.start_frame, false)}
                        title="双击跳转到此接入起始帧"
                        className={cn("min-h-[36px] cursor-pointer transition-colors", selectedAttemptId === a.attempt_id ? "bg-[rgba(29,155,240,0.09)]" : "hover:bg-[#F7F9F9]")}
                      >
                        <td className="py-1.5 pl-3 pr-2 font-mono-code font-bold text-[#0F1419] tabular-nums whitespace-nowrap">{a.attempt_id}</td>
                        <td className="py-1.5 px-2 font-mono-code tabular-nums" title={a.ue_label}>
                          {a.c_rnti || a.imsi ? (
                            <span className="flex flex-col leading-tight min-[1180px]:flex-row min-[1180px]:items-center min-[1180px]:gap-2">
                              {a.c_rnti && <span className="font-bold text-[#0F1419] whitespace-nowrap">C-RNTI {a.c_rnti}</span>}
                              {a.imsi && <span className="text-[11px] min-[1180px]:text-[11.5px] text-[#536471] whitespace-nowrap">IMSI {a.imsi}</span>}
                            </span>
                          ) : (
                            <span className="text-[#536471]">{a.ue_label}</span>
                          )}
                        </td>
                        <td className="py-1.5 px-2 text-[#536471] whitespace-nowrap hidden min-[1180px]:table-cell">{a.flow_label}</td>
                        <td className="py-1.5 px-2 whitespace-nowrap">
                          <Badge tone={outcomeBadgeTone(a.outcome)} className="px-2 py-0 text-[11px] leading-[18px]">{a.outcome_label}</Badge>
                        </td>
                        <td className="py-1.5 px-2 text-[#536471] whitespace-nowrap">{a.failure_category_label || "—"}</td>
                        <td className="py-1.5 px-2 text-[#0F1419] truncate max-w-[120px]" title={a.failed_stage_label}>{a.failed_stage_label || "—"}</td>
                        <td className="py-1.5 px-2 whitespace-nowrap">
                          <Badge tone={pduBadgeTone(a.pdu_status)} className="px-2 py-0 text-[11px] leading-[18px]">{a.pdu_status_label}</Badge>
                        </td>
                        <td className="py-1.5 px-2 font-mono-code text-[#536471] tabular-nums whitespace-nowrap">#{a.start_frame} → #{a.end_frame}</td>
                        <td className="py-1.5 pl-2 pr-3 font-mono-code text-[#536471] tabular-nums text-right whitespace-nowrap hidden min-[1180px]:table-cell">{a.duration_ms.toFixed(1)} ms</td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </Card>

      <AccessAttemptDetail
        attempt={selectedAttempt}
        recovery={selectedRecovery}
        onFilterFrames={onFilterFrames}
        onJumpFrame={onJumpFrame}
        onNotify={onNotify}
      />
    </div>
  );
}
