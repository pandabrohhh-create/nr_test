import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronRight, Copy, FileSearch, Search } from "lucide-react";
import type { EvidenceRow } from "../../api/types";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  SegmentedControl,
  StaggerSection,
  cn,
  copyText,
} from "../ui/primitives";

type LevelFilter = "all" | "alerts" | "warn" | "info";

function severityTone(sev: string) {
  if (sev === "CRITICAL") return "rose" as const;
  if (sev === "WARN") return "amber" as const;
  if (sev === "NORMAL") return "green" as const;
  return "blue" as const;
}

function formatTime(stamp: string): string {
  if (!stamp) return "—";
  return stamp.slice(5, 19).replace("T", " ");
}

export function EvidenceTab({
  evidences,
  hasResult,
  jumpTarget,
  onGoOverview,
  onNotify,
}: {
  evidences: EvidenceRow[];
  hasResult: boolean;
  jumpTarget: { id: string; seq: number } | null;
  onGoOverview: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const [levelFilter, setLevelFilter] = useState<LevelFilter>("all");
  const [sourceFilter, setSourceFilter] = useState("ALL");
  const [keyword, setKeyword] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const rowRefs = useRef<Record<string, HTMLDivElement | null>>({});
  const lastHandledSeqRef = useRef<number>(0);
  const pendingScrollIdRef = useRef<string | null>(null);
  const evidencesRef = useRef(evidences);
  evidencesRef.current = evidences;
  const notifyRef = useRef(onNotify);
  notifyRef.current = onNotify;

  const sources = useMemo(() => {
    const map = new Map<string, string>();
    for (const e of evidences) {
      if (!map.has(e.source)) map.set(e.source, e.source_label);
    }
    return Array.from(map.entries());
  }, [evidences]);

  const counts = useMemo(() => {
    let alerts = 0;
    let warn = 0;
    let info = 0;
    for (const e of evidences) {
      if (e.severity === "CRITICAL" || e.severity === "WARN") alerts += 1;
      if (e.severity === "WARN") warn += 1;
      if (e.severity === "INFO" || e.severity === "NORMAL") info += 1;
    }
    return { all: evidences.length, alerts, warn, info };
  }, [evidences]);

  const filtered = useMemo(() => {
    const kw = keyword.trim().toLowerCase();
    return evidences.filter((e) => {
      if (levelFilter === "alerts" && e.severity !== "CRITICAL" && e.severity !== "WARN") return false;
      if (levelFilter === "warn" && e.severity !== "WARN") return false;
      if (levelFilter === "info" && e.severity !== "INFO" && e.severity !== "NORMAL") return false;
      if (sourceFilter !== "ALL" && e.source !== sourceFilter) return false;
      if (!kw) return true;
      return (
        e.id.toLowerCase().includes(kw) ||
        e.summary.toLowerCase().includes(kw) ||
        e.anchors_full.toLowerCase().includes(kw) ||
        e.file.toLowerCase().includes(kw)
      );
    });
  }, [evidences, levelFilter, sourceFilter, keyword]);

  // 严格一次性消费 jumpTarget.seq，写入 pendingScrollIdRef 待目标行提交到 DOM 后再可靠滚动
  useEffect(() => {
    if (!jumpTarget || jumpTarget.seq === lastHandledSeqRef.current) return;
    lastHandledSeqRef.current = jumpTarget.seq;
    const target = evidencesRef.current.find((e) => e.id === jumpTarget.id);
    if (!target) {
      notifyRef.current(`未在证据底账中找到 ${jumpTarget.id}`, "warn");
      return;
    }
    setLevelFilter("all");
    setSourceFilter("ALL");
    setKeyword("");
    setSelectedId(target.id);
    setExpandedId(target.id);
    pendingScrollIdRef.current = target.id;
  }, [jumpTarget]);

  // 等待筛选重置后的 DOM 渲染就绪再执行滚动并清空 ref
  useEffect(() => {
    const pid = pendingScrollIdRef.current;
    if (!pid) return;
    const el = rowRefs.current[pid];
    if (!el) return;
    pendingScrollIdRef.current = null;
    el.scrollIntoView({ behavior: "smooth", block: "center" });
  }, [filtered, expandedId]);

  // 筛选结果变化时同步选中兜底（不覆盖用户主动搜索行为）
  useEffect(() => {
    if (!filtered.length) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !filtered.some((e) => e.id === selectedId)) {
      setSelectedId(filtered[0].id);
    }
  }, [filtered, selectedId]);

  const handleListKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (!filtered.length) return;
    const idx = filtered.findIndex((row) => row.id === selectedId);
    if (e.key === "ArrowDown") {
      e.preventDefault();
      const next = filtered[Math.min(filtered.length - 1, idx + 1)];
      setSelectedId(next.id);
      setExpandedId(next.id);
      rowRefs.current[next.id]?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      const prev = filtered[Math.max(0, idx - 1)];
      setSelectedId(prev.id);
      setExpandedId(prev.id);
      rowRefs.current[prev.id]?.scrollIntoView({ block: "nearest" });
    }
  };

  const doCopy = async (value: string, label: string) => {
    const ok = await copyText(value);
    onNotify(ok ? `已复制${label}` : `复制${label}失败`, ok ? "success" : "error");
  };

  return (
    <div className="space-y-4 min-w-0 pb-6">
      <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">证据溯源</h1>
          <p className="text-[13px] text-[#536471] mt-0.5">
            全量跨源事实底账，点击任意行展开完整摘要、文件路径与溯源参考点，支持 ↑ / ↓ 键快速浏览。
          </p>
        </div>
        {hasResult && (
          <Badge tone="neutral" className="tabular-nums">
            命中 {filtered.length} / {evidences.length} 条
          </Badge>
        )}
      </StaggerSection>

      {!hasResult ? (
        <StaggerSection index={1}>
          <EmptyState
            icon={<FileSearch className="h-6 w-6" />}
            title="暂无可溯源证据"
            description="请先在「诊断总览」导入日志并执行一次诊断，证据底账将自动汇总至此。"
            action={
              <Button variant="primary" size="sm" onClick={onGoOverview}>
                前往诊断总览
              </Button>
            }
          />
        </StaggerSection>
      ) : (
        <>
          {/* 紧凑单行筛选条：胶囊搜索框 + 4 档弹性分段器 + 数据源下拉 */}
          <StaggerSection index={1}>
            <Card className="p-3.5">
              <div className="flex items-center gap-2 flex-wrap">
                <div className="relative flex-1 min-w-[180px]">
                  <Search className="h-4 w-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={keyword}
                    onChange={(e) => setKeyword(e.target.value)}
                    placeholder="搜索证据编号、摘要、参考点或文件名..."
                    className="h-9 w-full rounded-full border border-[#E6EBEE] bg-[#F7F9F9] pl-9 pr-3.5 text-[13px] text-[#0F1419] placeholder:text-[#8B98A5] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20 transition-colors"
                  />
                </div>

                <SegmentedControl
                  layoutId="evidence-level-seg"
                  size="sm"
                  value={levelFilter}
                  onChange={setLevelFilter}
                  options={[
                    { value: "all", label: `全部 (${counts.all})` },
                    { value: "alerts", label: `异常 (${counts.alerts})` },
                    { value: "warn", label: `警告 (${counts.warn})` },
                    { value: "info", label: `信息 (${counts.info})` },
                  ]}
                />

                <select
                  aria-label="按数据源筛选"
                  value={sourceFilter}
                  onChange={(e) => setSourceFilter(e.target.value)}
                  className="h-8 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] px-3 text-[12.5px] font-medium text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none cursor-pointer"
                >
                  <option value="ALL">全部数据源</option>
                  {sources.map(([code, label]) => (
                    <option key={code} value={code}>
                      {label}
                    </option>
                  ))}
                </select>

                {(keyword || sourceFilter !== "ALL" || levelFilter !== "all") && (
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => {
                      setLevelFilter("all");
                      setSourceFilter("ALL");
                      setKeyword("");
                    }}
                  >
                    重置
                  </Button>
                )}
              </div>
            </Card>
          </StaggerSection>

          {/* 紧凑可扩展证据列表（禁止 layout 投影动画保证大样本流畅度） */}
          <StaggerSection index={2}>
            <div
              tabIndex={0}
              onKeyDown={handleListKeyDown}
              className="border border-[#E6EBEE] rounded-[18px] bg-white overflow-hidden focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20"
            >
              <div className="grid grid-cols-[24px_62px_94px_64px_118px_minmax(0,1fr)_150px] gap-2 items-center px-4 py-2 bg-[#F7F9F9] border-b border-[#EFF3F4] text-[12px] font-semibold text-[#536471]">
                <span />
                <span>编号</span>
                <span>数据源</span>
                <span>级别</span>
                <span>本地时间</span>
                <span>事实摘要</span>
                <span>溯源参考点</span>
              </div>

              {filtered.length === 0 ? (
                <div className="py-12 text-center text-[13.5px] text-[#536471]">
                  当前筛选条件下暂无匹配证据，可尝试切换级别或清空搜索关键字。
                </div>
              ) : (
                <div className="divide-y divide-[#EFF3F4] h-[calc(100vh-300px)] min-h-[260px] overflow-y-auto">
                  {filtered.map((row) => {
                    const isSel = row.id === selectedId;
                    const isExp = row.id === expandedId;
                    return (
                      <div
                        key={row.id}
                        ref={(el) => {
                          rowRefs.current[row.id] = el;
                        }}
                        className={cn("transition-colors", isSel ? "bg-[rgba(29,155,240,0.06)]" : "hover:bg-[#F7F9F9]")}
                      >
                        <button
                          type="button"
                          onClick={() => {
                            setSelectedId(row.id);
                            setExpandedId((prev) => (prev === row.id ? null : row.id));
                          }}
                          className="w-full min-h-[36px] text-left grid grid-cols-[24px_62px_94px_64px_118px_minmax(0,1fr)_150px] gap-2 items-center px-4 py-1.5 cursor-pointer"
                        >
                          <span className="text-[#64748B] flex items-center justify-center">
                            {isExp ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                          </span>
                          <span className="font-mono-code text-[13px] font-bold text-[#1A8CD8] tabular-nums">
                            {row.id}
                          </span>
                          <span className="text-[13px] text-[#0F1419] truncate">{row.source_label}</span>
                          <span>
                            <Badge tone={severityTone(row.severity)}>{row.severity_label}</Badge>
                          </span>
                          <span className="font-mono-code text-[12px] text-[#536471] tabular-nums whitespace-nowrap">
                            {formatTime(row.timestamp_local)}
                          </span>
                          <span className="text-[13.5px] text-[#0F1419] truncate" title={row.summary}>
                            {row.summary}
                          </span>
                          <span
                            className="font-mono-code text-[12px] text-[#536471] truncate tabular-nums"
                            title={row.anchors_full}
                          >
                            {row.anchors_short}
                          </span>
                        </button>

                        {isExp && (
                          <div className="px-11 pb-3.5 pt-1 space-y-2 border-t border-[#EFF3F4]/80 bg-[#F7F9F9]/75">
                            <p className="text-[13.5px] text-[#0F1419] leading-relaxed">{row.summary}</p>
                            <div className="flex items-center justify-between gap-3 flex-wrap text-[12px] text-[#536471]">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="shrink-0">文件：</span>
                                <span
                                  className="font-mono-code text-[#0F1419] truncate max-w-[340px]"
                                  title={row.file || "未记录"}
                                >
                                  {row.file || "未记录"}
                                </span>
                                {row.file && (
                                  <Button size="xs" variant="secondary" onClick={() => doCopy(row.file, "文件路径")}>
                                    <Copy className="h-3 w-3" />
                                    复制
                                  </Button>
                                )}
                              </div>

                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="shrink-0">参考点：</span>
                                <span
                                  className="font-mono-code text-[#0F1419] truncate max-w-[360px] tabular-nums"
                                  title={row.anchors_full}
                                >
                                  {row.anchors_full}
                                </span>
                                {row.anchors_full && row.anchors_full !== "—" && (
                                  <Button size="xs" variant="secondary" onClick={() => doCopy(row.anchors_full, "参考点")}>
                                    <Copy className="h-3 w-3" />
                                    复制参考点
                                  </Button>
                                )}
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </StaggerSection>
        </>
      )}
    </div>
  );
}
