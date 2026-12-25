import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  Copy,
  FileSearch,
  Filter,
  FilterX,
  List,
  Loader2,
  Search,
  SlidersHorizontal,
  UserCheck,
  X,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { DecoderFrameRow, DecoderStatus } from "../../api/types";
import { Badge, Button, Card, EmptyState, SegmentedControl, Switch, cn, copyText } from "../ui/primitives";
import { FrameMatchListModal } from "./MatchListModal";
import {
  DEFAULT_FRAME_FILTERS,
  type FrameFilters,
  compactTime,
  directionTone,
  formatRowClipboard,
  hasActiveFrameFilters,
  markerBadgeTone,
  protocolBadgeTone,
  rowMatchesKeyword,
  toApiFrameFilters,
} from "./decoderUtils";

const ROW_HEIGHT = 36;
const OVERSCAN = 12;

export function FramesPanel({
  status,
  refreshSeq,
  filters,
  onChangeFilters,
  jumpHighlight,
  onOpenDetail,
  onNotify,
}: {
  status: DecoderStatus;
  refreshSeq: number;
  filters: FrameFilters;
  onChangeFilters: (next: FrameFilters | ((prev: FrameFilters) => FrameFilters)) => void;
  jumpHighlight: { frame: number; seq: number } | null;
  onOpenDetail: (frame: number) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const [searchInput, setSearchInput] = useState(filters.q);
  const [allRows, setAllRows] = useState<DecoderFrameRow[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [matchCursor, setMatchCursor] = useState(0);
  const [matchModalOpen, setMatchModalOpen] = useState(false);

  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(540);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const lastHandledJumpSeqRef = useRef(0);
  const preheatedRef = useRef<Set<number>>(new Set());

  useEffect(() => {
    setSearchInput(filters.q);
  }, [filters.q]);

  // 搜索输入 160ms 轻防抖
  useEffect(() => {
    if (searchInput === filters.q) return;
    const timer = window.setTimeout(() => {
      setMatchCursor(0);
      onChangeFilters((prev) => ({ ...prev, q: searchInput }));
    }, 160);
    return () => window.clearTimeout(timer);
  }, [searchInput, filters.q, onChangeFilters]);

  // 监听虚拟滚动视口高度
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const update = () => setViewportH(Math.max(240, el.clientHeight));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [status.total_rows]);

  // 切包或重解码时重置前端预热去重集合
  useEffect(() => {
    preheatedRef.current.clear();
  }, [status.pcap_path, refreshSeq]);

  // 服务端一次性取回当前基础筛选下的全部行（all=1），供虚拟滚动零翻页浏览
  const serverFilterKey = `${filters.hide_mr_paging}|${filters.protocol}|${filters.direction}|${filters.crnti}|${filters.imsi}|${filters.attempt_id}`;

  const fetchAllFrames = useCallback(async (cur: FrameFilters) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDecoderFrames(toApiFrameFilters(cur, false), ctrl.signal);
      if (reqId !== reqIdRef.current) return;
      setAllRows(res.items);
      if (scrollRef.current) {
        scrollRef.current.scrollTop = 0;
        setScrollTop(0);
      }
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (reqId !== reqIdRef.current) return;
      setError(err instanceof ApiError ? err.message : "加载信令帧列表失败");
    } finally {
      if (reqId === reqIdRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (status.total_rows <= 0) {
      setAllRows([]);
      return;
    }
    void fetchAllFrames(filters);
    return () => abortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.total_rows, refreshSeq, serverFilterKey, fetchAllFrames]);

  const kw = filters.q.trim().toLowerCase();

  // 计算搜索匹配行（默认定位模式保留上下文；切换「仅看匹配」时过滤列表）
  const { displayRows, matchIndices, matchRowIndexSet, matchedRows } = useMemo(() => {
    if (!kw) {
      return {
        displayRows: allRows,
        matchIndices: [] as number[],
        matchRowIndexSet: new Set<number>(),
        matchedRows: [] as DecoderFrameRow[],
      };
    }
    const rawMatchedIndices: number[] = [];
    const mRows: DecoderFrameRow[] = [];
    for (let i = 0; i < allRows.length; i += 1) {
      if (rowMatchesKeyword(allRows[i], kw)) {
        rawMatchedIndices.push(i);
        mRows.push(allRows[i]);
      }
    }
    if (filters.only_matches) {
      const idxs = mRows.map((_, i) => i);
      return {
        displayRows: mRows,
        matchIndices: idxs,
        matchRowIndexSet: new Set(idxs),
        matchedRows: mRows,
      };
    }
    return {
      displayRows: allRows,
      matchIndices: rawMatchedIndices,
      matchRowIndexSet: new Set(rawMatchedIndices),
      matchedRows: mRows,
    };
  }, [allRows, kw, filters.only_matches]);

  const scrollToDisplayIndex = useCallback(
    (idx: number) => {
      const el = scrollRef.current;
      if (!el || idx < 0) return;
      const targetTop = Math.max(0, idx * ROW_HEIGHT - el.clientHeight / 2 + ROW_HEIGHT / 2);
      el.scrollTop = targetTop;
      setScrollTop(targetTop);
    },
    [],
  );

  // 单击或键盘选中某行时，静默异步预热该帧及前后各 3 帧
  const preheatNeighbors = useCallback(
    (centerIdx: number, rows: DecoderFrameRow[]) => {
      if (centerIdx < 0 || rows.length === 0) return;
      const offsets = [0, 1, -1, 2, -2, 3, -3];
      const batch: number[] = [];
      for (const off of offsets) {
        const r = rows[centerIdx + off];
        if (!r) continue;
        const fn = Number(r.frame);
        if (fn >= 1 && !preheatedRef.current.has(fn)) {
          preheatedRef.current.add(fn);
          batch.push(fn);
        }
      }
      if (batch.length > 0) {
        void api.preheatDecoderFrames(batch).catch(() => undefined);
      }
    },
    [],
  );

  const selectRowAt = useCallback(
    (idx: number, shouldScroll = false) => {
      const row = displayRows[idx];
      if (!row) return;
      const fnum = Number(row.frame);
      setSelectedFrame(fnum);
      if (shouldScroll) scrollToDisplayIndex(idx);
      preheatNeighbors(idx, displayRows);
    },
    [displayRows, scrollToDisplayIndex, preheatNeighbors],
  );

  const jumpToFrameNum = useCallback(
    (frameNum: number) => {
      const idx = displayRows.findIndex((r) => Number(r.frame) === frameNum);
      if (idx >= 0) {
        selectRowAt(idx, true);
      }
    },
    [displayRows, selectRowAt],
  );

  // 跨视图跳帧高亮定位（按 seq 仅执行一次，绝不锁死后续筛选）
  useEffect(() => {
    if (!jumpHighlight || jumpHighlight.seq === lastHandledJumpSeqRef.current) return;
    if (displayRows.length === 0) return;
    const idx = displayRows.findIndex((r) => Number(r.frame) === jumpHighlight.frame);
    if (idx < 0) return;
    lastHandledJumpSeqRef.current = jumpHighlight.seq;
    selectRowAt(idx, true);
  }, [jumpHighlight, displayRows, selectRowAt]);

  // 搜索上一个 / 下一个定位跳转
  const stepMatch = useCallback(
    (delta: number) => {
      if (matchIndices.length === 0) return;
      const nextCursor = (matchCursor + delta + matchIndices.length) % matchIndices.length;
      setMatchCursor(nextCursor);
      const rowIdx = matchIndices[nextCursor];
      selectRowAt(rowIdx, true);
    },
    [matchIndices, matchCursor, selectRowAt],
  );

  // ↑/↓ 键盘行浏览 & Enter 打开详情抽屉
  useEffect(() => {
    if (displayRows.length === 0) return;
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "Enter" && selectedFrame !== null) {
        onOpenDetail(selectedFrame);
        return;
      }
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
      e.preventDefault();
      const curIdx = displayRows.findIndex((r) => Number(r.frame) === selectedFrame);
      const nextIdx =
        e.key === "ArrowDown"
          ? curIdx < 0
            ? 0
            : Math.min(displayRows.length - 1, curIdx + 1)
          : curIdx <= 0
            ? 0
            : curIdx - 1;
      selectRowAt(nextIdx, true);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [displayRows, selectedFrame, selectRowAt, onOpenDetail]);

  const activeFilters = hasActiveFrameFilters(filters);
  const clampedCursor = matchIndices.length > 0 ? Math.min(matchCursor, matchIndices.length - 1) : 0;
  const activeMatchRowIdx = matchIndices.length > 0 ? matchIndices[clampedCursor] : -1;

  // 虚拟滚动切片计算（行高固定 36px，上下各 12 行缓冲）
  const totalCount = displayRows.length;
  const startIdx = Math.max(0, Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIdx = Math.min(totalCount, Math.ceil((scrollTop + viewportH) / ROW_HEIGHT) + OVERSCAN);
  const visibleRows = displayRows.slice(startIdx, endIdx);
  const topPad = startIdx * ROW_HEIGHT;
  const bottomPad = Math.max(0, (totalCount - endIdx) * ROW_HEIGHT);

  const resetAllFilters = () => {
    setSearchInput("");
    setMatchCursor(0);
    onChangeFilters({ ...DEFAULT_FRAME_FILTERS });
  };

  const handleCopyRow = async (row: DecoderFrameRow) => {
    const ok = await copyText(formatRowClipboard(row));
    onNotify(ok ? `已复制第 #${row.frame} 帧信息` : "复制失败", ok ? "success" : "error", 2000);
  };

  if (status.total_rows === 0 && !status.decoding) {
    return (
      <EmptyState
        icon={<SlidersHorizontal className="h-5 w-5" />}
        title="尚未解码抓包文件"
        description="点击上方「选择抓包」或直接从「诊断总览」导入抓包后点击「解码提取信令」，即可流畅虚拟滚动浏览全部控制面信令帧。"
      />
    );
  }

  return (
    <Card className="p-4 space-y-3">
      {/* 第 1 行：搜索定位/仅看匹配 + 方向分段 + 隐藏纯 MR/Paging */}
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative flex-1 min-w-[210px]">
          <Search className="h-4 w-4 text-[#8B98A5] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && kw) stepMatch(e.shiftKey ? -1 : 1);
            }}
            placeholder="搜索帧号、协议、消息、摘要、IP、C-RNTI、IMSI（Enter 定位下一个）…"
            className="w-full h-9 pl-9 pr-8 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[13px] text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/15"
          />
          {searchInput && (
            <button
              type="button"
              aria-label="清除搜索"
              onClick={() => {
                setSearchInput("");
                setMatchCursor(0);
                onChangeFilters((prev) => ({ ...prev, q: "", only_matches: false }));
              }}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#8B98A5] hover:text-[#0F1419] cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        {kw && (
          <div className="flex items-center gap-1 flex-wrap shrink-0">
            <span className="text-[12px] text-[#536471] tabular-nums whitespace-nowrap px-1">
              {matchIndices.length > 0 ? `第 ${clampedCursor + 1} / ${matchIndices.length} 个匹配` : "0 匹配"}
            </span>
            <Button size="xs" variant="secondary" disabled={matchIndices.length === 0} onClick={() => stepMatch(-1)} title="上一个匹配">
              <ChevronLeft className="h-3.5 w-3.5" />
            </Button>
            <Button size="xs" variant="secondary" disabled={matchIndices.length === 0} onClick={() => stepMatch(1)} title="下一个匹配">
              <ChevronRight className="h-3.5 w-3.5" />
            </Button>
            <Button size="xs" variant="secondary" disabled={matchedRows.length === 0} onClick={() => setMatchModalOpen(true)}>
              <List className="h-3.5 w-3.5 text-[#1D9BF0]" />
              显示全部
            </Button>
            <button
              type="button"
              onClick={() => {
                setMatchCursor(0);
                onChangeFilters((prev) => ({ ...prev, only_matches: !prev.only_matches }));
              }}
              className={cn(
                "inline-flex items-center gap-1 h-7 px-3 rounded-full border text-[12px] font-semibold cursor-pointer spring-press active:scale-95",
                filters.only_matches
                  ? "bg-[rgba(29,155,240,0.12)] border-[rgba(29,155,240,0.32)] text-[#1A8CD8]"
                  : "bg-white border-[#E6EBEE] text-[#536471] hover:bg-[#F0F3F4]",
              )}
              title="切换：默认保留上下文定位，开启后仅显示匹配行"
            >
              <Filter className="h-3 w-3" />
              仅看匹配
            </button>
          </div>
        )}

        <SegmentedControl
          layoutId="decoder-dir-seg"
          size="sm"
          value={filters.direction}
          onChange={(direction) => onChangeFilters((prev) => ({ ...prev, direction }))}
          options={[
            { value: "ALL", label: "全部方向" },
            { value: "UL", label: "UL 上行" },
            { value: "DL", label: "DL 下行" },
          ]}
        />

        <Switch
          checked={filters.hide_mr_paging}
          onChange={(hide_mr_paging) => onChangeFilters((prev) => ({ ...prev, hide_mr_paging }))}
          label="隐藏纯 MR / Paging"
        />
      </div>

      {/* 第 2 行：协议 / C-RNTI / IMSI 下拉 + 聚焦可关闭胶囊 */}
      <div className="flex items-center gap-2 flex-wrap">
        <select
          aria-label="按协议筛选"
          value={filters.protocol}
          onChange={(e) => onChangeFilters((prev) => ({ ...prev, protocol: e.target.value }))}
          className="h-8 px-3 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] font-medium text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none cursor-pointer"
        >
          <option value="ALL">全部协议</option>
          {status.available_protocols.map((p) => (
            <option key={p} value={p}>
              {p}
            </option>
          ))}
        </select>

        <select
          aria-label="按 C-RNTI 筛选"
          value={filters.crnti}
          onChange={(e) => onChangeFilters((prev) => ({ ...prev, crnti: e.target.value }))}
          className="h-8 px-3 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] font-medium text-[#0F1419] tabular-nums focus:bg-white focus:border-[#1D9BF0] focus:outline-none cursor-pointer"
        >
          <option value="ALL">全部 C-RNTI ({status.available_crntis.length})</option>
          {status.available_crntis.map((r) => (
            <option key={r} value={r}>
              C-RNTI {r}
            </option>
          ))}
        </select>

        <select
          aria-label="按 IMSI 筛选"
          value={filters.imsi}
          onChange={(e) => onChangeFilters((prev) => ({ ...prev, imsi: e.target.value }))}
          className="h-8 px-3 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] font-medium text-[#0F1419] tabular-nums focus:bg-white focus:border-[#1D9BF0] focus:outline-none cursor-pointer max-w-[210px]"
        >
          <option value="ALL">全部 IMSI ({status.available_imsis.length})</option>
          {status.available_imsis.map((im) => (
            <option key={im} value={im}>
              IMSI {im}
            </option>
          ))}
        </select>

        {filters.attempt_id && (
          <button
            type="button"
            onClick={() => onChangeFilters((prev) => ({ ...prev, attempt_id: "" }))}
            className="inline-flex items-center gap-1 h-7 px-3 rounded-full bg-[rgba(29,155,240,0.12)] border border-[rgba(29,155,240,0.28)] text-[#1A8CD8] text-[12px] font-semibold cursor-pointer spring-press active:scale-95 tabular-nums"
          >
            仅看 Attempt {filters.attempt_id}
            <X className="h-3 w-3" />
          </button>
        )}

        {filters.crnti !== "ALL" && (
          <button
            type="button"
            onClick={() => onChangeFilters((prev) => ({ ...prev, crnti: "ALL" }))}
            className="inline-flex items-center gap-1 h-7 px-3 rounded-full bg-[rgba(29,155,240,0.12)] border border-[rgba(29,155,240,0.28)] text-[#1A8CD8] text-[12px] font-semibold cursor-pointer spring-press active:scale-95 tabular-nums"
          >
            C-RNTI {filters.crnti}
            <X className="h-3 w-3" />
          </button>
        )}

        {filters.imsi !== "ALL" && (
          <button
            type="button"
            onClick={() => onChangeFilters((prev) => ({ ...prev, imsi: "ALL" }))}
            className="inline-flex items-center gap-1 h-7 px-3 rounded-full bg-[rgba(29,155,240,0.12)] border border-[rgba(29,155,240,0.28)] text-[#1A8CD8] text-[12px] font-semibold cursor-pointer spring-press active:scale-95 tabular-nums"
          >
            IMSI {filters.imsi}
            <X className="h-3 w-3" />
          </button>
        )}

        {activeFilters && (
          <Button size="xs" variant="ghost" onClick={resetAllFilters}>
            <FilterX className="h-3.5 w-3.5" />
            清除全部筛选
          </Button>
        )}

        <span className="ml-auto text-[12.5px] text-[#536471] tabular-nums whitespace-nowrap">
          共 <strong className="text-[#0F1419]">{displayRows.length}</strong> / {status.total_rows} 帧 · 双击任意行查看 PDML 协议树
        </span>
      </div>

      {error && (
        <div className="px-3.5 py-2.5 rounded-[12px] bg-[rgba(249,24,128,0.08)] border border-[rgba(249,24,128,0.22)] text-[13px] text-[#C4006B]">
          {error}
        </div>
      )}

      {/* 单内窗全量固定行高虚拟滚动信令表（严禁 motion layout 动画） */}
      <div className="relative rounded-[14px] border border-[#E6EBEE] overflow-hidden">
        {loading && (
          <div className="absolute top-2 right-3 z-20 inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-white/95 border border-[#E6EBEE] text-[12px] text-[#536471] shadow-sm">
            <Loader2 className="h-3.5 w-3.5 animate-spin text-[#1D9BF0]" />
            加载信令帧…
          </div>
        )}
        <div
          ref={scrollRef}
          onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
          className="overflow-y-auto overflow-x-auto h-[calc(100vh-340px)] min-h-[420px] max-h-[680px]"
        >
          <table className="w-full border-collapse text-left text-[12.5px]">
            <thead className="sticky top-0 z-10 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
              <tr>
                <th className="py-2 pl-3 pr-2 w-[66px] whitespace-nowrap">帧号</th>
                <th className="py-2 px-2 w-[96px] whitespace-nowrap">时间</th>
                <th className="py-2 px-2 w-[88px] whitespace-nowrap">协议</th>
                <th className="py-2 px-2 min-w-[175px]">消息名</th>
                <th className="py-2 px-2 w-[96px] whitespace-nowrap">方向</th>
                <th className="py-2 px-2 min-w-[140px] hidden xl:table-cell">源 → 目的</th>
                <th className="py-2 px-2 w-[78px] whitespace-nowrap">C-RNTI</th>
                <th className="py-2 px-2 w-[124px] whitespace-nowrap hidden lg:table-cell">IMSI</th>
                <th className="py-2 px-2 w-[112px] whitespace-nowrap">关联状态</th>
                <th className="py-2 pl-2 pr-3 w-[104px] text-right whitespace-nowrap">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EFF3F4] bg-white">
              {displayRows.length === 0 ? (
                <tr>
                  <td colSpan={10} className="py-12 text-center text-[#536471]">
                    {loading ? "正在加载全部信令帧…" : "当前筛选条件下暂无匹配的信令帧"}
                  </td>
                </tr>
              ) : (
                <>
                  {topPad > 0 && (
                    <tr aria-hidden="true">
                      <td colSpan={10} style={{ height: topPad, padding: 0, border: 0 }} />
                    </tr>
                  )}
                  {visibleRows.map((row, offset) => {
                    const dispIdx = startIdx + offset;
                    const fnum = Number(row.frame);
                    const selected = selectedFrame === fnum;
                    const isActiveMatch = kw !== "" && dispIdx === activeMatchRowIdx;
                    const isMatch = kw !== "" && matchRowIndexSet.has(dispIdx);
                    const dirStyle = directionTone(row.direction);
                    const firstRnti = row.c_rnti.split(",")[0]?.trim();
                    const firstImsi = row.imsi.split(",")[0]?.trim();
                    return (
                      <tr
                        key={`${row.row_index}-${row.frame}`}
                        onClick={() => selectRowAt(dispIdx, false)}
                        onDoubleClick={() => {
                          selectRowAt(dispIdx, false);
                          onOpenDetail(fnum);
                        }}
                        style={{ height: ROW_HEIGHT }}
                        className={cn(
                          "cursor-pointer group transition-colors",
                          isActiveMatch
                            ? "bg-[rgba(29,155,240,0.14)]"
                            : selected
                              ? "bg-[rgba(29,155,240,0.09)]"
                              : isMatch
                                ? "bg-[rgba(245,166,35,0.13)] hover:bg-[rgba(245,166,35,0.20)]"
                                : "hover:bg-[#F7F9F9]",
                        )}
                      >
                        <td className="py-1 pl-3 pr-2 font-mono-code font-semibold text-[#0F1419] tabular-nums whitespace-nowrap">
                          #{row.frame}
                        </td>
                        <td className="py-1 px-2 font-mono-code text-[#536471] tabular-nums whitespace-nowrap" title={row.time}>
                          {compactTime(row.time)}
                        </td>
                        <td className="py-1 px-2 whitespace-nowrap">
                          <Badge tone={protocolBadgeTone(row.protocol)} className="px-2 py-0 text-[11px] leading-[18px]">
                            {row.protocol || "—"}
                          </Badge>
                        </td>
                        <td className="py-1 px-2 text-[#0F1419] font-medium max-w-[260px] truncate" title={`${row.message} — ${row.info}`}>
                          {row.message || row.info || "—"}
                        </td>
                        <td className="py-1 px-2 whitespace-nowrap">
                          <span className={cn("inline-flex px-2 py-0.5 rounded-full text-[11px] font-semibold", dirStyle.bg, dirStyle.text)}>
                            {row.direction || "—"}
                          </span>
                        </td>
                        <td className="py-1 px-2 font-mono-code text-[11.5px] text-[#536471] truncate max-w-[180px] hidden xl:table-cell" title={`${row.src} → ${row.dst}`}>
                          {row.src} → {row.dst}
                        </td>
                        <td className="py-1 px-2 font-mono-code text-[#0F1419] tabular-nums whitespace-nowrap">
                          {row.c_rnti || <span className="text-[#B8C4CC]">—</span>}
                        </td>
                        <td className="py-1 px-2 font-mono-code text-[#536471] tabular-nums whitespace-nowrap truncate max-w-[132px] hidden lg:table-cell" title={row.imsi}>
                          {row.imsi || <span className="text-[#B8C4CC]">—</span>}
                        </td>
                        <td className="py-1 px-2 whitespace-nowrap">
                          {row.analysis_text || row.attempt_id ? (
                            <Badge tone={markerBadgeTone(row.analysis_marker)} className="px-2 py-0 text-[11px] leading-[18px] tabular-nums">
                              {row.attempt_id ? `${row.attempt_id}${row.analysis_text ? ` · ${row.analysis_text}` : ""}` : row.analysis_text}
                            </Badge>
                          ) : (
                            <span className="text-[#B8C4CC]">—</span>
                          )}
                        </td>
                        <td className="py-1 pl-1 pr-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                          <div className="inline-flex items-center gap-0.5">
                            <button
                              type="button"
                              onClick={() => {
                                selectRowAt(dispIdx, false);
                                onOpenDetail(fnum);
                              }}
                              title="查看 PDML 协议树详情"
                              className="p-1 rounded-full text-[#536471] hover:text-[#1D9BF0] hover:bg-[rgba(29,155,240,0.10)] cursor-pointer"
                            >
                              <FileSearch className="h-3.5 w-3.5" />
                            </button>
                            {firstRnti && (
                              <button
                                type="button"
                                onClick={() => onChangeFilters((prev) => ({ ...prev, crnti: firstRnti }))}
                                title={`只看 C-RNTI ${firstRnti}`}
                                className="p-1 rounded-full text-[#536471] hover:text-[#00754F] hover:bg-[rgba(0,186,124,0.12)] cursor-pointer"
                              >
                                <UserCheck className="h-3.5 w-3.5" />
                              </button>
                            )}
                            {firstImsi && (
                              <button
                                type="button"
                                onClick={() => onChangeFilters((prev) => ({ ...prev, imsi: firstImsi }))}
                                title={`只看 IMSI ${firstImsi}`}
                                className="px-1.5 py-0.5 rounded-full text-[10.5px] font-semibold text-[#536471] hover:text-[#3D2F7A] hover:bg-[rgba(120,86,255,0.10)] cursor-pointer"
                              >
                                IMSI
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleCopyRow(row)}
                              title="复制当前行"
                              className="p-1 rounded-full text-[#536471] hover:text-[#0F1419] hover:bg-[#F0F3F4] cursor-pointer"
                            >
                              <Copy className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                  {bottomPad > 0 && (
                    <tr aria-hidden="true">
                      <td colSpan={10} style={{ height: bottomPad, padding: 0, border: 0 }} />
                    </tr>
                  )}
                </>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <FrameMatchListModal
        open={matchModalOpen}
        query={filters.q}
        matches={matchedRows}
        onClose={() => setMatchModalOpen(false)}
        onJumpFrame={jumpToFrameNum}
        onOpenDetail={onOpenDetail}
        onNotify={onNotify}
      />
    </Card>
  );
}
