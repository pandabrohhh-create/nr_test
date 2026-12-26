import { type MouseEvent as ReactMouseEvent, type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ChevronLeft,
  ChevronRight,
  ClipboardCopy,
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
import { ContextMenu, type ContextMenuState } from "../ui/ContextMenu";
import { hasOpenOverlay } from "../ui/overlays";
import { Badge, Button, Card, EmptyState, SegmentedControl, Switch, cn, copyText } from "../ui/primitives";
import { ColumnFilterPopover, ColumnFilterTrigger, type ColumnFilterOption } from "./ColumnFilterMenu";
import { FrameMatchListModal } from "./MatchListModal";
import {
  COLUMN_FILTER_LABELS,
  COLUMN_FILTER_ORDER,
  type ColumnFilterKey,
  type FrameFilters,
  buildColumnFilterSets,
  buildMessageSearchHint,
  compactTime,
  createDefaultFrameFilters,
  directionTone,
  findConflictingColumns,
  formatRowClipboard,
  hasActiveFrameFilters,
  indexFrameRow,
  indexedRowMatchesColumnSets,
  markerBadgeTone,
  protocolBadgeTone,
  toApiFrameFilters,
} from "./decoderUtils";

const ROW_HEIGHT = 36;
const HEADER_HEIGHT = 36;
const OVERSCAN = 12;

export interface CsvExportSnapshot {
  ready: boolean;
  decodeGen: number;
  filterSig: string;
  rowRanges: [number, number][];
  count: number;
}

/** 将有序行号列表压缩为闭区间数组 [[start, end], ...]，大幅缩减十万级大表导出请求体 */
export function compressRowIndices(indices: number[]): [number, number][] {
  if (indices.length === 0) return [];
  const ranges: [number, number][] = [];
  let start = indices[0];
  let end = indices[0];
  for (let i = 1; i < indices.length; i += 1) {
    const cur = indices[i];
    if (cur === end + 1) {
      end = cur;
    } else {
      ranges.push([start, end]);
      start = cur;
      end = cur;
    }
  }
  ranges.push([start, end]);
  return ranges;
}

export function FramesPanel({
  status,
  refreshSeq,
  filters,
  filterSig,
  headerCollapsed = false,
  overlayOpen = false,
  tableContainerRef,
  onExportSnapshotChange,
  onChangeFilters,
  jumpHighlight,
  onOpenDetail,
  onNotify,
}: {
  status: DecoderStatus;
  refreshSeq: number;
  filters: FrameFilters;
  filterSig: string;
  headerCollapsed?: boolean;
  overlayOpen?: boolean;
  tableContainerRef?: RefObject<HTMLDivElement | null>;
  onExportSnapshotChange?: (snap: CsvExportSnapshot) => void;
  onChangeFilters: (next: FrameFilters | ((prev: FrameFilters) => FrameFilters)) => void;
  jumpHighlight: { frame: number; seq: number } | null;
  onOpenDetail: (frame: number, row?: DecoderFrameRow) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [searchInput, setSearchInput] = useState(filters.q);
  const [allRows, setAllRows] = useState<DecoderFrameRow[]>([]);
  const [loadedGen, setLoadedGen] = useState(0);
  const [loadedServerKey, setLoadedServerKey] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedFrame, setSelectedFrame] = useState<number | null>(null);
  const [matchCursor, setMatchCursor] = useState(0);
  const [matchModalOpen, setMatchModalOpen] = useState(false);
  const [rowMenu, setRowMenu] = useState<ContextMenuState | null>(null);
  const [openColFilter, setOpenColFilter] = useState<{ col: ColumnFilterKey; anchor: HTMLElement } | null>(null);

  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(540);

  const scrollRef = useRef<HTMLDivElement | null>(null);
  const setScrollNode = useCallback(
    (node: HTMLDivElement | null) => {
      scrollRef.current = node;
      if (tableContainerRef) {
        (tableContainerRef as { current: HTMLDivElement | null }).current = node;
      }
    },
    [tableContainerRef],
  );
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

  // 监听虚拟滚动视口高度（顶部收起/展开时自动重算）
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const update = () => setViewportH(Math.max(240, el.clientHeight));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [status.total_rows, headerCollapsed]);

  // 切包或重解码时重置预热去重集合与弹层
  useEffect(() => {
    preheatedRef.current.clear();
    setRowMenu(null);
    setOpenColFilter(null);
  }, [status.pcap_path, refreshSeq]);

  // 服务端一次性取回基础筛选下的全部行（all=1），所有表头多选筛选在前端 Set O(1) 实时生效
  const serverFilterKey = `${filters.hide_mr_paging}|${filters.direction}|${filters.attempt_id}`;

  const fetchAllFrames = useCallback(async (cur: FrameFilters, gen: number, sKey: string) => {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const reqId = ++reqIdRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await api.getDecoderFrames(
        toApiFrameFilters(cur, { includeQuery: false, includeSingleColumns: false }),
        ctrl.signal,
      );
      if (reqId !== reqIdRef.current) return;
      setAllRows(res.items);
      setLoadedGen(gen);
      setLoadedServerKey(sKey);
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
      setLoadedGen(0);
      setLoadedServerKey("");
      return;
    }
    void fetchAllFrames(filters, status.decode_gen, serverFilterKey);
    return () => abortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.total_rows, status.decode_gen, refreshSeq, serverFilterKey, fetchAllFrames]);

  // 预计算每行 7 列 token + 小写 haystack，避免虚拟滚动与筛选重复拆串
  const indexedRows = useMemo(() => allRows.map(indexFrameRow), [allRows]);
  const colSets = useMemo(() => buildColumnFilterSets(filters.columns), [filters.columns]);

  // 按全部列头多选 Set O(1) 过滤
  const { colFilteredRows, colFilteredIndexed } = useMemo(() => {
    const hasCol = COLUMN_FILTER_ORDER.some((k) => colSets[k] !== null);
    if (!hasCol) {
      return { colFilteredRows: allRows, colFilteredIndexed: indexedRows };
    }
    const rOut: DecoderFrameRow[] = [];
    const iOut: typeof indexedRows = [];
    for (let i = 0; i < allRows.length; i += 1) {
      if (indexedRowMatchesColumnSets(indexedRows[i], colSets)) {
        rOut.push(allRows[i]);
        iOut.push(indexedRows[i]);
      }
    }
    return { colFilteredRows: rOut, colFilteredIndexed: iOut };
  }, [allRows, indexedRows, colSets]);

  // 仅在某列筛浮层打开时按需聚合该列可选项与计数（遵循其他列联动口径）
  const activeColOptions: ColumnFilterOption[] = useMemo(() => {
    if (!openColFilter) return [];
    const col = openColFilter.col;
    const counts = new Map<string, number>();
    for (let i = 0; i < indexedRows.length; i += 1) {
      if (!indexedRowMatchesColumnSets(indexedRows[i], colSets, col)) continue;
      for (const val of indexedRows[i][col]) {
        counts.set(val, (counts.get(val) ?? 0) + 1);
      }
    }
    // 确保已选中的值即使在当前交叉条件下为 0 次也可见，便于随时取消勾选
    for (const sel of filters.columns[col]) {
      if (!counts.has(sel)) counts.set(sel, 0);
    }
    const opts: ColumnFilterOption[] = [];
    for (const [value, count] of counts.entries()) {
      opts.push({
        value,
        count,
        searchHint: col === "message" ? buildMessageSearchHint(value) : undefined,
      });
    }
    if (col === "time") {
      opts.sort((a, b) => a.value.localeCompare(b.value));
    } else {
      opts.sort((a, b) => b.count - a.count || a.value.localeCompare(b.value));
    }
    return opts;
  }, [openColFilter, indexedRows, colSets, filters.columns]);

  const kw = filters.q.trim().toLowerCase();

  // 搜索匹配行（默认定位模式保留上下文；开启「仅看匹配」时过滤展示）
  const { displayRows, matchIndices, matchRowIndexSet, matchedRows } = useMemo(() => {
    if (!kw) {
      return {
        displayRows: colFilteredRows,
        matchIndices: [] as number[],
        matchRowIndexSet: new Set<number>(),
        matchedRows: [] as DecoderFrameRow[],
      };
    }
    const rawMatchedIndices: number[] = [];
    const mRows: DecoderFrameRow[] = [];
    for (let i = 0; i < colFilteredRows.length; i += 1) {
      if (colFilteredIndexed[i].haystack.includes(kw)) {
        rawMatchedIndices.push(i);
        mRows.push(colFilteredRows[i]);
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
      displayRows: colFilteredRows,
      matchIndices: rawMatchedIndices,
      matchRowIndexSet: new Set(rawMatchedIndices),
      matchedRows: mRows,
    };
  }, [colFilteredRows, colFilteredIndexed, kw, filters.only_matches]);

  // 实时同步区间压缩导出快照：加载中、代次/基础筛选未就绪或搜索防抖期间一律标记 ready=false
  useEffect(() => {
    if (!onExportSnapshotChange) return;
    const isSynced =
      !loading &&
      !status.decoding &&
      status.total_rows > 0 &&
      loadedGen === status.decode_gen &&
      loadedServerKey === serverFilterKey &&
      searchInput === filters.q;
    if (!isSynced) {
      onExportSnapshotChange({
        ready: false,
        decodeGen: status.decode_gen,
        filterSig,
        rowRanges: [],
        count: 0,
      });
      return;
    }
    const ranges = compressRowIndices(displayRows.map((r) => r.row_index));
    onExportSnapshotChange({
      ready: true,
      decodeGen: status.decode_gen,
      filterSig,
      rowRanges: ranges,
      count: displayRows.length,
    });
  }, [
    onExportSnapshotChange,
    loading,
    status.decoding,
    status.total_rows,
    status.decode_gen,
    loadedGen,
    loadedServerKey,
    serverFilterKey,
    searchInput,
    filters.q,
    filterSig,
    displayRows,
  ]);

  const scrollToDisplayIndex = useCallback((idx: number) => {
    const el = scrollRef.current;
    if (!el || idx < 0) return;
    const usableH = Math.max(ROW_HEIGHT, el.clientHeight - HEADER_HEIGHT);
    const targetTop = Math.max(0, idx * ROW_HEIGHT - usableH / 2 + ROW_HEIGHT / 2);
    el.scrollTop = targetTop;
    setScrollTop(targetTop);
  }, []);

  // 单击或键盘选中某行时，静默异步预热该帧及前后各 3 帧
  const preheatNeighbors = useCallback((centerIdx: number, rows: DecoderFrameRow[]) => {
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
  }, []);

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

  // 跨视图跳帧高亮定位（若仍被前端列筛选隐藏则兜底清除冲突列）
  useEffect(() => {
    if (!jumpHighlight || jumpHighlight.seq === lastHandledJumpSeqRef.current) return;
    if (allRows.length === 0) return;
    const idx = displayRows.findIndex((r) => Number(r.frame) === jumpHighlight.frame);
    if (idx >= 0) {
      lastHandledJumpSeqRef.current = jumpHighlight.seq;
      selectRowAt(idx, true);
      return;
    }
    const rawRow = allRows.find((r) => Number(r.frame) === jumpHighlight.frame);
    if (!rawRow) return;
    const conflicts = findConflictingColumns(rawRow, filters.columns);
    if (conflicts.length > 0 || filters.only_matches) {
      onChangeFilters((prev) => {
        const nextCols = { ...prev.columns };
        for (const c of conflicts) nextCols[c] = [];
        return { ...prev, only_matches: false, columns: nextCols };
      });
    }
  }, [jumpHighlight, displayRows, allRows, filters.columns, filters.only_matches, onChangeFilters, selectRowAt]);

  const stepMatch = useCallback(
    (delta: number) => {
      if (matchIndices.length === 0) return;
      const nextCursor = (matchCursor + delta + matchIndices.length) % matchIndices.length;
      setMatchCursor(nextCursor);
      selectRowAt(matchIndices[nextCursor], true);
    },
    [matchIndices, matchCursor, selectRowAt],
  );

  const handleCopyRow = useCallback(
    async (row: DecoderFrameRow) => {
      const ok = await copyText(formatRowClipboard(row));
      onNotify(ok ? `已复制第 #${row.frame} 帧信息` : "复制失败", ok ? "success" : "error");
    },
    [onNotify],
  );

  // ↑/↓ 行浏览、Enter 开详情、Ctrl+C 复制选中行（任意浮层开启或输入框聚焦时阻断）
  useEffect(() => {
    if (displayRows.length === 0) return;
    const onKey = (e: KeyboardEvent) => {
      if (overlayOpen || matchModalOpen || hasOpenOverlay()) return;
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName;
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) return;

      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "c") {
        const sel = window.getSelection()?.toString() ?? "";
        if (sel.length > 0 || selectedFrame === null) return;
        const row = displayRows.find((r) => Number(r.frame) === selectedFrame);
        if (row) {
          e.preventDefault();
          void handleCopyRow(row);
        }
        return;
      }

      if (e.key === "Enter" && selectedFrame !== null) {
        const row = displayRows.find((r) => Number(r.frame) === selectedFrame);
        onOpenDetail(selectedFrame, row);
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
  }, [displayRows, selectedFrame, overlayOpen, matchModalOpen, selectRowAt, onOpenDetail, handleCopyRow]);

  const toggleColumnPopover = useCallback((col: ColumnFilterKey, anchor: HTMLElement) => {
    setOpenColFilter((prev) => (prev && prev.col === col ? null : { col, anchor }));
  }, []);

  const setColumnValues = useCallback(
    (col: ColumnFilterKey, values: string[]) => {
      setMatchCursor(0);
      onChangeFilters((prev) => ({
        ...prev,
        columns: { ...prev.columns, [col]: values },
      }));
    },
    [onChangeFilters],
  );

  const handleRowContextMenu = useCallback(
    (e: ReactMouseEvent<HTMLTableRowElement>, row: DecoderFrameRow, dispIdx: number) => {
      e.preventDefault();
      e.stopPropagation();
      selectRowAt(dispIdx, false);
      const fnum = Number(row.frame);
      const firstRnti = row.c_rnti.split(",")[0]?.trim() ?? "";
      const firstImsi = row.imsi.split(",")[0]?.trim() ?? "";
      const td = (e.target as HTMLElement | null)?.closest("td");
      const rawCell = td?.getAttribute("data-cell-value") ?? td?.textContent?.trim() ?? "";
      const cellText = rawCell && rawCell !== "—" ? rawCell : "";

      setRowMenu({
        x: e.clientX,
        y: e.clientY,
        items: [
          {
            id: "row-open-detail",
            label: "打开信令详情",
            icon: <FileSearch className="h-3.5 w-3.5 text-[#1D9BF0]" />,
            shortcut: "Enter",
            onSelect: () => onOpenDetail(fnum, row),
          },
          {
            id: "row-only-crnti",
            label: firstRnti ? `只看此 C-RNTI (${firstRnti})` : "只看此 C-RNTI",
            icon: <UserCheck className="h-3.5 w-3.5 text-[#00754F]" />,
            dividerBefore: true,
            disabled: !firstRnti,
            onSelect: () => firstRnti && setColumnValues("crnti", [firstRnti]),
          },
          {
            id: "row-only-imsi",
            label: firstImsi ? `只看此 IMSI (${firstImsi})` : "只看此 IMSI",
            icon: <Filter className="h-3.5 w-3.5 text-[#7856FF]" />,
            disabled: !firstImsi,
            onSelect: () => firstImsi && setColumnValues("imsi", [firstImsi]),
          },
          {
            id: "row-copy-line",
            label: "复制整行信息",
            icon: <Copy className="h-3.5 w-3.5" />,
            shortcut: "Ctrl+C",
            dividerBefore: true,
            onSelect: () => void handleCopyRow(row),
          },
          {
            id: "row-copy-cell",
            label: "复制该单元格内容",
            icon: <ClipboardCopy className="h-3.5 w-3.5" />,
            disabled: !cellText,
            onSelect: () => {
              if (!cellText) return;
              void copyText(cellText).then((ok) =>
                onNotify(ok ? "已复制单元格内容" : "复制失败", ok ? "success" : "error"),
              );
            },
          },
        ],
      });
    },
    [selectRowAt, onOpenDetail, setColumnValues, handleCopyRow, onNotify],
  );

  const activeFilters = hasActiveFrameFilters(filters);
  const clampedCursor = matchIndices.length > 0 ? Math.min(matchCursor, matchIndices.length - 1) : 0;
  const activeMatchRowIdx = matchIndices.length > 0 ? matchIndices[clampedCursor] : -1;

  // 虚拟滚动切片计算（行高固定 36px，上下各 12 行缓冲；筛选结果缩小时自动钳制滚动位置防空白）
  const totalCount = displayRows.length;
  const maxScrollTop = Math.max(0, totalCount * ROW_HEIGHT - Math.max(ROW_HEIGHT, viewportH - HEADER_HEIGHT));
  const clampedScrollTop = Math.min(scrollTop, maxScrollTop);

  useEffect(() => {
    if (scrollTop > maxScrollTop) {
      if (scrollRef.current) scrollRef.current.scrollTop = maxScrollTop;
      setScrollTop(maxScrollTop);
    }
  }, [scrollTop, maxScrollTop]);

  const startIdx = Math.max(0, Math.floor(clampedScrollTop / ROW_HEIGHT) - OVERSCAN);
  const endIdx = Math.min(totalCount, Math.ceil((clampedScrollTop + viewportH) / ROW_HEIGHT) + OVERSCAN);
  const visibleRows = displayRows.slice(startIdx, endIdx);
  const topPad = startIdx * ROW_HEIGHT;
  const bottomPad = Math.max(0, (totalCount - endIdx) * ROW_HEIGHT);

  const resetAllFilters = () => {
    setSearchInput("");
    setMatchCursor(0);
    setOpenColFilter(null);
    onChangeFilters((prev) => createDefaultFrameFilters(prev.page_size));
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
    <Card className={cn("space-y-2.5", headerCollapsed ? "p-3" : "p-4")}>
      {/* 第 1 行：搜索定位/仅看匹配 + 方向分段 + 隐藏纯 MR/Paging */}
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative flex-1 min-w-[210px]">
          <Search className="h-4 w-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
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
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F1419] cursor-pointer"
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

      {/* 第 2 行：已激活列筛选胶囊 + 清除全部筛选 + 计数提示 */}
      <div className="flex items-center gap-1.5 flex-wrap min-h-[26px]">
        {filters.attempt_id && (
          <button
            type="button"
            onClick={() => onChangeFilters((prev) => ({ ...prev, attempt_id: "" }))}
            className="inline-flex items-center gap-1 h-6 px-2.5 rounded-full bg-[rgba(29,155,240,0.12)] border border-[rgba(29,155,240,0.28)] text-[#1A8CD8] text-[12px] font-semibold cursor-pointer spring-press active:scale-95 tabular-nums"
          >
            仅看 Attempt {filters.attempt_id}
            <X className="h-3 w-3" />
          </button>
        )}

        {COLUMN_FILTER_ORDER.map((col) => {
          const vals = filters.columns[col];
          if (vals.length === 0) return null;
          const label = COLUMN_FILTER_LABELS[col];
          const text = vals.length === 1 ? `${label}: ${vals[0]}` : `${label}: ${vals.length} 项`;
          return (
            <button
              key={col}
              type="button"
              title={`${label}已选：${vals.join("、")}（点击清除本列）`}
              onClick={() => setColumnValues(col, [])}
              className="inline-flex items-center gap-1 h-6 max-w-[230px] px-2.5 rounded-full bg-[rgba(29,155,240,0.12)] border border-[rgba(29,155,240,0.28)] text-[#1A8CD8] text-[12px] font-semibold cursor-pointer spring-press active:scale-95 tabular-nums"
            >
              <span className="truncate">{text}</span>
              <X className="h-3 w-3 shrink-0" />
            </button>
          );
        })}

        {activeFilters && (
          <Button size="xs" variant="ghost" onClick={resetAllFilters} className="h-6 px-2.5 text-[12px]">
            <FilterX className="h-3.5 w-3.5" />
            清除全部筛选
          </Button>
        )}

        <span className="ml-auto text-[12px] text-[#536471] tabular-nums whitespace-nowrap">
          共 <strong className="text-[#0F1419]">{displayRows.length}</strong> / {status.total_rows} 帧 · 表头漏斗可多选筛选 · 右键行操作 · 双击看 PDML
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
          ref={setScrollNode}
          tabIndex={-1}
          onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
          className={cn(
            "overflow-y-auto overflow-x-auto focus:outline-none",
            headerCollapsed ? "h-[calc(100vh-175px)] min-h-[420px]" : "h-[calc(100vh-310px)] min-h-[360px]",
          )}
        >
          <table className="w-full border-collapse text-left text-[12.5px]">
            <thead className="sticky top-0 z-10 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
              <tr>
                <th className="py-2 pl-3 pr-1.5 w-[56px] whitespace-nowrap">帧号</th>
                <th className="py-2 px-1.5 w-[96px] whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <span>时间</span>
                    <ColumnFilterTrigger
                      label="时间"
                      selectedCount={filters.columns.time.length}
                      open={openColFilter?.col === "time"}
                      onToggle={(el) => toggleColumnPopover("time", el)}
                    />
                  </div>
                </th>
                <th className="py-2 px-1.5 w-[90px] whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <span>协议</span>
                    <ColumnFilterTrigger
                      label="协议"
                      selectedCount={filters.columns.protocol.length}
                      open={openColFilter?.col === "protocol"}
                      onToggle={(el) => toggleColumnPopover("protocol", el)}
                    />
                  </div>
                </th>
                <th className="py-2 px-2 min-w-[175px]">
                  <div className="inline-flex items-center gap-1">
                    <span>消息名</span>
                    <ColumnFilterTrigger
                      label="消息名"
                      selectedCount={filters.columns.message.length}
                      open={openColFilter?.col === "message"}
                      onToggle={(el) => toggleColumnPopover("message", el)}
                    />
                  </div>
                </th>
                <th className="py-2 px-1.5 w-[92px] whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <span>方向</span>
                    <ColumnFilterTrigger
                      label="方向"
                      selectedCount={filters.columns.direction.length}
                      open={openColFilter?.col === "direction"}
                      onToggle={(el) => toggleColumnPopover("direction", el)}
                    />
                  </div>
                </th>
                <th className="py-2 px-2 min-w-[168px] hidden xl:table-cell whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <span>源 → 目的</span>
                    <ColumnFilterTrigger
                      label="源 → 目的"
                      selectedCount={filters.columns.endpoint.length}
                      open={openColFilter?.col === "endpoint"}
                      onToggle={(el) => toggleColumnPopover("endpoint", el)}
                    />
                  </div>
                </th>
                <th className="py-2 px-1.5 w-[84px] whitespace-nowrap">
                  <div className="inline-flex items-center gap-1">
                    <span>C-RNTI</span>
                    <ColumnFilterTrigger
                      label="C-RNTI"
                      selectedCount={filters.columns.crnti.length}
                      open={openColFilter?.col === "crnti"}
                      onToggle={(el) => toggleColumnPopover("crnti", el)}
                    />
                  </div>
                </th>
                <th className="py-2 pl-1.5 pr-3 w-[138px] whitespace-nowrap hidden min-[900px]:table-cell">
                  <div className="inline-flex items-center gap-1">
                    <span>IMSI</span>
                    <ColumnFilterTrigger
                      label="IMSI"
                      selectedCount={filters.columns.imsi.length}
                      open={openColFilter?.col === "imsi"}
                      onToggle={(el) => toggleColumnPopover("imsi", el)}
                    />
                  </div>
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EFF3F4] bg-white">
              {displayRows.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-12 text-center text-[#536471]">
                    {loading ? "正在加载全部信令帧…" : "当前筛选条件下暂无匹配的信令帧"}
                  </td>
                </tr>
              ) : (
                <>
                  {topPad > 0 && (
                    <tr aria-hidden="true">
                      <td colSpan={8} style={{ height: topPad, padding: 0, border: 0 }} />
                    </tr>
                  )}
                  {visibleRows.map((row, offset) => {
                    const dispIdx = startIdx + offset;
                    const fnum = Number(row.frame);
                    const selected = selectedFrame === fnum;
                    const isActiveMatch = kw !== "" && dispIdx === activeMatchRowIdx;
                    const isMatch = kw !== "" && matchRowIndexSet.has(dispIdx);
                    const dirStyle = directionTone(row.direction);
                    const statusLabel = row.attempt_id
                      ? `${row.attempt_id}${row.analysis_text ? `·${row.analysis_text}` : ""}`
                      : row.analysis_text;
                    const endpointText = `${row.src} → ${row.dst}`;
                    return (
                      <tr
                        key={`${row.row_index}-${row.frame}`}
                        onClick={() => selectRowAt(dispIdx, false)}
                        onDoubleClick={() => {
                          selectRowAt(dispIdx, false);
                          onOpenDetail(fnum, row);
                        }}
                        onContextMenu={(e) => handleRowContextMenu(e, row, dispIdx)}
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
                        <td
                          data-cell-value={`#${row.frame}`}
                          className="py-1 pl-3 pr-1.5 font-mono-code font-semibold text-[#0F1419] tabular-nums whitespace-nowrap"
                        >
                          #{row.frame}
                        </td>
                        <td
                          data-cell-value={row.time}
                          className="py-1 px-1.5 font-mono-code text-[#536471] tabular-nums whitespace-nowrap"
                          title={row.time}
                        >
                          {compactTime(row.time)}
                        </td>
                        <td data-cell-value={row.protocol} className="py-1 px-1.5 whitespace-nowrap">
                          <Badge tone={protocolBadgeTone(row.protocol)} className="px-2 py-0 text-[11px] leading-[18px]">
                            {row.protocol || "—"}
                          </Badge>
                        </td>
                        <td
                          data-cell-value={row.message || row.info || ""}
                          className="py-1 px-2 text-[#0F1419] font-medium max-w-[340px]"
                          title={`${row.message} — ${row.info}`}
                        >
                          <div className="flex items-center gap-1.5 min-w-0">
                            <span className="truncate">{row.message || row.info || "—"}</span>
                            {statusLabel && (
                              <Badge tone={markerBadgeTone(row.analysis_marker)} className="px-1.5 py-0 text-[10.5px] leading-[17px] tabular-nums shrink-0">
                                {statusLabel}
                              </Badge>
                            )}
                          </div>
                        </td>
                        <td data-cell-value={row.direction} className="py-1 px-1.5 whitespace-nowrap">
                          <span className={cn("inline-flex px-1.5 py-0.5 rounded-full text-[11px] font-semibold", dirStyle.bg, dirStyle.text)}>
                            {row.direction || "—"}
                          </span>
                        </td>
                        <td
                          data-cell-value={endpointText}
                          className="py-1 px-2 font-mono-code text-[11.5px] text-[#536471] truncate max-w-[220px] hidden xl:table-cell"
                          title={endpointText}
                        >
                          {endpointText}
                        </td>
                        <td
                          data-cell-value={row.c_rnti}
                          className="py-1 px-1.5 font-mono-code text-[#0F1419] tabular-nums whitespace-nowrap"
                        >
                          {row.c_rnti || <span className="text-[#B8C4CC]">—</span>}
                        </td>
                        <td
                          data-cell-value={row.imsi}
                          className="py-1 pl-1.5 pr-3 font-mono-code text-[#536471] tabular-nums whitespace-nowrap truncate max-w-[144px] hidden min-[900px]:table-cell"
                          title={row.imsi}
                        >
                          {row.imsi || <span className="text-[#B8C4CC]">—</span>}
                        </td>
                      </tr>
                    );
                  })}
                  {bottomPad > 0 && (
                    <tr aria-hidden="true">
                      <td colSpan={8} style={{ height: bottomPad, padding: 0, border: 0 }} />
                    </tr>
                  )}
                </>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <ColumnFilterPopover
        open={openColFilter !== null}
        title={openColFilter ? COLUMN_FILTER_LABELS[openColFilter.col] : ""}
        placeholder={openColFilter?.col === "message" ? "搜索消息名或 MSG3 / MSG4 / MSG5…" : undefined}
        anchorEl={openColFilter?.anchor ?? null}
        options={activeColOptions}
        selected={openColFilter ? filters.columns[openColFilter.col] : []}
        onChange={(vals) => openColFilter && setColumnValues(openColFilter.col, vals)}
        onClose={() => setOpenColFilter(null)}
      />

      <ContextMenu menu={rowMenu} onClose={() => setRowMenu(null)} />

      <FrameMatchListModal
        open={matchModalOpen}
        query={filters.q}
        matches={matchedRows}
        onClose={() => setMatchModalOpen(false)}
        onJumpFrame={jumpToFrameNum}
        onOpenDetail={(fn) => onOpenDetail(fn, matchedRows.find((r) => Number(r.frame) === fn))}
        onNotify={onNotify}
      />
    </Card>
  );
}
