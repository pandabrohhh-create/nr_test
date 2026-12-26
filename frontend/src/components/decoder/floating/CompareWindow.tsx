import { type MutableRefObject, memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import {
  AlertCircle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  ChevronsDownUp,
  ChevronsUpDown,
  Columns2,
  Copy,
  Loader2,
  Maximize2,
  Minimize2,
  RotateCw,
  Ungroup,
  X,
} from "lucide-react";
import { ApiError } from "../../../api/client";
import type { DecoderFrameDetailResponse, DecoderTreeNode } from "../../../api/types";
import { Badge, Button, SPRING_OVERLAY, SPRING_SEGMENT, Switch, cn, copyText } from "../../ui/primitives";
import { CompareColumnHeader } from "./CompareColumnHeader";
import { alignTrees, filterVisibleAlignedRows } from "./diffAlign";
import { fetchFrameDetailCached, getCachedFrameDetail } from "./frameDetailStore";
import {
  type DropPoint,
  type FloatingWindowRecord,
  type FrameWindowMeta,
  MIN_COMPARE_COL_WIDTH,
  MIN_COMPARE_HEIGHT,
  MIN_COMPARE_WIDTH,
  type MagnetPreviewState,
  type ResizeDirection,
  type WindowRect,
} from "./types";
import { useWindowGeometry } from "./useWindowGeometry";

const DIFF_ROW_HEIGHT = 36;
const DIFF_OVERSCAN = 12;
const MAX_INDENT_DEPTH = 6;
const INDENT_STEP_PX = 12;

const RESIZE_HANDLES: { dir: ResizeDirection; className: string }[] = [
  { dir: "n", className: "top-0 left-3 right-3 h-1.5 cursor-ns-resize" },
  { dir: "s", className: "bottom-0 left-3 right-3 h-1.5 cursor-ns-resize" },
  { dir: "w", className: "left-0 top-3 bottom-3 w-1.5 cursor-ew-resize" },
  { dir: "e", className: "right-0 top-3 bottom-3 w-1.5 cursor-ew-resize" },
  { dir: "nw", className: "top-0 left-0 w-3 h-3 cursor-nwse-resize z-20" },
  { dir: "ne", className: "top-0 right-0 w-3 h-3 cursor-nesw-resize z-20" },
  { dir: "sw", className: "bottom-0 left-0 w-3 h-3 cursor-nesw-resize z-20" },
  { dir: "se", className: "bottom-0 right-0 w-3 h-3 cursor-nwse-resize z-20" },
];

function getDefaultPathColWidth(winWidth: number): number {
  return winWidth >= 1040 ? 290 : 260;
}

function computeEvenColWidths(innerW: number, pathColW: number, colCount: number): number[] {
  const avail = Math.max(0, innerW - pathColW);
  const each = Math.max(MIN_COMPARE_COL_WIDTH, Math.floor(avail / Math.max(1, colCount)));
  return Array.from({ length: colCount }, () => each);
}

/** 独立轻量路径栏：仅自身响应行悬停更新，绝不触发 CompareWindow 整窗重渲染 */
const ComparePathBar = memo(function ComparePathBar({
  fallbackPath,
  viewportW,
  hoverSinkRef,
  onCopy,
}: {
  fallbackPath: string | null;
  viewportW: number;
  hoverSinkRef: MutableRefObject<((path: string | null) => void) | null>;
  onCopy: (text: string, label: string) => void;
}) {
  const [hoverPath, setHoverPath] = useState<string | null>(null);

  useEffect(() => {
    hoverSinkRef.current = setHoverPath;
    return () => {
      if (hoverSinkRef.current === setHoverPath) hoverSinkRef.current = null;
    };
  }, [hoverSinkRef]);

  const activePath = hoverPath ?? fallbackPath;

  return (
    <div className="h-[28px] border-b border-[#E6EBEE] bg-[#F7F9F9] flex items-center">
      <div
        style={{ width: viewportW }}
        className="sticky left-0 px-3 flex items-center justify-between gap-2 min-w-0"
      >
        <div className="flex items-center gap-1.5 min-w-0 flex-1 text-[11.5px]">
          <span className="text-[#64748B] font-semibold shrink-0">当前 IE 路径：</span>
          {activePath ? (
            <span className="font-mono-code text-[#0F1419] truncate" title={activePath}>
              {activePath}
            </span>
          ) : (
            <span className="text-[#8B98A5] truncate">
              悬停或点击任意行查看完整归属路径 · 按 F7 / Shift+F7 快速跳转差异
            </span>
          )}
        </div>
        {activePath && (
          <button
            type="button"
            onClick={() => onCopy(activePath, "完整 IE 路径")}
            title="复制当前完整 IE 路径"
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] hover:text-[#1D9BF0] text-[11px] font-semibold text-[#536471] cursor-pointer shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
          >
            <Copy className="h-3 w-3" />
            复制路径
          </button>
        )}
      </div>
    </div>
  );
});

export function CompareWindow({
  win,
  isTop,
  magnet,
  onFocus,
  onClose,
  onToggleMaximize,
  onCommitRect,
  onMetaResolved,
  onSplitColumn,
  onSplitAll,
  onNotify,
}: {
  win: FloatingWindowRecord;
  isTop: boolean;
  magnet: MagnetPreviewState | null;
  onFocus: () => void;
  onClose: () => void;
  onToggleMaximize: () => void;
  onCommitRect: (rect: WindowRect) => void;
  onMetaResolved: (frame: number, meta: FrameWindowMeta) => void;
  onSplitColumn: (frame: number, dropPoint?: DropPoint) => void;
  onSplitAll: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const reducedMotion = useReducedMotion();
  const frameRef = useRef<HTMLDivElement | null>(null);
  const titlebarRef = useRef<HTMLDivElement | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const stickyTopRef = useRef<HTMLDivElement | null>(null);
  const onMetaResolvedRef = useRef(onMetaResolved);
  onMetaResolvedRef.current = onMetaResolved;
  const prevFlashRef = useRef(win.flashSeq);
  const pendingJumpKeyRef = useRef<string | null>(null);
  const hoverPathSinkRef = useRef<((path: string | null) => void) | null>(null);
  const didMountColsRef = useRef(false);

  const frameNumbersKey = win.frames.map((f) => f.frame).join(",");
  const colCount = win.frames.length;

  const [flashing, setFlashing] = useState(false);
  const [onlyDiff, setOnlyDiff] = useState(false);
  const [pathColWidth, setPathColWidth] = useState<number>(() => getDefaultPathColWidth(win.rect.w));
  const [detailsMap, setDetailsMap] = useState<Record<number, DecoderFrameDetailResponse>>(() => {
    const init: Record<number, DecoderFrameDetailResponse> = {};
    for (const f of win.frames) {
      const hit = getCachedFrameDetail(f.frame, false);
      if (hit) init[f.frame] = hit;
    }
    return init;
  });
  const [loadingFrames, setLoadingFrames] = useState<number[]>([]);
  const [showSkeleton, setShowSkeleton] = useState(false);
  const [errorsMap, setErrorsMap] = useState<Record<number, string>>({});

  // 先基于已缓存 detailsMap 同步对齐，使 openKeys 首帧直接就绪，避免空->满二次渲染
  const columnTrees: DecoderTreeNode[][] = useMemo(
    () => win.frames.map((f) => detailsMap[f.frame]?.tree ?? []),
    [win.frames, detailsMap],
  );
  const allLoaded = useMemo(
    () => win.frames.every((f) => Boolean(detailsMap[f.frame])),
    [win.frames, detailsMap],
  );
  const aligned = useMemo(() => alignTrees(columnTrees), [columnTrees]);
  const branchKeys = useMemo(
    () => aligned.rows.filter((r) => r.hasChildren).map((r) => r.rowKey),
    [aligned.rows],
  );
  const diffRowKeys = useMemo(
    () => aligned.rows.filter((r) => r.status !== "same").map((r) => r.rowKey),
    [aligned.rows],
  );
  const diffRowIndexMap = useMemo(
    () => new Map(diffRowKeys.map((k, idx) => [k, idx])),
    [diffRowKeys],
  );
  const rowByKey = useMemo(
    () => new Map(aligned.rows.map((r) => [r.rowKey, r])),
    [aligned.rows],
  );

  const readyKey = `${frameNumbersKey}|${win.frames.map((f) => (detailsMap[f.frame] ? 1 : 0)).join("")}`;
  const initAlignedKeyRef = useRef(aligned.rows.length > 0 ? readyKey : "");
  const [openKeys, setOpenKeys] = useState<Set<string>>(() => new Set(aligned.defaultOpenKeys));
  const [scrollTop, setScrollTop] = useState(0);
  const [viewportH, setViewportH] = useState(() => Math.max(120, win.rect.h - 140));
  const [viewportW, setViewportW] = useState(() => Math.max(MIN_COMPARE_WIDTH, win.rect.w - 4));
  const [colWidths, setColWidths] = useState<number[]>(() =>
    computeEvenColWidths(Math.max(MIN_COMPARE_WIDTH, win.rect.w - 4), getDefaultPathColWidth(win.rect.w), colCount),
  );
  const [selectedRowKey, setSelectedRowKey] = useState<string | null>(null);
  const [activeDiffKey, setActiveDiffKey] = useState<string | null>(null);
  const [diffCursor, setDiffCursor] = useState(-1);

  const { startDrag, startResize } = useWindowGeometry({
    winId: win.id,
    rect: win.rect,
    maximized: win.maximized,
    minWidth: MIN_COMPARE_WIDTH,
    minHeight: MIN_COMPARE_HEIGHT,
    frameRef,
    onFocus,
    onCommitRect,
  });

  // 合并成对比窗后自动聚焦标题栏
  useEffect(() => {
    const raf = window.requestAnimationFrame(() => {
      titlebarRef.current?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(raf);
  }, []);

  // 双击已在对比窗内的帧：600ms 蓝环闪烁提示
  useEffect(() => {
    if (win.flashSeq === prevFlashRef.current) return;
    prevFlashRef.current = win.flashSeq;
    setFlashing(true);
    titlebarRef.current?.focus({ preventScroll: true });
    const tid = window.setTimeout(() => setFlashing(false), 600);
    return () => window.clearTimeout(tid);
  }, [win.flashSeq]);

  const resetPathColWidth = useCallback(() => {
    setPathColWidth(getDefaultPathColWidth(win.rect.w));
  }, [win.rect.w]);

  const resetColWidths = useCallback(() => {
    const innerW = scrollRef.current?.clientWidth || Math.max(MIN_COMPARE_WIDTH, win.rect.w - 4);
    setColWidths(computeEvenColWidths(innerW, pathColWidth, colCount));
  }, [win.rect.w, pathColWidth, colCount]);

  useEffect(() => {
    if (!didMountColsRef.current) {
      didMountColsRef.current = true;
      return;
    }
    resetColWidths();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [colCount, win.maximized]);

  // 优先 0ms 从 frameDetailStore 复用，未命中帧并发拉取
  const loadMissingFrames = useCallback(async (framesToLoad: number[], signal?: AbortSignal) => {
    if (framesToLoad.length === 0) return;
    setLoadingFrames(framesToLoad);
    setShowSkeleton(false);
    const timer = window.setTimeout(() => setShowSkeleton(true), 150);

    try {
      await Promise.all(
        framesToLoad.map(async (fnum) => {
          try {
            const res = await fetchFrameDetailCached(fnum, false, signal);
            if (signal?.aborted) return;
            setDetailsMap((prev) => ({ ...prev, [fnum]: res }));
            setErrorsMap((prev) => {
              if (!(fnum in prev)) return prev;
              const next = { ...prev };
              delete next[fnum];
              return next;
            });
            if (res.row_meta) {
              onMetaResolvedRef.current(fnum, {
                protocol: res.row_meta.protocol,
                message: res.msg_types || res.row_meta.message,
                direction: res.row_meta.direction,
                c_rnti: res.row_meta.c_rnti,
                imsi: res.row_meta.imsi,
                time: res.row_meta.time,
              });
            }
          } catch (err) {
            if (err instanceof DOMException && err.name === "AbortError") return;
            const msg = err instanceof ApiError ? err.message : "加载帧详情失败";
            setErrorsMap((prev) => ({ ...prev, [fnum]: msg }));
          }
        }),
      );
    } finally {
      window.clearTimeout(timer);
      if (!signal?.aborted) {
        setLoadingFrames([]);
        setShowSkeleton(false);
      }
    }
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    const cached: Record<number, DecoderFrameDetailResponse> = {};
    const missing: number[] = [];
    for (const f of win.frames) {
      const hit = getCachedFrameDetail(f.frame, false);
      if (hit) cached[f.frame] = hit;
      else missing.push(f.frame);
    }
    if (Object.keys(cached).length > 0) {
      setDetailsMap((prev) => {
        let changed = false;
        for (const key of Object.keys(cached)) {
          if (!(Number(key) in prev)) {
            changed = true;
            break;
          }
        }
        return changed ? { ...prev, ...cached } : prev;
      });
    }
    if (missing.length > 0) {
      void loadMissingFrames(missing, ctrl.signal);
    }
    return () => ctrl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [frameNumbersKey, loadMissingFrames]);

  // 精确测量滚动容器可视宽高（扣除吸顶列头 + 28px 路径栏高度）
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const update = () => {
      const stickyH = stickyTopRef.current?.offsetHeight || 90;
      const nextH = Math.max(120, el.clientHeight - stickyH);
      const nextW = Math.max(320, el.clientWidth);
      setViewportH((prev) => (prev === nextH ? prev : nextH));
      setViewportW((prev) => (prev === nextW ? prev : nextW));
    };
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    if (stickyTopRef.current) ro.observe(stickyTopRef.current);
    return () => ro.disconnect();
  }, [win.rect.h, win.rect.w, win.maximized, colCount]);

  // 仅当列集合变化或延迟帧加载完毕时增量展开新差异祖先（首帧缓存命中已同步就绪，跳过）
  useEffect(() => {
    if (aligned.rows.length === 0 || initAlignedKeyRef.current === readyKey) return;
    const hadPrev = initAlignedKeyRef.current !== "";
    initAlignedKeyRef.current = readyKey;
    setOpenKeys((prev) => {
      if (!hadPrev || prev.size === 0) return new Set(aligned.defaultOpenKeys);
      const next = new Set(prev);
      for (const k of aligned.defaultOpenKeys) next.add(k);
      return next;
    });
  }, [aligned.rows.length, aligned.defaultOpenKeys, readyKey]);

  // 列集合变化导致差异行消失时 O(1) 重置跳转游标
  useEffect(() => {
    if (diffRowKeys.length === 0) {
      setDiffCursor(-1);
      setActiveDiffKey(null);
      return;
    }
    if (activeDiffKey && !diffRowIndexMap.has(activeDiffKey)) {
      setDiffCursor(-1);
      setActiveDiffKey(null);
    }
  }, [diffRowKeys.length, diffRowIndexMap, activeDiffKey]);

  const visibleRows = useMemo(
    () => filterVisibleAlignedRows(aligned.rows, openKeys, onlyDiff),
    [aligned.rows, openKeys, onlyDiff],
  );

  const scrollToVisibleIndex = useCallback(
    (visIdx: number) => {
      const el = scrollRef.current;
      if (!el || visIdx < 0) return;
      const stickyH = stickyTopRef.current?.offsetHeight || 90;
      const bodyH = Math.max(DIFF_ROW_HEIGHT, el.clientHeight - stickyH);
      const nextTop = Math.max(0, visIdx * DIFF_ROW_HEIGHT - bodyH / 2 + DIFF_ROW_HEIGHT / 2);
      if (typeof el.scrollTo === "function") {
        el.scrollTo({ top: nextTop, behavior: reducedMotion ? "auto" : "smooth" });
      } else {
        el.scrollTop = nextTop;
      }
      setScrollTop(nextTop);
    },
    [reducedMotion],
  );

  // 上一处 / 下一处差异跳转：自动展开全部祖先、置为聚焦行并居中滚动
  const stepDiff = useCallback(
    (delta: 1 | -1) => {
      if (diffRowKeys.length === 0) return;
      const nextIdx =
        diffCursor < 0
          ? delta > 0
            ? 0
            : diffRowKeys.length - 1
          : (diffCursor + delta + diffRowKeys.length) % diffRowKeys.length;
      const targetKey = diffRowKeys[nextIdx];
      const targetRow = rowByKey.get(targetKey);
      if (!targetRow) return;

      setDiffCursor(nextIdx);
      setActiveDiffKey(targetKey);
      setSelectedRowKey(targetKey);

      const allParentsOpen = targetRow.parentKeys.every((pk) => openKeys.has(pk));
      if (allParentsOpen) {
        pendingJumpKeyRef.current = null;
        const visIdx = visibleRows.findIndex((r) => r.rowKey === targetKey);
        if (visIdx >= 0) scrollToVisibleIndex(visIdx);
        return;
      }
      pendingJumpKeyRef.current = targetKey;
      setOpenKeys((prev) => {
        const next = new Set(prev);
        for (const pk of targetRow.parentKeys) next.add(pk);
        return next;
      });
    },
    [diffRowKeys, diffCursor, rowByKey, openKeys, visibleRows, scrollToVisibleIndex],
  );

  // 祖先展开提交后立即滚动定位到待跳转差异行
  useEffect(() => {
    const targetKey = pendingJumpKeyRef.current;
    if (!targetKey) return;
    const visIdx = visibleRows.findIndex((r) => r.rowKey === targetKey);
    if (visIdx < 0) return;
    pendingJumpKeyRef.current = null;
    scrollToVisibleIndex(visIdx);
  }, [visibleRows, scrollToVisibleIndex]);

  // 对比窗处于最上层时支持 F7（下一处差异）/ Shift+F7（上一处差异）
  useEffect(() => {
    if (!isTop || diffRowKeys.length === 0) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "F7") return;
      e.preventDefault();
      stepDiff(e.shiftKey ? -1 : 1);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isTop, diffRowKeys.length, stepDiff]);

  // 虚拟滚动切片与收缩钳制（切换只看差异或折叠时防空白）
  const totalCount = visibleRows.length;
  const maxScrollTop = Math.max(0, totalCount * DIFF_ROW_HEIGHT - viewportH);
  const clampedScrollTop = Math.min(scrollTop, maxScrollTop);

  useEffect(() => {
    if (scrollTop > maxScrollTop) {
      if (scrollRef.current) scrollRef.current.scrollTop = maxScrollTop;
      setScrollTop(maxScrollTop);
    }
  }, [scrollTop, maxScrollTop]);

  const startIdx = Math.max(0, Math.floor(clampedScrollTop / DIFF_ROW_HEIGHT) - DIFF_OVERSCAN);
  const endIdx = Math.min(totalCount, Math.ceil((clampedScrollTop + viewportH) / DIFF_ROW_HEIGHT) + DIFF_OVERSCAN);
  const slicedRows = visibleRows.slice(startIdx, endIdx);
  const topPad = startIdx * DIFF_ROW_HEIGHT;
  const bottomPad = Math.max(0, (totalCount - endIdx) * DIFF_ROW_HEIGHT);

  const toggleRowOpen = (rowKey: string) => {
    setOpenKeys((prev) => {
      const next = new Set(prev);
      if (next.has(rowKey)) next.delete(rowKey);
      else next.add(rowKey);
      return next;
    });
  };

  // 智能融合按钮：openKeys.size > 0 显示「全部折叠」，否则显示「全部展开」
  const hasAnyOpen = openKeys.size > 0;
  const toggleExpandCollapseAll = () => {
    if (hasAnyOpen) {
      setOpenKeys(new Set());
      if (scrollRef.current) {
        scrollRef.current.scrollTop = 0;
        setScrollTop(0);
      }
    } else {
      setOpenKeys(new Set(branchKeys));
    }
  };

  const handleCopy = useCallback(
    (text: string, label: string) => {
      void copyText(text).then((ok) => {
        onNotify(ok ? `已复制${label}` : "复制失败", ok ? "success" : "error");
      });
    },
    [onNotify],
  );

  const isMagnetTarget = magnet?.targetId === win.id;
  const isRejectTarget = isMagnetTarget && Boolean(magnet?.rejectFull);
  const isMergeTarget = isMagnetTarget && !isRejectTarget;
  const targetTilt = isMagnetTarget && !reducedMotion ? (magnet?.tiltDeg ?? 0) : 0;

  const failedFrameList = Object.entries(errorsMap).map(([f, msg]) => ({ frame: Number(f), msg }));
  const effectiveColWidths =
    colWidths.length === colCount
      ? colWidths
      : computeEvenColWidths(Math.max(MIN_COMPARE_WIDTH, win.rect.w - 4), pathColWidth, colCount);
  const totalRowWidth = pathColWidth + effectiveColWidths.reduce((s, w) => s + w, 0);

  // 选中行或差异跳转聚焦行的完整路径（行悬停由独立子组件轻量更新，不触发整窗重渲染）
  const fallbackPathKey = selectedRowKey ?? activeDiffKey;
  const fallbackPath = fallbackPathKey ? rowByKey.get(fallbackPathKey)?.fullPath ?? null : null;

  return (
    <div
      ref={frameRef}
      role="dialog"
      aria-modal="false"
      aria-label={`信令 IE 差异对比窗口（${win.frames.map((f) => `#${f.frame}`).join(" vs ")}）`}
      onPointerDown={onFocus}
      style={{
        position: "fixed",
        left: 0,
        top: 0,
        width: win.rect.w,
        height: win.rect.h,
        transform: `translate3d(${win.rect.x}px, ${win.rect.y}px, 0)`,
        zIndex: win.zIndex,
      }}
      className="select-none pointer-events-auto"
    >
      {!win.maximized &&
        RESIZE_HANDLES.map(({ dir, className }) => (
          <div
            key={dir}
            onPointerDown={(e) => startResize(dir, e)}
            aria-hidden="true"
            className={cn("absolute z-10", className)}
          />
        ))}

      <motion.div
        initial={reducedMotion ? { opacity: 1, scale: 1 } : { opacity: 0, scale: 0.96 }}
        animate={{ opacity: 1, scale: 1, rotate: targetTilt }}
        exit={reducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.96 }}
        transition={reducedMotion ? { duration: 0 } : isMagnetTarget ? SPRING_SEGMENT : SPRING_OVERLAY}
        className={cn(
          "relative w-full h-full rounded-[22px] bg-white border flex flex-col overflow-hidden transition-[box-shadow,border-color] duration-[220ms] select-text",
          isRejectTarget
            ? "border-[#F91880] ring-4 ring-[#F91880]/30 shadow-[0_20px_52px_rgba(249,24,128,0.20)]"
            : isMergeTarget
              ? "border-[#1D9BF0] ring-4 ring-[#1D9BF0]/35 shadow-[0_22px_56px_rgba(29,155,240,0.26)]"
              : flashing
                ? "border-[#1D9BF0] ring-4 ring-[#1D9BF0]/45 shadow-[0_20px_54px_rgba(29,155,240,0.28)]"
                : isTop
                  ? "border-[#D4DEE5] shadow-[0_20px_52px_rgba(15,20,25,0.18)]"
                  : "border-[#E6EBEE] shadow-[0_12px_32px_rgba(15,20,25,0.11)]",
        )}
      >
        {/* 顶部标题工具行：差异徽章 + 只看差异 + 上/下一处差异跳转 + 智能展开/折叠 + 全部拆分 */}
        <div
          ref={titlebarRef}
          tabIndex={-1}
          onPointerDown={(e) => {
            if ((e.target as HTMLElement).closest("button, [role='switch'], input")) return;
            startDrag(e);
          }}
          onDoubleClick={(e) => {
            if ((e.target as HTMLElement).closest("button, [role='switch'], input")) return;
            onToggleMaximize();
          }}
          className={cn(
            "px-4 py-2.5 border-b border-[#EFF3F4] bg-[#F7F9F9] flex items-center justify-between gap-2 flex-wrap shrink-0 min-w-0 select-none focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[#1D9BF0]/35",
            win.maximized ? "cursor-default" : "cursor-grab active:cursor-grabbing",
          )}
        >
          <div className="flex items-center gap-2 min-w-0">
            <span className="h-7 w-7 rounded-[10px] bg-[rgba(29,155,240,0.12)] text-[#1D9BF0] inline-flex items-center justify-center shrink-0">
              <Columns2 className="h-4 w-4" />
            </span>
            <span className="text-[14px] font-extrabold text-[#0F1419] whitespace-nowrap">
              信令 IE 差异对比
            </span>
            <Badge tone="neutral" className="tabular-nums py-0 text-[11px]">
              {colCount} / 4 列
            </Badge>
            {allLoaded && (
              aligned.totalDiffCount > 0 ? (
                <Badge tone={aligned.missingCount > 0 ? "rose" : "amber"} className="tabular-nums">
                  {aligned.totalDiffCount} 处差异
                  {aligned.missingCount > 0 ? ` · 缺失 ${aligned.missingCount}` : ""}
                </Badge>
              ) : (
                <Badge tone="green" className="tabular-nums">
                  <CheckCircle2 className="h-3 w-3" />
                  完全一致
                </Badge>
              )
            )}
          </div>

          <div
            className="flex items-center gap-1.5 flex-wrap shrink-0"
            onPointerDown={(e) => e.stopPropagation()}
          >
            <Switch checked={onlyDiff} onChange={setOnlyDiff} label="只看差异" />

            {/* 紧凑差异跳转胶囊组（支持 F7 / Shift+F7） */}
            <div
              role="group"
              aria-label="差异项快速跳转"
              className="inline-flex items-center gap-0.5 h-7 px-1 rounded-full bg-white border border-[#E6EBEE]"
            >
              <button
                type="button"
                disabled={diffRowKeys.length === 0}
                onClick={() => stepDiff(-1)}
                title="上一处差异 (Shift+F7)"
                aria-label="跳转到上一处差异"
                className="inline-flex items-center gap-0.5 h-5 px-2 rounded-full text-[11.5px] font-semibold text-[#0F1419] hover:bg-[#F0F3F4] disabled:text-[#B8C4CC] disabled:hover:bg-transparent disabled:cursor-not-allowed cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
              >
                <ChevronUp className="h-3 w-3" />
                <span>上一处</span>
              </button>
              <span className="px-1 text-[11.5px] font-semibold text-[#536471] tabular-nums whitespace-nowrap">
                {diffRowKeys.length === 0
                  ? "0 / 0"
                  : diffCursor >= 0
                    ? `第 ${diffCursor + 1} / ${diffRowKeys.length} 处`
                    : `共 ${diffRowKeys.length} 处`}
              </span>
              <button
                type="button"
                disabled={diffRowKeys.length === 0}
                onClick={() => stepDiff(1)}
                title="下一处差异 (F7)"
                aria-label="跳转到下一处差异"
                className="inline-flex items-center gap-0.5 h-5 px-2 rounded-full text-[11.5px] font-semibold text-[#0F1419] hover:bg-[#F0F3F4] disabled:text-[#B8C4CC] disabled:hover:bg-transparent disabled:cursor-not-allowed cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
              >
                <span>下一处</span>
                <ChevronDown className="h-3 w-3" />
              </button>
            </div>

            <div className="h-4 w-px bg-[#E6EBEE] hidden sm:block" />

            {/* 融合单切换键：有展开节点时显示「全部折叠」，否则显示「全部展开」 */}
            <Button
              size="xs"
              variant="secondary"
              onClick={toggleExpandCollapseAll}
              disabled={branchKeys.length === 0}
              title={hasAnyOpen ? "折叠全部协议树层级" : "展开全部协议树层级"}
            >
              {hasAnyOpen ? (
                <>
                  <ChevronsDownUp className="h-3.5 w-3.5" />
                  全部折叠
                </>
              ) : (
                <>
                  <ChevronsUpDown className="h-3.5 w-3.5" />
                  全部展开
                </>
              )}
            </Button>

            <Button
              size="xs"
              variant="secondary"
              onClick={onSplitAll}
              title="将所有对比列拆分为独立 3:2 浮窗"
            >
              <Ungroup className="h-3.5 w-3.5 text-[#1D9BF0]" />
              全部拆分
            </Button>

            <button
              type="button"
              aria-label={win.maximized ? "还原对比窗" : "最大化对比窗"}
              title={win.maximized ? "还原尺寸" : "最大化（或双击标题栏）"}
              onClick={onToggleMaximize}
              className="p-1.5 rounded-full text-[#536471] hover:bg-[#E6EBEE] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
            >
              {win.maximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
            <button
              type="button"
              aria-label="关闭对比窗"
              title="关闭窗口 (Esc)"
              onClick={onClose}
              className="p-1.5 rounded-full text-[#536471] hover:bg-[rgba(249,24,128,0.12)] hover:text-[#C4006B] cursor-pointer spring-press active:scale-90 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* 加载失败重试提示 */}
        {failedFrameList.length > 0 && (
          <div className="px-4 py-2 bg-[rgba(249,24,128,0.08)] border-b border-[rgba(249,24,128,0.22)] flex items-center justify-between gap-2 flex-wrap text-[12.5px] text-[#C4006B] shrink-0">
            <span className="inline-flex items-center gap-1.5">
              <AlertCircle className="h-4 w-4 shrink-0" />
              {failedFrameList.map((f) => `#${f.frame}: ${f.msg}`).join("；")}
            </span>
            <Button
              size="xs"
              variant="secondary"
              onClick={() => void loadMissingFrames(failedFrameList.map((f) => f.frame))}
            >
              <RotateCw className="h-3.5 w-3.5" />
              重试失败列
            </Button>
          </div>
        )}

        {/* 共享横纵滚动区：顶部吸顶 [列头 + 28px 当前 IE 路径栏]，左侧字段路径列 sticky left-0 */}
        <div
          ref={scrollRef}
          onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
          onMouseLeave={() => hoverPathSinkRef.current?.(null)}
          className="flex-1 min-h-0 overflow-auto bg-white"
        >
          <div ref={stickyTopRef} style={{ width: totalRowWidth, minWidth: "100%" }} className="sticky top-0 z-20 bg-white">
            <CompareColumnHeader
              winFrameRef={frameRef}
              frames={win.frames}
              detailsMap={detailsMap}
              colWidths={effectiveColWidths}
              pathColWidth={pathColWidth}
              visibleRowCount={visibleRows.length}
              reducedMotion={Boolean(reducedMotion)}
              onSplitColumn={onSplitColumn}
              onChangeColWidths={setColWidths}
              onResetColWidths={resetColWidths}
              onChangePathColWidth={setPathColWidth}
              onResetPathColWidth={resetPathColWidth}
              onCopy={handleCopy}
            />

            <ComparePathBar
              fallbackPath={fallbackPath}
              viewportW={viewportW}
              hoverSinkRef={hoverPathSinkRef}
              onCopy={handleCopy}
            />
          </div>

          {loadingFrames.length > 0 && showSkeleton && !allLoaded ? (
            <div className="p-4 space-y-2.5">
              <div className="flex items-center gap-2 text-[12.5px] text-[#536471] pb-1">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#1D9BF0]" />
                正在加载对比帧 {loadingFrames.map((f) => `#${f}`).join("、")} 的 PDML 协议树…
              </div>
              {[76, 62, 85, 58, 70, 82].map((w, idx) => (
                <div
                  key={idx}
                  style={{ width: `${w}%` }}
                  className="h-4 rounded-full bg-[#EFF3F4] animate-pulse motion-reduce:animate-none"
                />
              ))}
            </div>
          ) : onlyDiff && aligned.totalDiffCount === 0 && allLoaded ? (
            <div className="h-44 flex flex-col items-center justify-center gap-2.5 text-center px-6">
              <CheckCircle2 className="h-6 w-6 text-[#00BA7C]" />
              <div className="text-[14px] font-bold text-[#0F1419]">所有对齐字段取值完全一致，暂无差异项</div>
              <Button size="xs" variant="secondary" onClick={() => setOnlyDiff(false)}>
                显示全部字段 ({aligned.rows.length})
              </Button>
            </div>
          ) : visibleRows.length === 0 ? (
            <div className="h-40 flex items-center justify-center text-[13px] text-[#536471]">
              {loadingFrames.length > 0 ? "正在对齐协议树…" : "暂无可展示的 IE 字段"}
            </div>
          ) : (
            <div style={{ width: totalRowWidth }} className="divide-y divide-[#EFF3F4] text-[12px] font-mono-code">
              {topPad > 0 && <div style={{ height: topPad }} aria-hidden="true" />}
              {slicedRows.map((row) => {
                const isOpen = openKeys.has(row.rowKey);
                const isDiff = row.status === "diff";
                const isMissing = row.status === "missing";
                const isSame = row.status === "same";
                const isActiveFocus = activeDiffKey === row.rowKey;
                const isSelected = selectedRowKey === row.rowKey;

                // 缩进封顶：最大 6 * 12 + 10 = 82px，彻底杜绝深层 NR-RRC 顶飞字段名
                const indentPx = Math.min(row.depth, MAX_INDENT_DEPTH) * INDENT_STEP_PX + 10;

                // 以首个存在列作为差异比对基准，高亮与基准取值不同的列
                const baseIdx = isDiff ? row.cells.findIndex((c) => c.present) : -1;
                const baseVal = baseIdx >= 0 ? row.cells[baseIdx].value.trim() : "";

                const leftStripeClass = isActiveFocus
                  ? "bg-[#1D9BF0]"
                  : isMissing
                    ? "bg-[#F91880]"
                    : isDiff
                      ? "bg-[#F5A623]"
                      : "bg-transparent";

                const stickyLeftBg = isActiveFocus
                  ? "bg-[#EBF6FE]"
                  : isDiff
                    ? "bg-[#FEF5E4]"
                    : isSelected
                      ? "bg-[#F4F9FD]"
                      : "bg-white";

                return (
                  <div
                    key={row.rowKey}
                    data-diff-row={row.rowKey}
                    onMouseEnter={() => hoverPathSinkRef.current?.(row.fullPath)}
                    onClick={() => {
                      setSelectedRowKey(row.rowKey);
                      if (row.status !== "same") {
                        const dIdx = diffRowIndexMap.get(row.rowKey);
                        if (dIdx !== undefined) {
                          setDiffCursor(dIdx);
                          setActiveDiffKey(row.rowKey);
                        }
                      }
                    }}
                    style={{ height: DIFF_ROW_HEIGHT, width: totalRowWidth }}
                    className={cn(
                      "flex items-stretch transition-colors duration-[160ms]",
                      isActiveFocus
                        ? "bg-[rgba(29,155,240,0.11)] ring-1 ring-inset ring-[#1D9BF0]/45"
                        : isDiff
                          ? "bg-[rgba(245,166,35,0.13)]"
                          : isSelected
                            ? "bg-[rgba(29,155,240,0.06)]"
                            : "bg-white hover:bg-[#F7F9F9]/75",
                    )}
                  >
                    {/* 左侧粘性字段路径列（3px 语义强调条 + 封顶缩进 + depth > 6 层级徽标） */}
                    <div
                      onClick={(e) => {
                        if (row.hasChildren) {
                          e.stopPropagation();
                          setSelectedRowKey(row.rowKey);
                          toggleRowOpen(row.rowKey);
                        }
                      }}
                      style={{ width: pathColWidth, paddingLeft: `${indentPx}px` }}
                      title={row.fullPath}
                      className={cn(
                        "sticky left-0 z-10 shrink-0 pr-2 border-r border-[#E6EBEE] flex items-center gap-1 min-w-0",
                        stickyLeftBg,
                        row.hasChildren && "cursor-pointer",
                      )}
                    >
                      <span aria-hidden="true" className={cn("absolute left-0 top-0 bottom-0 w-[3px]", leftStripeClass)} />
                      <span
                        className={cn(
                          "h-4 w-4 shrink-0 inline-flex items-center justify-center rounded text-[#536471]",
                          row.hasChildren ? "hover:bg-[#E6EBEE]" : "opacity-0",
                        )}
                      >
                        {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                      </span>
                      {row.depth > MAX_INDENT_DEPTH && (
                        <span
                          title={`嵌套层级：第 ${row.depth} 层`}
                          className="px-1 py-0 rounded bg-[#EFF3F4] text-[#64748B] text-[10px] leading-[15px] font-mono-code font-semibold tabular-nums shrink-0"
                        >
                          L{row.depth}
                        </span>
                      )}
                      <span
                        className={cn(
                          "truncate",
                          row.depth === 0
                            ? "font-bold text-[#0F1419]"
                            : isSame
                              ? "text-[#64748B]"
                              : "font-semibold text-[#0F1419]",
                        )}
                      >
                        {row.fieldKey}
                      </span>
                    </div>

                    {/* 右侧各对比列值格（与基准列不同时额外柔和琥珀描边高亮） */}
                    {row.cells.map((cell, cIdx) => {
                      const colW = effectiveColWidths[cIdx] ?? MIN_COMPARE_COL_WIDTH;
                      if (!cell.present) {
                        return (
                          <div
                            key={cIdx}
                            style={{ width: colW }}
                            className="shrink-0 px-2.5 border-r border-[#EFF3F4] flex items-center justify-center bg-[repeating-linear-gradient(-45deg,rgba(249,24,128,0.05),rgba(249,24,128,0.05)_6px,rgba(249,24,128,0.12)_6px,rgba(249,24,128,0.12)_12px)]"
                          >
                            <span className="px-2 py-0 rounded-full bg-[rgba(249,24,128,0.12)] border border-[rgba(249,24,128,0.24)] text-[10.5px] font-sans font-semibold text-[#C4006B] leading-[18px]">
                              无此 IE
                            </span>
                          </div>
                        );
                      }

                      const displayVal = cell.value || (row.hasChildren ? "—" : cell.label);
                      const copyTarget = cell.value || cell.label;
                      const divergesFromBase = isDiff && cIdx !== baseIdx && cell.value.trim() !== baseVal;

                      return (
                        <div
                          key={cIdx}
                          style={{ width: colW }}
                          className={cn(
                            "group/cell relative shrink-0 px-2.5 border-r border-[#EFF3F4] flex items-center min-w-0",
                            divergesFromBase && "bg-[rgba(245,166,35,0.22)] ring-1 ring-inset ring-[#F5A623]/40",
                          )}
                          title={cell.label}
                        >
                          <div
                            className={cn(
                              "flex-1 min-w-0 overflow-x-auto whitespace-nowrap py-1 pr-6 tabular-nums",
                              isDiff
                                ? "font-bold text-[#0F1419]"
                                : isSame
                                  ? "text-[#64748B]"
                                  : "font-medium text-[#0F1419]",
                            )}
                          >
                            {displayVal}
                          </div>
                          {copyTarget && (
                            <button
                              type="button"
                              aria-label="复制该字段值"
                              title={`复制：${copyTarget}`}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleCopy(copyTarget, ` ${row.fieldKey}`);
                              }}
                              className="opacity-0 group-hover/cell:opacity-100 focus-visible:opacity-100 transition-opacity duration-[160ms] absolute right-1.5 top-1/2 -translate-y-1/2 p-1 rounded-full bg-white/95 border border-[#E6EBEE] text-[#536471] hover:text-[#1D9BF0] hover:border-[#1D9BF0] cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
                            >
                              <Copy className="h-3 w-3" />
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                );
              })}
              {bottomPad > 0 && <div style={{ height: bottomPad }} aria-hidden="true" />}
            </div>
          )}
        </div>

        {/* 2~3 列可并入 / 满 4 列拒收态右侧虚线幽灵列（纯合成层） */}
        {isMagnetTarget && (
          <div
            className={cn(
              "pointer-events-none absolute top-14 right-3 bottom-3 w-[168px] rounded-[16px] border-2 border-dashed flex flex-col items-center justify-center gap-1.5 px-3 text-center z-30 transition-opacity duration-[160ms]",
              isRejectTarget
                ? "border-[#F91880] bg-[rgba(249,24,128,0.12)]"
                : "border-[#1D9BF0] bg-[rgba(29,155,240,0.12)]",
            )}
          >
            {isRejectTarget ? (
              <>
                <AlertCircle className="h-5 w-5 text-[#F91880]" />
                <span className="text-[12.5px] font-extrabold text-[#C4006B]">最多对比 4 条</span>
              </>
            ) : (
              <>
                <Columns2 className="h-5 w-5 text-[#1D9BF0]" />
                <span className="text-[12.5px] font-extrabold text-[#1A8CD8]">
                  松手并入第 {colCount + 1} 列
                </span>
              </>
            )}
          </div>
        )}
      </motion.div>
    </div>
  );
}
