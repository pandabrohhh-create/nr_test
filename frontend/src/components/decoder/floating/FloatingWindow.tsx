import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { motion, useReducedMotion } from "motion/react";
import {
  AlertCircle,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Columns2,
  Copy,
  CornerDownRight,
  FileCode2,
  List,
  Loader2,
  Maximize2,
  Minimize2,
  RotateCw,
  Search,
  TreePine,
  X,
} from "lucide-react";
import { ApiError } from "../../../api/client";
import type { DecoderFrameDetailResponse, DecoderTreeNode } from "../../../api/types";
import { ContextMenu, type ContextMenuState } from "../../ui/ContextMenu";
import { Badge, Button, SPRING_OVERLAY, SPRING_SEGMENT, SegmentedControl, cn, copyText } from "../../ui/primitives";
import { TreeMatchListModal, type TreeMatchRow } from "../MatchListModal";
import { directionTone } from "../decoderUtils";
import { fetchFrameDetailCached, getCachedFrameDetail } from "./frameDetailStore";
import type {
  FloatingDragCallbacks,
  FloatingWindowRecord,
  FrameWindowMeta,
  MagnetPreviewState,
  ResizeDirection,
  WindowRect,
} from "./types";
import { useWindowGeometry } from "./useWindowGeometry";

const TREE_ROW_HEIGHT = 28;
const TREE_OVERSCAN = 15;

interface FlatTreeItem {
  node: DecoderTreeNode;
  depth: number;
  path: string;
  parentIds: string[];
}

function flattenTree(nodes: DecoderTreeNode[]): FlatTreeItem[] {
  const out: FlatTreeItem[] = [];
  const walk = (list: DecoderTreeNode[], depth: number, pathParts: string[], parents: string[]) => {
    for (const n of list) {
      const nextParts = [...pathParts, n.label];
      out.push({ node: n, depth, path: nextParts.join(" → "), parentIds: parents });
      if (n.children.length > 0) {
        walk(n.children, depth + 1, nextParts, [...parents, n.id]);
      }
    }
  };
  walk(nodes, 0, [], []);
  return out;
}

function collectInitialOpen(nodes: DecoderTreeNode[]): Set<string> {
  const open = new Set<string>();
  const walk = (list: DecoderTreeNode[], depth: number) => {
    for (const n of list) {
      if (n.children.length > 0 && (n.open || depth < 1)) {
        open.add(n.id);
      }
      if (n.children.length > 0) walk(n.children, depth + 1);
    }
  };
  walk(nodes, 0);
  return open;
}

function collectSubtreeBranchIds(node: DecoderTreeNode): string[] {
  const ids: string[] = [];
  const walk = (n: DecoderTreeNode) => {
    if (n.children.length > 0) {
      ids.push(n.id);
      n.children.forEach(walk);
    }
  };
  walk(node);
  return ids;
}

function formatSubtreeText(node: DecoderTreeNode, indent = 0): string {
  const lines: string[] = [`${"  ".repeat(indent)}${node.label}`];
  for (const ch of node.children) {
    lines.push(formatSubtreeText(ch, indent + 1));
  }
  return lines.join("\n");
}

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

export function FloatingWindow({
  win,
  isTop,
  magnet = null,
  onFocus,
  onClose,
  onToggleMaximize,
  onCommitRect,
  onMetaResolved,
  onDragMove,
  onDragEnd,
  onNotify,
}: {
  win: FloatingWindowRecord;
  isTop: boolean;
  magnet?: MagnetPreviewState | null;
  onFocus: () => void;
  onClose: () => void;
  onToggleMaximize: () => void;
  onCommitRect: (rect: WindowRect) => void;
  onMetaResolved: (frame: number, meta: FrameWindowMeta) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
} & FloatingDragCallbacks) {
  const primary = win.frames[0];
  const frame = primary.frame;
  const reducedMotion = useReducedMotion();

  const frameRef = useRef<HTMLDivElement | null>(null);
  const titlebarRef = useRef<HTMLDivElement | null>(null);
  const treeScrollRef = useRef<HTMLDivElement | null>(null);
  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const skeletonTimerRef = useRef<number | null>(null);
  const pendingScrollNodeIdRef = useRef<string | null>(null);
  const prevFlashRef = useRef(win.flashSeq);
  const prevRejectRef = useRef(win.rejectSeq);
  const onMetaResolvedRef = useRef(onMetaResolved);
  onMetaResolvedRef.current = onMetaResolved;

  const initialCached = useMemo(() => getCachedFrameDetail(frame, false), [frame]);

  const [flashing, setFlashing] = useState(false);
  const [rejectShaking, setRejectShaking] = useState(false);
  const [tab, setTab] = useState<"tree" | "raw">("tree");
  const [detail, setDetail] = useState<DecoderFrameDetailResponse | null>(initialCached);
  const [loading, setLoading] = useState(false);
  const [showSkeleton, setShowSkeleton] = useState(false);
  const [rawLoading, setRawLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openIds, setOpenIds] = useState<Set<string>>(() =>
    initialCached ? collectInitialOpen(initialCached.tree) : new Set(),
  );
  const [query, setQuery] = useState("");
  const [matchCursor, setMatchCursor] = useState(0);
  const [matchModalOpen, setMatchModalOpen] = useState(false);
  const [nodeMenu, setNodeMenu] = useState<ContextMenuState | null>(null);
  const [treeScrollTop, setTreeScrollTop] = useState(0);
  const [treeViewportH, setTreeViewportH] = useState(320);

  const { startDrag, startResize } = useWindowGeometry({
    winId: win.id,
    rect: win.rect,
    maximized: win.maximized,
    frameRef,
    onFocus,
    onCommitRect,
    onDragMove,
    onDragEnd,
  });

  // 初始开窗自动将焦点移至浮窗标题栏
  useEffect(() => {
    const raf = window.requestAnimationFrame(() => {
      titlebarRef.current?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(raf);
  }, []);

  // 同帧重复双击触发 600ms 品牌蓝外环高亮闪烁并聚焦标题栏
  useEffect(() => {
    if (win.flashSeq === prevFlashRef.current) return;
    prevFlashRef.current = win.flashSeq;
    setFlashing(true);
    titlebarRef.current?.focus({ preventScroll: true });
    const tid = window.setTimeout(() => setFlashing(false), 600);
    return () => window.clearTimeout(tid);
  }, [win.flashSeq]);

  // 满 4 列拒收后触发轻抖动反馈
  useEffect(() => {
    if (win.rejectSeq === prevRejectRef.current) return;
    prevRejectRef.current = win.rejectSeq;
    setRejectShaking(true);
    const tid = window.setTimeout(() => setRejectShaking(false), 300);
    return () => window.clearTimeout(tid);
  }, [win.rejectSeq]);

  const clearSkeletonTimer = () => {
    if (skeletonTimerRef.current !== null) {
      window.clearTimeout(skeletonTimerRef.current);
      skeletonTimerRef.current = null;
    }
  };

  const loadDetail = useCallback(
    async (targetFrame: number, includeRaw: boolean) => {
      abortRef.current?.abort();
      clearSkeletonTimer();

      const cached = getCachedFrameDetail(targetFrame, includeRaw);
      if (cached) {
        setDetail(cached);
        setError(null);
        setLoading(false);
        setShowSkeleton(false);
        setRawLoading(false);
        if (!includeRaw) {
          setOpenIds(collectInitialOpen(cached.tree));
          setQuery("");
          setMatchCursor(0);
        }
        return;
      }

      const ctrl = new AbortController();
      abortRef.current = ctrl;
      const reqId = ++reqIdRef.current;

      if (includeRaw) {
        setRawLoading(true);
      } else {
        setLoading(true);
        setShowSkeleton(false);
        setError(null);
        skeletonTimerRef.current = window.setTimeout(() => {
          if (reqId === reqIdRef.current) setShowSkeleton(true);
        }, 150);
      }

      try {
        const res = await fetchFrameDetailCached(targetFrame, includeRaw, ctrl.signal);
        if (reqId !== reqIdRef.current) return;
        setDetail(res);
        if (res.row_meta) {
          onMetaResolvedRef.current(targetFrame, {
            protocol: res.row_meta.protocol,
            message: res.msg_types || res.row_meta.message,
            direction: res.row_meta.direction,
            c_rnti: res.row_meta.c_rnti,
            imsi: res.row_meta.imsi,
            time: res.row_meta.time,
          });
        }
        if (!includeRaw) {
          setOpenIds(collectInitialOpen(res.tree));
          setQuery("");
          setMatchCursor(0);
          if (treeScrollRef.current) {
            treeScrollRef.current.scrollTop = 0;
            setTreeScrollTop(0);
          }
        }
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (reqId !== reqIdRef.current) return;
        setError(err instanceof ApiError ? err.message : "加载协议详情失败");
      } finally {
        if (reqId === reqIdRef.current) {
          clearSkeletonTimer();
          setLoading(false);
          setShowSkeleton(false);
          setRawLoading(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    setTab("tree");
    setNodeMenu(null);
    void loadDetail(frame, false);
    return () => {
      abortRef.current?.abort();
      clearSkeletonTimer();
    };
  }, [frame, loadDetail]);

  // 监测协议树虚拟滚动视口高度
  useEffect(() => {
    const el = treeScrollRef.current;
    if (!el || tab !== "tree") return;
    const update = () => setTreeViewportH(Math.max(160, el.clientHeight));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [tab, detail, win.rect.h, win.maximized]);

  const handleTabChange = (next: "tree" | "raw") => {
    setTab(next);
    if (
      next === "raw" &&
      detail &&
      detail.raw_json === undefined &&
      detail.raw_pdml === undefined &&
      !rawLoading
    ) {
      void loadDetail(frame, true);
    }
  };

  const flatItems = useMemo(() => (detail ? flattenTree(detail.tree) : []), [detail]);
  const kw = query.trim().toLowerCase();
  const matchedItems = useMemo(
    () => (kw ? flatItems.filter((item) => item.node.label.toLowerCase().includes(kw)) : []),
    [flatItems, kw],
  );
  const matchedIdSet = useMemo(() => new Set(matchedItems.map((m) => m.node.id)), [matchedItems]);
  const matchModalRows: TreeMatchRow[] = useMemo(
    () => matchedItems.map((m) => ({ id: m.node.id, label: m.node.label, path: m.path })),
    [matchedItems],
  );

  const visibleItems = useMemo(() => {
    const out: FlatTreeItem[] = [];
    for (const item of flatItems) {
      if (item.parentIds.every((pid) => openIds.has(pid))) {
        out.push(item);
      }
    }
    return out;
  }, [flatItems, openIds]);

  const focusMatchAt = useCallback(
    (cursorIdx: number) => {
      if (matchedItems.length === 0) return;
      const clamped = ((cursorIdx % matchedItems.length) + matchedItems.length) % matchedItems.length;
      setMatchCursor(clamped);
      const target = matchedItems[clamped];
      const allParentsOpen = target.parentIds.every((pid) => openIds.has(pid));
      if (allParentsOpen) {
        pendingScrollNodeIdRef.current = null;
        const visIdx = visibleItems.findIndex((i) => i.node.id === target.node.id);
        const el = treeScrollRef.current;
        if (visIdx >= 0 && el) {
          const nextTop = Math.max(0, visIdx * TREE_ROW_HEIGHT - el.clientHeight / 2 + TREE_ROW_HEIGHT / 2);
          el.scrollTop = nextTop;
          setTreeScrollTop(nextTop);
        }
        return;
      }
      pendingScrollNodeIdRef.current = target.node.id;
      setOpenIds((prev) => {
        const next = new Set(prev);
        target.parentIds.forEach((pid) => next.add(pid));
        return next;
      });
    },
    [matchedItems, openIds, visibleItems],
  );

  const focusMatchRef = useRef(focusMatchAt);
  focusMatchRef.current = focusMatchAt;
  useEffect(() => {
    if (!kw || matchedItems.length === 0) {
      setMatchCursor(0);
      pendingScrollNodeIdRef.current = null;
      return;
    }
    focusMatchRef.current(0);
  }, [kw, matchedItems.length]);

  useEffect(() => {
    const targetId = pendingScrollNodeIdRef.current;
    if (!targetId) return;
    const visIdx = visibleItems.findIndex((i) => i.node.id === targetId);
    if (visIdx < 0) return;
    pendingScrollNodeIdRef.current = null;
    const el = treeScrollRef.current;
    if (!el) return;
    const nextTop = Math.max(0, visIdx * TREE_ROW_HEIGHT - el.clientHeight / 2 + TREE_ROW_HEIGHT / 2);
    el.scrollTop = nextTop;
    setTreeScrollTop(nextTop);
  }, [visibleItems]);

  const toggleNode = (id: string) => {
    setOpenIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSubtree = (node: DecoderTreeNode) => {
    const branchIds = collectSubtreeBranchIds(node);
    if (branchIds.length === 0) return;
    setOpenIds((prev) => {
      const next = new Set(prev);
      const allOpen = branchIds.every((id) => next.has(id));
      if (allOpen) branchIds.forEach((id) => next.delete(id));
      else branchIds.forEach((id) => next.add(id));
      return next;
    });
  };

  const expandAll = () => {
    setOpenIds(new Set(flatItems.filter((i) => i.node.children.length > 0).map((i) => i.node.id)));
  };

  const collapseAll = () => {
    setOpenIds(new Set());
    if (treeScrollRef.current) {
      treeScrollRef.current.scrollTop = 0;
      setTreeScrollTop(0);
    }
  };

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyText(text);
    onNotify(ok ? `已复制${label}` : "复制失败", ok ? "success" : "error");
  };

  const direction = detail?.row_meta?.direction || primary.meta?.direction || "";
  const messageTitle = detail?.msg_types || detail?.row_meta?.message || primary.meta?.message || `第 #${frame} 帧信令详情`;
  const cRnti = detail?.row_meta?.c_rnti || primary.meta?.c_rnti || "";
  const imsi = detail?.row_meta?.imsi || primary.meta?.imsi || "";
  const dirStyle = directionTone(direction);

  const isMagnetSource = magnet?.sourceId === win.id;
  const isMagnetTarget = magnet?.targetId === win.id;
  const isRejectTarget = isMagnetTarget && Boolean(magnet?.rejectFull);
  const sourceRejectFull = isMagnetSource && Boolean(magnet?.rejectFull);
  const targetTilt = isMagnetTarget && !reducedMotion ? (magnet?.tiltDeg ?? 0) : 0;
  const dirUpper = direction.toUpperCase();
  const stripeColor =
    dirUpper.includes("UE →") || dirUpper.includes("UE ->") || dirUpper.includes("GNB → 5GC") || dirUpper.includes("DU → CU")
      ? "bg-[#1D9BF0]"
      : dirUpper.includes("→ UE") || dirUpper.includes("-> UE") || dirUpper.includes("5GC → GNB") || dirUpper.includes("CU → DU")
        ? "bg-[#00BA7C]"
        : "bg-[#8B98A5]";

  const innerAnimate =
    rejectShaking && !reducedMotion
      ? { opacity: 1, scale: 1, rotate: 0, x: [0, -8, 8, -5, 5, 0] }
      : isMagnetSource
        ? { opacity: reducedMotion ? 1 : 0.92, scale: reducedMotion ? 1 : 0.46, rotate: 0, x: 0 }
        : isMagnetTarget
          ? { opacity: 1, scale: 1, rotate: targetTilt, x: 0 }
          : { opacity: 1, scale: 1, rotate: 0, x: 0 };

  const innerTransition =
    rejectShaking && !reducedMotion
      ? { duration: 0.28 }
      : reducedMotion
        ? { duration: 0 }
        : isMagnetSource || isMagnetTarget
          ? SPRING_SEGMENT
          : SPRING_OVERLAY;

  const activeMatchId =
    matchedItems.length > 0 ? matchedItems[Math.min(matchCursor, matchedItems.length - 1)].node.id : null;
  const keyFieldEntries = useMemo(
    () => Object.entries(detail?.key_fields ?? {}).filter(([, v]) => Boolean(v)),
    [detail],
  );
  const rawText = detail?.raw_json || detail?.raw_pdml || "";
  const rawFormatLabel = detail?.raw_json ? "JSON" : detail?.raw_pdml ? "PDML XML" : "";

  const visTotal = visibleItems.length;
  const maxTreeScroll = Math.max(0, visTotal * TREE_ROW_HEIGHT - treeViewportH);
  const clampedTreeScroll = Math.min(treeScrollTop, maxTreeScroll);
  const tStart = Math.max(0, Math.floor(clampedTreeScroll / TREE_ROW_HEIGHT) - TREE_OVERSCAN);
  const tEnd = Math.min(visTotal, Math.ceil((clampedTreeScroll + treeViewportH) / TREE_ROW_HEIGHT) + TREE_OVERSCAN);
  const slicedTree = visibleItems.slice(tStart, tEnd);
  const treeTopPad = tStart * TREE_ROW_HEIGHT;
  const treeBotPad = Math.max(0, (visTotal - tEnd) * TREE_ROW_HEIGHT);

  return (
    <div
      ref={frameRef}
      role="dialog"
      aria-modal="false"
      aria-label={`第 ${frame} 帧信令浮窗`}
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
      {/* 八向边角缩放热区（最大化时禁用） */}
      {!win.maximized &&
        RESIZE_HANDLES.map(({ dir, className }) => (
          <div
            key={dir}
            onPointerDown={(e) => startResize(dir, e)}
            aria-hidden="true"
            className={cn("absolute z-10", className)}
          />
        ))}

      {/* 内层动画容器：仅动画 opacity/scale/rotate，与外层 rAF translate3d 完全隔离 */}
      <motion.div
        initial={reducedMotion ? { opacity: 1, scale: 1 } : { opacity: 0, scale: 0.96 }}
        animate={innerAnimate}
        exit={reducedMotion ? { opacity: 0 } : { opacity: 0, scale: 0.96 }}
        transition={innerTransition}
        className={cn(
          "relative w-full h-full rounded-[22px] bg-white border flex flex-col overflow-hidden transition-[box-shadow,border-color] duration-[220ms] select-text",
          isRejectTarget
            ? "border-[#F91880] ring-4 ring-[#F91880]/30 shadow-[0_20px_52px_rgba(249,24,128,0.20)]"
            : isMagnetTarget
              ? "border-[#1D9BF0] ring-4 ring-[#1D9BF0]/35 shadow-[0_22px_56px_rgba(29,155,240,0.26)]"
              : isMagnetSource
                ? sourceRejectFull
                  ? "border-2 border-dashed border-[#F91880] shadow-[0_18px_46px_rgba(249,24,128,0.20)]"
                  : "border-2 border-dashed border-[#1D9BF0] shadow-[0_18px_46px_rgba(29,155,240,0.24)]"
                : flashing
                  ? "border-[#1D9BF0] ring-4 ring-[#1D9BF0]/45 shadow-[0_20px_54px_rgba(29,155,240,0.28)]"
                  : isTop
                    ? "border-[#D4DEE5] shadow-[0_20px_52px_rgba(15,20,25,0.18)]"
                    : "border-[#E6EBEE] shadow-[0_12px_32px_rgba(15,20,25,0.11)]",
        )}
      >
        {/* 标题栏：可拖拽 + 双击最大化/还原 + 初始聚焦目标 */}
        <div
          ref={titlebarRef}
          tabIndex={-1}
          onPointerDown={(e) => {
            if ((e.target as HTMLElement).closest("button")) return;
            startDrag(e);
          }}
          onDoubleClick={(e) => {
            if ((e.target as HTMLElement).closest("button")) return;
            onToggleMaximize();
          }}
          className={cn(
            "px-4 py-2.5 border-b border-[#EFF3F4] bg-[#F7F9F9] flex items-center justify-between gap-2 shrink-0 min-w-0 select-none focus:outline-none",
            win.maximized ? "cursor-default" : "cursor-grab active:cursor-grabbing",
          )}
        >
          <div className="flex items-center gap-1.5 min-w-0 flex-1 overflow-hidden">
            {direction && (
              <span
                className={cn(
                  "inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold whitespace-nowrap shrink-0",
                  dirStyle.bg,
                  dirStyle.text,
                )}
              >
                {direction}
              </span>
            )}
            <span
              className="text-[13.5px] font-extrabold text-[#0F1419] truncate min-w-[60px]"
              title={messageTitle}
            >
              {messageTitle}
            </span>
            <span className="inline-flex items-center px-2 py-0.5 rounded-full bg-white border border-[#E6EBEE] font-mono-code text-[11.5px] font-bold text-[#1A8CD8] tabular-nums shrink-0">
              #{frame}
            </span>
            {cRnti && (
              <button
                type="button"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={() => void handleCopy(cRnti, " C-RNTI")}
                title={`点击复制 C-RNTI：${cRnti}`}
                className="hidden sm:inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] text-[11px] font-mono-code text-[#0F1419] tabular-nums cursor-pointer min-w-0 max-w-[105px] truncate"
              >
                <span className="text-[#536471] shrink-0">R:</span>
                <span className="font-semibold truncate">{cRnti}</span>
              </button>
            )}
            {imsi && (
              <button
                type="button"
                onPointerDown={(e) => e.stopPropagation()}
                onClick={() => void handleCopy(imsi, " IMSI")}
                title={`点击复制 IMSI：${imsi}`}
                className="hidden md:inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] text-[11px] font-mono-code text-[#0F1419] tabular-nums cursor-pointer min-w-0 max-w-[138px] truncate"
              >
                <span className="text-[#536471] shrink-0">IMSI:</span>
                <span className="font-semibold truncate">{imsi}</span>
              </button>
            )}
          </div>

          <div
            className="flex items-center gap-1 shrink-0"
            onPointerDown={(e) => e.stopPropagation()}
          >
            <button
              type="button"
              aria-label={win.maximized ? "还原浮窗" : "最大化浮窗"}
              title={win.maximized ? "还原尺寸" : "最大化（或双击标题栏）"}
              onClick={onToggleMaximize}
              className="p-1.5 rounded-full text-[#536471] hover:bg-[#E6EBEE] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90"
            >
              {win.maximized ? <Minimize2 className="h-3.5 w-3.5" /> : <Maximize2 className="h-3.5 w-3.5" />}
            </button>
            <button
              type="button"
              aria-label="关闭信令浮窗"
              title="关闭窗口 (Esc)"
              onClick={onClose}
              className="p-1.5 rounded-full text-[#536471] hover:bg-[rgba(249,24,128,0.12)] hover:text-[#C4006B] cursor-pointer spring-press active:scale-90"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        {/* 关键字段紧凑胶囊 */}
        <div
          className={cn(
            "flex-1 min-h-0 flex flex-col overflow-hidden transition-opacity duration-[160ms]",
            isMagnetSource && !reducedMotion && "opacity-0 pointer-events-none",
          )}
        >
        {keyFieldEntries.length > 0 && (
          <div className="px-4 py-2 bg-[#F7F9F9]/75 border-b border-[#EFF3F4] shrink-0 min-w-0">
            <div className="flex flex-wrap gap-1.5 max-h-20 overflow-y-auto">
              {keyFieldEntries.map(([k, v]) => (
                <button
                  key={k}
                  type="button"
                  onClick={() => void handleCopy(v, ` ${k}`)}
                  title={`点击复制：${k} = ${v}`}
                  className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] text-[11.5px] cursor-pointer spring-press active:scale-[0.96]"
                >
                  <span className="text-[#536471]">{k}</span>
                  <span className="font-semibold text-[#0F1419] font-mono-code tabular-nums max-w-[220px] truncate">
                    {v}
                  </span>
                </button>
              ))}
            </div>
          </div>
        )}

        {/* 工具栏：协议树 / 原始报文分段 + 展开/折叠 + 复制原文 */}
        <div className="px-4 py-2 border-b border-[#EFF3F4] flex items-center justify-between gap-2 flex-wrap shrink-0 min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <SegmentedControl
              layoutId={`fw-tab-${win.id}`}
              size="sm"
              value={tab}
              onChange={handleTabChange}
              options={[
                { value: "tree", label: (<><TreePine className="h-3.5 w-3.5" />协议树</>) },
                { value: "raw", label: (<><FileCode2 className="h-3.5 w-3.5" />原始报文</>) },
              ]}
            />
            {detail && (
              <span className="text-[11.5px] text-[#64748B] tabular-nums hidden sm:inline">
                {detail.format === "pdml" ? "PDML" : "JSON"} · {flatItems.length} 节点
              </span>
            )}
          </div>

          {tab === "tree" ? (
            <div className="flex items-center gap-1.5 shrink-0">
              <Button size="xs" variant="secondary" onClick={expandAll} disabled={!detail}>
                <ChevronsUpDown className="h-3.5 w-3.5" />
                全部展开
              </Button>
              <Button size="xs" variant="secondary" onClick={collapseAll} disabled={!detail}>
                <ChevronsDownUp className="h-3.5 w-3.5" />
                全部折叠
              </Button>
            </div>
          ) : (
            <div className="flex items-center gap-1.5 shrink-0">
              {rawFormatLabel && <Badge tone="neutral">{rawFormatLabel}</Badge>}
              <Button
                size="xs"
                variant="secondary"
                disabled={!rawText}
                onClick={() => rawText && void handleCopy(rawText, `原始 ${rawFormatLabel}`)}
              >
                <Copy className="h-3.5 w-3.5" />
                复制原文
              </Button>
            </div>
          )}
        </div>

        {/* 树内搜索栏 */}
        {tab === "tree" && detail && (
          <div className="px-4 py-1.5 border-b border-[#EFF3F4] flex items-center gap-1.5 flex-wrap shrink-0 bg-white min-w-0">
            <div className="relative flex-1 min-w-[160px]">
              <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && matchedItems.length > 0) {
                    focusMatchAt(matchCursor + (e.shiftKey ? -1 : 1));
                  }
                }}
                placeholder="搜索协议树字段或取值（Enter 下一个）…"
                className="w-full h-7 pl-8 pr-7 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12px] text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none"
              />
              {query && (
                <button
                  type="button"
                  aria-label="清空协议树搜索"
                  onClick={() => setQuery("")}
                  className="absolute right-2 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F1419] cursor-pointer"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>
            {kw && (
              <div className="flex items-center gap-1 flex-wrap shrink-0">
                <span className="text-[11.5px] text-[#536471] tabular-nums whitespace-nowrap px-1">
                  {matchedItems.length > 0
                    ? `第 ${Math.min(matchCursor + 1, matchedItems.length)} / ${matchedItems.length} 个匹配`
                    : "0 匹配"}
                </span>
                <Button size="xs" variant="secondary" disabled={matchedItems.length === 0} onClick={() => focusMatchAt(matchCursor - 1)} title="上一个匹配">
                  <ChevronLeft className="h-3.5 w-3.5" />
                </Button>
                <Button size="xs" variant="secondary" disabled={matchedItems.length === 0} onClick={() => focusMatchAt(matchCursor + 1)} title="下一个匹配">
                  <ChevronRight className="h-3.5 w-3.5" />
                </Button>
                <Button size="xs" variant="secondary" disabled={matchedItems.length === 0} onClick={() => setMatchModalOpen(true)}>
                  <List className="h-3.5 w-3.5 text-[#1D9BF0]" />
                  显示全部
                </Button>
              </div>
            )}
          </div>
        )}

        {/* 主体区：150ms 延迟骨架 / 错误重试 / 空态 / 虚拟滚动 IE 树 / 原始报文 */}
        <div
          ref={treeScrollRef}
          onScroll={(e) => setTreeScrollTop(e.currentTarget.scrollTop)}
          className="flex-1 min-h-0 overflow-y-auto overflow-x-auto px-3 py-2 bg-white"
        >
          {loading && showSkeleton && (
            <div className="p-3 space-y-2.5" aria-label="正在加载协议树">
              <div className="flex items-center gap-2 text-[12.5px] text-[#536471] pb-1">
                <Loader2 className="h-3.5 w-3.5 animate-spin text-[#1D9BF0]" />
                正在提取第 #{frame} 帧 PDML 协议树…
              </div>
              {[72, 56, 84, 64, 78, 48].map((w, idx) => (
                <div
                  key={idx}
                  style={{ width: `${w}%`, marginLeft: idx % 2 === 1 ? "18px" : "0px" }}
                  className="h-3.5 rounded-full bg-[#EFF3F4] animate-pulse motion-reduce:animate-none"
                />
              ))}
            </div>
          )}

          {!loading && error && (
            <div className="m-2 p-4 rounded-[14px] bg-[rgba(249,24,128,0.08)] border border-[rgba(249,24,128,0.22)] space-y-2.5">
              <div className="text-[13px] font-medium text-[#C4006B]">{error}</div>
              <Button size="xs" variant="secondary" onClick={() => void loadDetail(frame, tab === "raw")}>
                <RotateCw className="h-3.5 w-3.5" />
                重试加载
              </Button>
            </div>
          )}

          {!loading && !error && detail && tab === "tree" && detail.tree.length === 0 && (
            <div className="h-36 flex items-center justify-center text-[13px] text-[#536471]">
              该帧未解析出 5G 控制面协议层节点
            </div>
          )}

          {!error && detail && (!loading || !showSkeleton) && tab === "tree" && detail.tree.length > 0 && (
            <div className="font-mono-code text-[12.5px] min-w-max">
              {treeTopPad > 0 && <div style={{ height: treeTopPad }} aria-hidden="true" />}
              {slicedTree.map((item) => {
                const hasKids = item.node.children.length > 0;
                const isOpen = openIds.has(item.node.id);
                const isMatch = matchedIdSet.has(item.node.id);
                const isActiveMatch = activeMatchId === item.node.id;
                return (
                  <div
                    key={item.node.id}
                    style={{ paddingLeft: `${item.depth * 16 + 6}px`, height: TREE_ROW_HEIGHT }}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      e.stopPropagation();
                      const branchIds = hasKids ? collectSubtreeBranchIds(item.node) : [];
                      const allSubOpen = hasKids && branchIds.every((id) => openIds.has(id));
                      setNodeMenu({
                        x: e.clientX,
                        y: e.clientY,
                        items: [
                          {
                            id: "fw-tree-copy-label",
                            label: "复制节点文本",
                            icon: <Copy className="h-3.5 w-3.5" />,
                            onSelect: () => void handleCopy(item.node.label, "节点文本"),
                          },
                          {
                            id: "fw-tree-copy-path",
                            label: "复制完整路径",
                            icon: <CornerDownRight className="h-3.5 w-3.5" />,
                            onSelect: () => void handleCopy(item.path, "层级路径"),
                          },
                          {
                            id: "fw-tree-copy-subtree",
                            label: "复制节点及全部子节点",
                            icon: <TreePine className="h-3.5 w-3.5" />,
                            disabled: !hasKids,
                            onSelect: () => void handleCopy(formatSubtreeText(item.node), "子树文本"),
                          },
                          {
                            id: "fw-tree-toggle-subtree",
                            label: allSubOpen ? "折叠该子树" : "展开该子树",
                            icon: allSubOpen ? (
                              <ChevronsDownUp className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronsUpDown className="h-3.5 w-3.5" />
                            ),
                            dividerBefore: true,
                            disabled: !hasKids,
                            onSelect: () => toggleSubtree(item.node),
                          },
                        ],
                      });
                    }}
                    className={cn(
                      "group flex items-center gap-1 pr-3 rounded-[8px] whitespace-nowrap",
                      isActiveMatch
                        ? "bg-[rgba(29,155,240,0.16)] ring-1 ring-inset ring-[#1D9BF0]/45"
                        : isMatch
                          ? "bg-[rgba(245,166,35,0.16)]"
                          : "hover:bg-[#F7F9F9]",
                    )}
                  >
                    <button
                      type="button"
                      onClick={() => hasKids && toggleNode(item.node.id)}
                      className={cn(
                        "h-4 w-4 shrink-0 flex items-center justify-center rounded text-[#536471]",
                        hasKids ? "hover:bg-[#E6EBEE] cursor-pointer" : "opacity-0 pointer-events-none",
                      )}
                      aria-label={isOpen ? "折叠节点" : "展开节点"}
                    >
                      {isOpen ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
                    </button>
                    <span
                      onClick={() => hasKids && toggleNode(item.node.id)}
                      className={cn(
                        item.depth === 0 ? "font-bold text-[#0F1419]" : "text-[#0F1419]",
                        hasKids && "cursor-pointer",
                      )}
                    >
                      {item.node.label}
                    </span>
                    <div className="opacity-0 group-hover:opacity-100 transition-opacity duration-[160ms] inline-flex items-center gap-1 shrink-0 ml-2">
                      <button
                        type="button"
                        onClick={() => void handleCopy(item.node.label, "节点文本")}
                        className="px-1.5 py-0 rounded-full bg-white border border-[#E6EBEE] text-[11px] leading-[18px] font-sans text-[#536471] hover:text-[#1D9BF0] hover:border-[#1D9BF0] cursor-pointer"
                        title="复制该行文本"
                      >
                        复制
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleCopy(item.path, "层级路径")}
                        className="px-1.5 py-0 rounded-full bg-white border border-[#E6EBEE] text-[11px] leading-[18px] font-sans text-[#536471] hover:text-[#1D9BF0] hover:border-[#1D9BF0] cursor-pointer"
                        title="复制完整层级路径"
                      >
                        路径
                      </button>
                      {hasKids && (
                        <>
                          <button
                            type="button"
                            onClick={() => void handleCopy(formatSubtreeText(item.node), "子树文本")}
                            className="px-1.5 py-0 rounded-full bg-white border border-[#E6EBEE] text-[11px] leading-[18px] font-sans text-[#536471] hover:text-[#1D9BF0] hover:border-[#1D9BF0] cursor-pointer"
                            title="复制带缩进的完整子树文本"
                          >
                            子树
                          </button>
                          <button
                            type="button"
                            onClick={() => toggleSubtree(item.node)}
                            className="px-1.5 py-0 rounded-full bg-white border border-[#E6EBEE] text-[11px] leading-[18px] font-sans text-[#536471] hover:text-[#00754F] hover:border-[#00BA7C] cursor-pointer"
                            title="递归展开或折叠整个子树"
                          >
                            展/折子树
                          </button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
              {treeBotPad > 0 && <div style={{ height: treeBotPad }} aria-hidden="true" />}
            </div>
          )}

          {!loading && !error && detail && tab === "raw" && (
            rawLoading ? (
              <div className="h-36 flex items-center justify-center gap-2 text-[13px] text-[#536471]">
                <Loader2 className="h-4 w-4 animate-spin text-[#1D9BF0]" />
                正在拉取原始报文…
              </div>
            ) : (
              <pre className="p-3 rounded-[14px] bg-[#F7F9F9] border border-[#E6EBEE] font-mono-code text-[12px] text-[#0F1419] leading-5 overflow-x-auto whitespace-pre">
                {rawText || "（该帧暂无原始报文数据）"}
              </pre>
            )
          )}
        </div>
        </div>

        {/* 磁吸源窗预告：缩略身份卡（reduced-motion 下为轻边框提示） */}
        {isMagnetSource && (
          <div
            className={cn(
              "pointer-events-none absolute inset-0 z-30 flex flex-col bg-white/95 rounded-[22px] overflow-hidden",
              reducedMotion && "bg-white/90",
            )}
          >
            <div className={cn("h-3 w-full shrink-0", sourceRejectFull ? "bg-[#F91880]" : stripeColor)} />
            <div className="flex-1 flex flex-col items-center justify-center gap-3 px-6 text-center">
              {direction && (
                <span
                  className={cn(
                    "inline-flex px-4 py-1 rounded-full text-[16px] font-bold",
                    dirStyle.bg,
                    dirStyle.text,
                  )}
                >
                  {direction}
                </span>
              )}
              <div className="text-[28px] font-extrabold text-[#0F1419] leading-snug line-clamp-2 max-w-full break-words">
                {messageTitle}
              </div>
              <div className="flex items-center justify-center gap-2.5 flex-wrap tabular-nums font-mono-code">
                <span className="px-4 py-1 rounded-full bg-[rgba(29,155,240,0.12)] text-[#1A8CD8] text-[20px] font-extrabold">
                  #{frame}
                </span>
                {cRnti && (
                  <span className="px-3.5 py-1 rounded-full bg-[#F7F9F9] border border-[#E6EBEE] text-[#0F1419] text-[18px] font-bold">
                    C-RNTI {cRnti}
                  </span>
                )}
              </div>
              <span
                className={cn(
                  "mt-1 px-4 py-1 rounded-full text-[16px] font-bold",
                  sourceRejectFull
                    ? "bg-[rgba(249,24,128,0.12)] text-[#C4006B]"
                    : "bg-[rgba(29,155,240,0.12)] text-[#1A8CD8]",
                )}
              >
                {sourceRejectFull ? "目标已满 4 列，松手回弹" : "松手合并对比"}
              </span>
            </div>
          </div>
        )}

        {/* 磁吸目标窗预告：右侧虚线幽灵列 */}
        {isMagnetTarget && (
          <div
            className={cn(
              "pointer-events-none absolute top-12 right-3 bottom-3 w-[168px] rounded-[16px] border-2 border-dashed backdrop-blur-[1px] flex flex-col items-center justify-center gap-2 px-3 text-center z-30 transition-opacity duration-[160ms]",
              isRejectTarget
                ? "border-[#F91880] bg-[rgba(249,24,128,0.10)]"
                : "border-[#1D9BF0] bg-[rgba(29,155,240,0.10)]",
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
                <span className="text-[12.5px] font-extrabold text-[#1A8CD8]">松手合并为新的一列</span>
              </>
            )}
          </div>
        )}
      </motion.div>

      <ContextMenu menu={nodeMenu} onClose={() => setNodeMenu(null)} />

      <TreeMatchListModal
        open={matchModalOpen}
        query={query}
        matches={matchModalRows}
        onClose={() => setMatchModalOpen(false)}
        onSelectNode={(idx) => focusMatchAt(idx)}
        onNotify={onNotify}
      />
    </div>
  );
}
