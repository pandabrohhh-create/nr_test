import { type PointerEvent as ReactPointerEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronsDownUp,
  ChevronsUpDown,
  Copy,
  CornerDownRight,
  FileCode2,
  List,
  Loader2,
  Search,
  TreePine,
  X,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { DecoderFrameDetailResponse, DecoderTreeNode } from "../../api/types";
import { ContextMenu, type ContextMenuState } from "../ui/ContextMenu";
import { isTopOverlay, popOverlay, pushOverlay } from "../ui/overlays";
import { Badge, Button, SPRING_OVERLAY, SegmentedControl, cn, copyText } from "../ui/primitives";
import { TreeMatchListModal, type TreeMatchRow } from "./MatchListModal";

const DEFAULT_WIDTH = 1180;
const MIN_WIDTH = 520;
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

export function FrameDetailDrawer({
  frame,
  onClose,
  onNotify,
}: {
  frame: number | null;
  onClose: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [width, setWidth] = useState(DEFAULT_WIDTH);
  const [tab, setTab] = useState<"tree" | "raw">("tree");
  const [detail, setDetail] = useState<DecoderFrameDetailResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [showSpinner, setShowSpinner] = useState(false);
  const [rawLoading, setRawLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [openIds, setOpenIds] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [matchCursor, setMatchCursor] = useState(0);
  const [matchModalOpen, setMatchModalOpen] = useState(false);
  const [nodeMenu, setNodeMenu] = useState<ContextMenuState | null>(null);

  const [treeScrollTop, setTreeScrollTop] = useState(0);
  const [treeViewportH, setTreeViewportH] = useState(460);

  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const spinnerTimerRef = useRef<number | null>(null);
  const treeScrollRef = useRef<HTMLDivElement | null>(null);
  const pendingScrollNodeIdRef = useRef<string | null>(null);
  const drawerRef = useRef<HTMLElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  const clearSpinnerTimer = () => {
    if (spinnerTimerRef.current !== null) {
      window.clearTimeout(spinnerTimerRef.current);
      spinnerTimerRef.current = null;
    }
  };

  const loadDetail = useCallback(async (targetFrame: number, includeRaw: boolean) => {
    abortRef.current?.abort();
    clearSpinnerTimer();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const reqId = ++reqIdRef.current;

    if (includeRaw) {
      setRawLoading(true);
    } else {
      // 切到新帧立即清空旧树避免残影，仍保留 150ms 延迟展示转圈防闪烁
      setDetail(null);
      setLoading(true);
      setShowSpinner(false);
      setError(null);
      spinnerTimerRef.current = window.setTimeout(() => {
        if (reqId === reqIdRef.current) setShowSpinner(true);
      }, 150);
    }

    try {
      const res = await api.getDecoderFrameDetail(targetFrame, includeRaw, ctrl.signal);
      if (reqId !== reqIdRef.current) return;
      setDetail(res);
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
        clearSpinnerTimer();
        setLoading(false);
        setShowSpinner(false);
        setRawLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    setNodeMenu(null);
    if (frame === null) {
      abortRef.current?.abort();
      clearSpinnerTimer();
      return;
    }
    setTab("tree");
    void loadDetail(frame, false);
    return () => {
      abortRef.current?.abort();
      clearSpinnerTimer();
    };
  }, [frame, loadDetail]);

  useEffect(() => {
    if (frame === null) return;
    const oid = pushOverlay();
    triggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    window.requestAnimationFrame(() => {
      drawerRef.current?.focus({ preventScroll: true });
    });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopOverlay(oid)) {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.removeEventListener("keydown", onKey);
      popOverlay(oid);
      const prev = triggerRef.current;
      triggerRef.current = null;
      if (prev && prev.isConnected) {
        window.requestAnimationFrame(() => prev.focus({ preventScroll: true }));
      }
    };
  }, [frame, onClose]);

  useEffect(() => {
    const onWinResize = () => {
      const maxW = Math.max(MIN_WIDTH, window.innerWidth - 80);
      setWidth((prev) => Math.min(prev, maxW));
    };
    window.addEventListener("resize", onWinResize);
    return () => window.removeEventListener("resize", onWinResize);
  }, []);

  // 监测协议树滚动容器可视高度
  useEffect(() => {
    const el = treeScrollRef.current;
    if (!el || frame === null || tab !== "tree") return;
    const update = () => setTreeViewportH(Math.max(200, el.clientHeight));
    update();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [frame, tab, detail]);

  const handleTabChange = (next: "tree" | "raw") => {
    setTab(next);
    if (next === "raw" && frame !== null && detail && detail.raw_json === undefined && detail.raw_pdml === undefined && !rawLoading) {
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

  // 搜索关键字变化时自动定位首个匹配（不随 openIds 重复重置游标）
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

  // 祖先展开后将目标节点滚到虚拟列表视口居中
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

  const startResize = (e: ReactPointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    const startX = e.clientX;
    const startW = width;
    const prevSel = document.body.style.userSelect;
    document.body.style.userSelect = "none";
    const onMove = (ev: PointerEvent) => {
      const dx = startX - ev.clientX;
      const maxW = Math.max(MIN_WIDTH, window.innerWidth - 80);
      setWidth(Math.min(maxW, Math.max(MIN_WIDTH, Math.round(startW + dx))));
    };
    const onUp = () => {
      document.body.style.userSelect = prevSel;
      window.removeEventListener("pointermove", onMove);
      window.removeEventListener("pointerup", onUp);
    };
    window.addEventListener("pointermove", onMove);
    window.addEventListener("pointerup", onUp);
  };

  const handleCopy = async (text: string, label: string) => {
    const ok = await copyText(text);
    onNotify(ok ? `已复制${label}` : "复制失败", ok ? "success" : "error", 2000);
  };

  const activeMatchId = matchedItems.length > 0 ? matchedItems[Math.min(matchCursor, matchedItems.length - 1)].node.id : null;
  const keyFieldEntries = useMemo(() => Object.entries(detail?.key_fields ?? {}).filter(([, v]) => Boolean(v)), [detail]);

  const rawText = detail?.raw_json || detail?.raw_pdml || "";
  const rawFormatLabel = detail?.raw_json ? "JSON" : detail?.raw_pdml ? "PDML XML" : "";

  // 协议树虚拟滚动窗口切片
  const visTotal = visibleItems.length;
  const tStart = Math.max(0, Math.floor(treeScrollTop / TREE_ROW_HEIGHT) - TREE_OVERSCAN);
  const tEnd = Math.min(visTotal, Math.ceil((treeScrollTop + treeViewportH) / TREE_ROW_HEIGHT) + TREE_OVERSCAN);
  const slicedTree = visibleItems.slice(tStart, tEnd);
  const treeTopPad = tStart * TREE_ROW_HEIGHT;
  const treeBotPad = Math.max(0, (visTotal - tEnd) * TREE_ROW_HEIGHT);

  return (
    <AnimatePresence>
      {frame !== null && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
          className="fixed inset-0 z-40 flex justify-end bg-[#0F1419]/24"
        >
          <motion.aside
            ref={drawerRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label={`第 ${frame} 帧协议树详情`}
            initial={{ x: 40, opacity: 0.6 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 40, opacity: 0 }}
            transition={SPRING_OVERLAY}
            style={{ width: `min(94vw, ${width}px)` }}
            className="relative h-full max-w-full min-w-0 overflow-hidden bg-white border-l border-[#E6EBEE] shadow-[-12px_0_36px_rgba(15,20,25,0.12)] flex flex-col focus:outline-none"
          >
            {/* 左侧拖拽调宽手柄（贴内缘放置防止被 overflow-hidden 截半） */}
            <div
              onPointerDown={startResize}
              onDoubleClick={() => setWidth(DEFAULT_WIDTH)}
              title="拖动调整抽屉宽度，双击恢复最宽默认"
              className="absolute inset-y-0 left-0 w-2.5 cursor-col-resize z-20 group"
            >
              <div className="h-full w-[2px] ml-0.5 bg-transparent group-hover:bg-[#1D9BF0] transition-colors" />
            </div>

            {/* 抽屉头（min-w-0 防右侧按钮裁切） */}
            <div className="px-5 py-3.5 border-b border-[#EFF3F4] flex items-center justify-between gap-3 shrink-0 min-w-0">
              <div className="min-w-0 flex-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <span className="text-[16px] font-extrabold text-[#0F1419] tabular-nums">帧 #{frame}</span>
                  {detail?.row_meta?.protocol && <Badge tone="blue">{detail.row_meta.protocol}</Badge>}
                  {detail && (
                    <Badge tone={detail.format === "pdml" ? "green" : "amber"}>
                      {detail.format === "pdml" ? "PDML 原生枚举" : "JSON 回退"}
                    </Badge>
                  )}
                  {detail && (
                    <span className="text-[11.5px] text-[#64748B] tabular-nums">{flatItems.length} 节点</span>
                  )}
                </div>
                <p className="text-[12.5px] text-[#536471] truncate mt-0.5" title={detail?.msg_types || detail?.row_meta?.message || ""}>
                  {detail?.msg_types || detail?.row_meta?.message || "正在提取单帧 Wireshark 协议结构…"}
                </p>
              </div>
              <button
                type="button"
                aria-label="关闭协议树抽屉"
                onClick={onClose}
                className="p-2 rounded-full text-[#536471] hover:bg-[#F0F3F4] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90 shrink-0"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* 关键 5G 字段摘要胶囊 */}
            {keyFieldEntries.length > 0 && (
              <div className="px-5 py-2.5 bg-[#F7F9F9] border-b border-[#EFF3F4] shrink-0 min-w-0">
                <div className="flex flex-wrap gap-1.5 max-h-28 overflow-y-auto">
                  {keyFieldEntries.map(([k, v]) => (
                    <button
                      key={k}
                      type="button"
                      onClick={() => void handleCopy(v, ` ${k}`)}
                      title={`点击复制：${k} = ${v}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-white border border-[#E6EBEE] hover:border-[#1D9BF0] text-[12px] cursor-pointer spring-press active:scale-[0.96]"
                    >
                      <span className="text-[#536471]">{k}</span>
                      <span className="font-semibold text-[#0F1419] font-mono-code tabular-nums max-w-[260px] truncate">{v}</span>
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* 切换与操作栏（flex-wrap + min-w-0 杜绝右侧裁切） */}
            <div className="px-5 py-2.5 border-b border-[#EFF3F4] flex items-center justify-between gap-2 flex-wrap shrink-0 min-w-0">
              <SegmentedControl
                layoutId="decoder-drawer-tab"
                size="sm"
                value={tab}
                onChange={handleTabChange}
                options={[
                  { value: "tree", label: (<><TreePine className="h-3.5 w-3.5" />协议树</>) },
                  { value: "raw", label: (<><FileCode2 className="h-3.5 w-3.5" />原始报文</>) },
                ]}
              />

              {tab === "tree" ? (
                <div className="flex items-center gap-1.5 flex-wrap shrink-0">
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
                <div className="flex items-center gap-2 shrink-0">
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

            {/* 协议树内搜索栏（支持全部可见、防裁切、显示全部） */}
            {tab === "tree" && detail && (
              <div className="px-5 py-2 border-b border-[#EFF3F4] flex items-center gap-2 flex-wrap shrink-0 bg-white min-w-0">
                <div className="relative flex-1 min-w-[200px]">
                  <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && matchedItems.length > 0) focusMatchAt(matchCursor + (e.shiftKey ? -1 : 1));
                    }}
                    placeholder="搜索协议树字段名或取值（Enter 下一个）…"
                    className="w-full h-8 pl-8 pr-7 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none"
                  />
                  {query && (
                    <button
                      type="button"
                      aria-label="清空协议树搜索"
                      onClick={() => setQuery("")}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F1419] cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
                {kw && (
                  <div className="flex items-center gap-1 flex-wrap shrink-0">
                    <span className="text-[12px] text-[#536471] tabular-nums whitespace-nowrap px-1">
                      {matchedItems.length > 0 ? `第 ${Math.min(matchCursor + 1, matchedItems.length)} / ${matchedItems.length} 个匹配` : "0 匹配"}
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

            {/* 协议树 / 原始报文主体（协议树接入轻量固定行高虚拟滚动） */}
            <div
              ref={treeScrollRef}
              onScroll={(e) => setTreeScrollTop(e.currentTarget.scrollTop)}
              className="flex-1 min-h-0 overflow-y-auto overflow-x-auto px-3 py-2"
            >
              {loading && showSpinner && (
                <div className="h-48 flex items-center justify-center gap-2 text-[13.5px] text-[#536471]">
                  <Loader2 className="h-4 w-4 animate-spin text-[#1D9BF0]" />
                  正在解析第 #{frame} 帧协议树…
                </div>
              )}

              {!loading && error && (
                <div className="m-2 p-4 rounded-[14px] bg-[rgba(249,24,128,0.08)] border border-[rgba(249,24,128,0.22)] text-[13px] text-[#C4006B]">
                  {error}
                </div>
              )}

              {!error && detail && (!loading || !showSpinner) && tab === "tree" && (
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
                                id: "tree-copy-label",
                                label: "复制节点文本",
                                icon: <Copy className="h-3.5 w-3.5" />,
                                onSelect: () => void handleCopy(item.node.label, "节点文本"),
                              },
                              {
                                id: "tree-copy-path",
                                label: "复制完整路径",
                                icon: <CornerDownRight className="h-3.5 w-3.5" />,
                                onSelect: () => void handleCopy(item.path, "层级路径"),
                              },
                              {
                                id: "tree-copy-subtree",
                                label: "复制节点及全部子节点",
                                icon: <TreePine className="h-3.5 w-3.5" />,
                                disabled: !hasKids,
                                onSelect: () => void handleCopy(formatSubtreeText(item.node), "子树文本"),
                              },
                              {
                                id: "tree-toggle-subtree",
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
                        <div className="opacity-0 group-hover:opacity-100 transition-opacity inline-flex items-center gap-1 shrink-0 ml-2">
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
                  <div className="h-40 flex items-center justify-center gap-2 text-[13px] text-[#536471]">
                    <Loader2 className="h-4 w-4 animate-spin text-[#1D9BF0]" />
                    正在拉取原始报文…
                  </div>
                ) : (
                  <pre className="p-3.5 rounded-[14px] bg-[#F7F9F9] border border-[#E6EBEE] font-mono-code text-[12px] text-[#0F1419] leading-5 overflow-x-auto whitespace-pre">
                    {rawText || "（该帧暂无原始报文数据）"}
                  </pre>
                )
              )}
            </div>
          </motion.aside>

          <ContextMenu menu={nodeMenu} onClose={() => setNodeMenu(null)} />

          <TreeMatchListModal
            open={matchModalOpen}
            query={query}
            matches={matchModalRows}
            onClose={() => setMatchModalOpen(false)}
            onSelectNode={(idx) => focusMatchAt(idx)}
            onNotify={onNotify}
          />
        </motion.div>
      )}
    </AnimatePresence>
  );
}
