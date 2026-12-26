import {
  type ReactNode,
  type RefObject,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { AnimatePresence } from "motion/react";
import { isTopOverlay, popOverlay, pushOverlay } from "../../ui/overlays";
import { CompareWindow } from "./CompareWindow";
import { FloatingWindow } from "./FloatingWindow";
import { clearFrameDetailCache, syncFrameDetailCachePcap } from "./frameDetailStore";
import {
  BASE_Z_INDEX,
  type DragEndResult,
  type DropPoint,
  type FloatingDragCallbacks,
  type FloatingWindowRecord,
  type FrameWindowMeta,
  MAX_COMPARE_FRAMES,
  MAX_SINGLE_WINDOWS,
  type WindowRect,
} from "./types";
import { evaluateMagnetTarget, useDragMagnet } from "./useDragMagnet";
import {
  clampRectToViewport,
  computeExpandedCompareRect,
  computeInitialWindowRect,
  computeMaximizedRect,
  computeMergedCompareRect,
  computeRestoredSingleRect,
  computeSingleRectAtPoint,
  getMinSizeForKind,
} from "./useWindowGeometry";

export interface WindowManagerContextValue {
  windows: FloatingWindowRecord[];
  hasOpenWindows: boolean;
  openFrame: (frame: number, meta?: FrameWindowMeta) => void;
  bringToFront: (winId: string) => void;
  closeWindow: (winId: string) => void;
  closeAllWindows: (clearCache?: boolean) => void;
  updateRect: (winId: string, rect: WindowRect) => void;
  toggleMaximize: (winId: string) => void;
  updateFrameMeta: (winId: string, frame: number, meta: FrameWindowMeta) => void;
  splitColumn: (winId: string, frame: number, dropPoint?: DropPoint) => void;
  splitAllColumns: (winId: string) => void;
}

const WindowManagerContext = createContext<WindowManagerContextValue | null>(null);

function normalizeZOrder(list: FloatingWindowRecord[], topId?: string): FloatingWindowRecord[] {
  const ordered = [...list].sort((a, b) => a.zIndex - b.zIndex);
  if (topId) {
    const idx = ordered.findIndex((w) => w.id === topId);
    if (idx >= 0 && idx !== ordered.length - 1) {
      const [picked] = ordered.splice(idx, 1);
      ordered.push(picked);
    }
  }
  const rankMap = new Map<string, number>();
  ordered.forEach((w, idx) => rankMap.set(w.id, BASE_Z_INDEX + idx));
  return list.map((w) => {
    const nextZ = rankMap.get(w.id) ?? w.zIndex;
    return nextZ === w.zIndex ? w : { ...w, zIndex: nextZ };
  });
}

export function useWindowManager(): WindowManagerContextValue {
  const ctx = useContext(WindowManagerContext);
  if (!ctx) throw new Error("useWindowManager must be used within WindowManagerProvider");
  return ctx;
}

export function WindowManagerProvider({
  children,
  pcapKey = "",
  cacheVersionKey = "",
  returnFocusRef,
  onNotify,
  onDragMove,
  onDragEnd,
}: {
  children: ReactNode;
  pcapKey?: string;
  cacheVersionKey?: string;
  returnFocusRef?: RefObject<HTMLElement | null>;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
} & FloatingDragCallbacks) {
  const [windows, setWindows] = useState<FloatingWindowRecord[]>([]);
  const windowsRef = useRef(windows);
  windowsRef.current = windows;
  const winSeqRef = useRef(0);
  const { magnet, updateMagnet, clearMagnet } = useDragMagnet();

  useEffect(() => {
    syncFrameDetailCachePcap(pcapKey, cacheVersionKey);
  }, [pcapKey, cacheVersionKey]);

  const restoreFocusToTable = useCallback(() => {
    const target = returnFocusRef?.current;
    if (target && target.isConnected) {
      window.requestAnimationFrame(() => target.focus({ preventScroll: true }));
    }
  }, [returnFocusRef]);

  const bringToFront = useCallback((winId: string) => {
    setWindows((prev) => {
      if (prev.length <= 1) return prev;
      const topZ = prev.reduce((m, w) => Math.max(m, w.zIndex), 0);
      const cur = prev.find((w) => w.id === winId);
      if (!cur || cur.zIndex === topZ) return prev;
      return normalizeZOrder(prev, winId);
    });
  }, []);

  const openFrame = useCallback(
    (frame: number, meta?: FrameWindowMeta) => {
      const current = windowsRef.current;
      // 同帧去重：若该帧已存在于任一单窗或对比窗中，置顶并触发 600ms 蓝环闪烁
      const existing = current.find((w) => w.frames.some((f) => f.frame === frame));
      if (existing) {
        setWindows((prev) =>
          normalizeZOrder(
            prev.map((w) => (w.id === existing.id ? { ...w, flashSeq: w.flashSeq + 1 } : w)),
            existing.id,
          ),
        );
        return;
      }

      const singleCount = current.filter((w) => w.kind === "single").length;
      if (singleCount >= MAX_SINGLE_WINDOWS) {
        onNotify("最多同时打开 8 个信令浮窗，请先关闭部分窗口", "warn");
        return;
      }

      const newId = `fw-${++winSeqRef.current}`;
      const rect = computeInitialWindowRect(current.length);
      const nextWin: FloatingWindowRecord = {
        id: newId,
        kind: "single",
        frames: [{ frame, meta }],
        rect,
        zIndex: BASE_Z_INDEX + current.length,
        maximized: false,
        restoreRect: null,
        flashSeq: 0,
        rejectSeq: 0,
      };
      setWindows((prev) => normalizeZOrder([...prev, nextWin], newId));
    },
    [onNotify],
  );

  const closeWindow = useCallback(
    (winId: string) => {
      const cur = windowsRef.current;
      const willEmpty = cur.length === 1 && cur[0].id === winId;
      setWindows((prev) => normalizeZOrder(prev.filter((w) => w.id !== winId)));
      if (willEmpty) restoreFocusToTable();
    },
    [restoreFocusToTable],
  );

  const closeTopWindow = useCallback(() => {
    const cur = windowsRef.current;
    if (cur.length === 0) return;
    const top = cur.reduce((best, w) => (w.zIndex >= best.zIndex ? w : best), cur[0]);
    closeWindow(top.id);
  }, [closeWindow]);

  const closeAllWindows = useCallback(
    (clearCache = false) => {
      clearMagnet();
      if (clearCache) clearFrameDetailCache();
      setWindows((prev) => (prev.length === 0 ? prev : []));
    },
    [clearMagnet],
  );

  /** 支持单窗 + 单窗合并为 2 列对比窗，以及单窗并入 2~3 列已有对比窗 */
  const mergeWindows = useCallback(
    (sourceId: string, targetId: string): boolean => {
      const cur = windowsRef.current;
      const src = cur.find((w) => w.id === sourceId);
      const tgt = cur.find((w) => w.id === targetId);
      if (!src || !tgt || src.kind !== "single") return false;

      if (tgt.kind === "single") {
        const mergedFrames = [...tgt.frames];
        for (const item of src.frames) {
          if (!mergedFrames.some((f) => f.frame === item.frame)) mergedFrames.push(item);
        }
        const newId = `cmp-${++winSeqRef.current}`;
        const mergedWin: FloatingWindowRecord = {
          id: newId,
          kind: "compare",
          frames: mergedFrames,
          rect: computeMergedCompareRect(tgt.rect),
          zIndex: BASE_Z_INDEX + cur.length,
          maximized: false,
          restoreRect: null,
          flashSeq: 0,
          rejectSeq: 0,
        };
        setWindows((prev) => {
          const rest = prev.filter((w) => w.id !== sourceId && w.id !== targetId);
          return normalizeZOrder([...rest, mergedWin], newId);
        });
        onNotify(`已合并 #${tgt.frames[0].frame} 与 #${src.frames[0].frame} 进行并排对比`, "success");
        return true;
      }

      if (tgt.kind === "compare" && tgt.frames.length < MAX_COMPARE_FRAMES) {
        const nextFrames = [...tgt.frames];
        for (const item of src.frames) {
          if (!nextFrames.some((f) => f.frame === item.frame)) nextFrames.push(item);
        }
        const nextRect = tgt.maximized ? tgt.rect : computeExpandedCompareRect(tgt.rect);
        // 保持目标对比窗 id 不变，保留当前展开状态与开关配置
        setWindows((prev) => {
          const next = prev
            .filter((w) => w.id !== sourceId)
            .map((w) => (w.id === targetId ? { ...w, frames: nextFrames, rect: nextRect } : w));
          return normalizeZOrder(next, targetId);
        });
        onNotify(`已并入第 ${nextFrames.length} 列（#${src.frames[0].frame}）`, "success");
        return true;
      }

      return false;
    },
    [onNotify],
  );

  /** 将对比窗中指定帧拆出为独立 3:2 单窗；若仅剩 1 列则自动原地还原为单窗 */
  const splitColumn = useCallback(
    (winId: string, frame: number, dropPoint?: DropPoint) => {
      const cur = windowsRef.current;
      const win = cur.find((w) => w.id === winId);
      if (!win || win.kind !== "compare") return;

      const extracted = win.frames.find((f) => f.frame === frame);
      if (!extracted) return;
      const remaining = win.frames.filter((f) => f.frame !== frame);

      const existingSingles = cur.filter((w) => w.kind === "single").length;
      const netAddedSingles = remaining.length === 1 ? 2 : 1;
      if (existingSingles + netAddedSingles > MAX_SINGLE_WINDOWS) {
        onNotify("单窗数量已达上限（8 个），请先关闭部分窗口后再拆分", "warn");
        return;
      }

      const detachedId = `fw-${++winSeqRef.current}`;
      const detachedRect = dropPoint
        ? computeSingleRectAtPoint(dropPoint)
        : computeRestoredSingleRect(win.rect, 2);
      const detachedWin: FloatingWindowRecord = {
        id: detachedId,
        kind: "single",
        frames: [extracted],
        rect: detachedRect,
        zIndex: BASE_Z_INDEX + cur.length + 1,
        maximized: false,
        restoreRect: null,
        flashSeq: 0,
        rejectSeq: 0,
      };

      setWindows((prev) => {
        const nextList: FloatingWindowRecord[] = [];
        for (const w of prev) {
          if (w.id !== winId) {
            nextList.push(w);
            continue;
          }
          if (remaining.length >= 2) {
            nextList.push({ ...w, frames: remaining });
          } else if (remaining.length === 1) {
            // 剩 1 列自动还原为 3:2 单窗，复用内存帧缓存零闪烁
            nextList.push({
              id: `fw-${++winSeqRef.current}`,
              kind: "single",
              frames: remaining,
              rect: computeRestoredSingleRect(w.rect, 0),
              zIndex: w.zIndex,
              maximized: false,
              restoreRect: null,
              flashSeq: 0,
              rejectSeq: 0,
            });
          }
        }
        nextList.push(detachedWin);
        return normalizeZOrder(nextList, detachedId);
      });
      onNotify(`已将 #${frame} 拆分为独立浮窗`, "info");
    },
    [onNotify],
  );

  /** 将对比窗内全部列还原为按 28px 级联展开的独立 3:2 单窗 */
  const splitAllColumns = useCallback(
    (winId: string) => {
      const cur = windowsRef.current;
      const win = cur.find((w) => w.id === winId);
      if (!win || win.kind !== "compare") return;

      const existingSingles = cur.filter((w) => w.kind === "single").length;
      if (existingSingles + win.frames.length > MAX_SINGLE_WINDOWS) {
        onNotify("单窗数量已达上限（8 个），请先关闭部分窗口后再拆分", "warn");
        return;
      }

      const spawned: FloatingWindowRecord[] = win.frames.map((item, idx) => ({
        id: `fw-${++winSeqRef.current}`,
        kind: "single",
        frames: [item],
        rect: computeRestoredSingleRect(win.rect, idx),
        zIndex: BASE_Z_INDEX + cur.length + idx,
        maximized: false,
        restoreRect: null,
        flashSeq: 0,
        rejectSeq: 0,
      }));
      const topId = spawned[spawned.length - 1]?.id;

      setWindows((prev) => {
        const rest = prev.filter((w) => w.id !== winId);
        return normalizeZOrder([...rest, ...spawned], topId);
      });
      onNotify(`已将 ${win.frames.length} 条信令拆分为独立浮窗`, "info");
    },
    [onNotify],
  );

  const handleDragMove = useCallback(
    (winId: string, liveRect: WindowRect) => {
      const hit = evaluateMagnetTarget(winId, liveRect, windowsRef.current);
      updateMagnet(hit);
      onDragMove?.(winId, liveRect);
    },
    [updateMagnet, onDragMove],
  );

  const handleDragEnd = useCallback(
    (winId: string, liveRect: WindowRect, startRect: WindowRect): DragEndResult => {
      const hit = evaluateMagnetTarget(winId, liveRect, windowsRef.current);
      clearMagnet();
      if (!hit) {
        onDragEnd?.(winId, liveRect, startRect);
        return "none";
      }
      if (hit.rejectFull) {
        setWindows((prev) =>
          prev.map((w) => (w.id === winId ? { ...w, rejectSeq: w.rejectSeq + 1 } : w)),
        );
        onNotify("最多对比 4 条信令", "warn");
        return "rejected";
      }
      const ok = mergeWindows(winId, hit.targetId);
      return ok ? "merged" : "none";
    },
    [clearMagnet, mergeWindows, onDragEnd, onNotify],
  );

  const updateRect = useCallback((winId: string, rect: WindowRect) => {
    setWindows((prev) => prev.map((w) => (w.id === winId ? { ...w, rect } : w)));
  }, []);

  const toggleMaximize = useCallback((winId: string) => {
    setWindows((prev) =>
      normalizeZOrder(
        prev.map((w) => {
          if (w.id !== winId) return w;
          const { minW, minH } = getMinSizeForKind(w.kind);
          if (!w.maximized) {
            return {
              ...w,
              maximized: true,
              restoreRect: w.rect,
              rect: computeMaximizedRect(minW, minH),
            };
          }
          return {
            ...w,
            maximized: false,
            rect: clampRectToViewport(w.restoreRect ?? computeInitialWindowRect(0), minW, minH),
            restoreRect: null,
          };
        }),
        winId,
      ),
    );
  }, []);

  const updateFrameMeta = useCallback((winId: string, frame: number, meta: FrameWindowMeta) => {
    setWindows((prev) =>
      prev.map((w) => {
        if (w.id !== winId) return w;
        return {
          ...w,
          frames: w.frames.map((item) =>
            item.frame === frame ? { ...item, meta: { ...item.meta, ...meta } } : item,
          ),
        };
      }),
    );
  }, []);

  // 接入全局浮层栈：有任意浮窗打开时按 Esc 仅关闭最上层浮窗，且让位给窗内子弹窗/右键菜单
  const hasOpenWindows = windows.length > 0;
  useEffect(() => {
    if (!hasOpenWindows) return;
    const oid = pushOverlay();
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopOverlay(oid)) {
        e.stopPropagation();
        closeTopWindow();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      popOverlay(oid);
    };
  }, [hasOpenWindows, closeTopWindow]);

  // 宿主窗口缩放时钳制所有浮窗边界（最大化窗自动贴合新视口）
  useEffect(() => {
    if (!hasOpenWindows) return;
    const onResize = () => {
      setWindows((prev) =>
        prev.map((w) => {
          const { minW, minH } = getMinSizeForKind(w.kind);
          return w.maximized
            ? { ...w, rect: computeMaximizedRect(minW, minH) }
            : { ...w, rect: clampRectToViewport(w.rect, minW, minH) };
        }),
      );
    };
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, [hasOpenWindows]);

  const topWindowId = useMemo(() => {
    if (windows.length === 0) return null;
    return windows.reduce((best, w) => (w.zIndex >= best.zIndex ? w : best), windows[0]).id;
  }, [windows]);

  const ctxValue = useMemo<WindowManagerContextValue>(
    () => ({
      windows,
      hasOpenWindows,
      openFrame,
      bringToFront,
      closeWindow,
      closeAllWindows,
      updateRect,
      toggleMaximize,
      updateFrameMeta,
      splitColumn,
      splitAllColumns,
    }),
    [
      windows,
      hasOpenWindows,
      openFrame,
      bringToFront,
      closeWindow,
      closeAllWindows,
      updateRect,
      toggleMaximize,
      updateFrameMeta,
      splitColumn,
      splitAllColumns,
    ],
  );

  return (
    <WindowManagerContext.Provider value={ctxValue}>
      {children}
      {typeof document !== "undefined" &&
        createPortal(
          <div className="fixed inset-0 pointer-events-none z-40 isolate">
            <AnimatePresence>
              {windows.map((win) =>
                win.kind === "compare" ? (
                  <CompareWindow
                    key={win.id}
                    win={win}
                    isTop={win.id === topWindowId}
                    magnet={magnet}
                    onFocus={() => bringToFront(win.id)}
                    onClose={() => closeWindow(win.id)}
                    onToggleMaximize={() => toggleMaximize(win.id)}
                    onCommitRect={(r) => updateRect(win.id, r)}
                    onMetaResolved={(f, m) => updateFrameMeta(win.id, f, m)}
                    onSplitColumn={(f, pt) => splitColumn(win.id, f, pt)}
                    onSplitAll={() => splitAllColumns(win.id)}
                    onNotify={onNotify}
                  />
                ) : (
                  <FloatingWindow
                    key={win.id}
                    win={win}
                    isTop={win.id === topWindowId}
                    magnet={magnet}
                    onFocus={() => bringToFront(win.id)}
                    onClose={() => closeWindow(win.id)}
                    onToggleMaximize={() => toggleMaximize(win.id)}
                    onCommitRect={(r) => updateRect(win.id, r)}
                    onMetaResolved={(f, m) => updateFrameMeta(win.id, f, m)}
                    onDragMove={handleDragMove}
                    onDragEnd={handleDragEnd}
                    onNotify={onNotify}
                  />
                ),
              )}
            </AnimatePresence>
          </div>,
          document.body,
        )}
    </WindowManagerContext.Provider>
  );
}
