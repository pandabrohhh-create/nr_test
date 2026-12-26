import { type PointerEvent as ReactPointerEvent, type RefObject, useCallback, useEffect, useRef } from "react";
import {
  CASCADE_STEP,
  type DropPoint,
  EDGE_SNAP_PX,
  type FloatingDragCallbacks,
  MAXIMIZE_MARGIN,
  MIN_COMPARE_HEIGHT,
  MIN_COMPARE_WIDTH,
  MIN_VISIBLE_X,
  MIN_WINDOW_HEIGHT,
  MIN_WINDOW_WIDTH,
  type ResizeDirection,
  type WindowRect,
} from "./types";

const DRAG_THRESHOLD_PX = 5;

function getViewport(): { vw: number; vh: number } {
  if (typeof window === "undefined") return { vw: 1280, vh: 820 };
  return { vw: Math.max(320, window.innerWidth), vh: Math.max(320, window.innerHeight) };
}

function computeSingleWindowSize(): { w: number; h: number; vw: number; vh: number } {
  const { vw, vh } = getViewport();
  const maxW = Math.max(MIN_WINDOW_WIDTH, vw - MAXIMIZE_MARGIN * 2);
  const maxH = Math.max(MIN_WINDOW_HEIGHT, vh - MAXIMIZE_MARGIN * 2);

  let w = Math.min(Math.round(vw * 0.6), 960);
  let h = Math.round(w / 1.5);

  if (w > maxW) {
    w = maxW;
    h = Math.round(w / 1.5);
  }
  if (h > maxH) {
    h = maxH;
    w = Math.min(maxW, Math.round(h * 1.5));
  }
  w = Math.min(maxW, Math.max(MIN_WINDOW_WIDTH, w));
  h = Math.min(maxH, Math.max(MIN_WINDOW_HEIGHT, h));
  return { w, h, vw, vh };
}

/** 计算严格 3:2 且适配视口边界的初始窗口尺寸与级联位置 */
export function computeInitialWindowRect(existingCount: number): WindowRect {
  const { w, h, vw, vh } = computeSingleWindowSize();

  const cx = Math.round((vw - w) / 2);
  const cy = Math.round((vh - h) / 2);
  const offset = existingCount * CASCADE_STEP;
  let x = cx + offset;
  let y = cy + offset;

  if (x + w > vw - MAXIMIZE_MARGIN || y + h > vh - MAXIMIZE_MARGIN) {
    const wrapIdx = existingCount % 6;
    x = MAXIMIZE_MARGIN + wrapIdx * CASCADE_STEP;
    y = MAXIMIZE_MARGIN + wrapIdx * CASCADE_STEP;
  }

  x = Math.max(MAXIMIZE_MARGIN, Math.min(x, Math.max(MAXIMIZE_MARGIN, vw - w - MAXIMIZE_MARGIN)));
  y = Math.max(MAXIMIZE_MARGIN, Math.min(y, Math.max(MAXIMIZE_MARGIN, vh - h - MAXIMIZE_MARGIN)));
  return { x, y, w, h };
}

/** 拖列头出窗拆列：以指针松手位置为参考生成 3:2 独立单窗并钳制在视口内 */
export function computeSingleRectAtPoint(dropPoint: DropPoint): WindowRect {
  const { w, h, vw, vh } = computeSingleWindowSize();
  const rawX = Math.round(dropPoint.x - w / 2);
  const rawY = Math.round(dropPoint.y - 32);
  const x = Math.max(MAXIMIZE_MARGIN, Math.min(rawX, Math.max(MAXIMIZE_MARGIN, vw - w - MAXIMIZE_MARGIN)));
  const y = Math.max(MAXIMIZE_MARGIN, Math.min(rawY, Math.max(MAXIMIZE_MARGIN, vh - h - MAXIMIZE_MARGIN)));
  return { x, y, w, h };
}

/** 拆列还原或全部拆分：以原对比窗区域为起点按级联偏移还原 3:2 单窗并钳制在视口内 */
export function computeRestoredSingleRect(originRect: WindowRect, cascadeIndex = 0): WindowRect {
  const { w, h, vw, vh } = computeSingleWindowSize();
  const offset = cascadeIndex * CASCADE_STEP;
  let x = Math.round(originRect.x) + offset;
  let y = Math.round(originRect.y) + offset;
  if (x + w > vw - MAXIMIZE_MARGIN || y + h > vh - MAXIMIZE_MARGIN) {
    const wrap = cascadeIndex % 6;
    x = MAXIMIZE_MARGIN + wrap * CASCADE_STEP;
    y = MAXIMIZE_MARGIN + wrap * CASCADE_STEP;
  }
  x = Math.max(MAXIMIZE_MARGIN, Math.min(x, Math.max(MAXIMIZE_MARGIN, vw - w - MAXIMIZE_MARGIN)));
  y = Math.max(MAXIMIZE_MARGIN, Math.min(y, Math.max(MAXIMIZE_MARGIN, vh - h - MAXIMIZE_MARGIN)));
  return { x, y, w, h };
}

/** 计算两列合并对比窗的几何坐标：以目标窗坐标为基准并按视口边界钳制 */
export function computeMergedCompareRect(targetRect: WindowRect): WindowRect {
  const { vw, vh } = getViewport();
  const maxW = Math.max(MIN_WINDOW_WIDTH, vw - 24);
  const maxH = Math.max(MIN_WINDOW_HEIGHT, vh - MAXIMIZE_MARGIN * 2);
  const minW = Math.min(MIN_COMPARE_WIDTH, maxW);
  const minH = Math.min(360, maxH);

  const desiredW = Math.min(Math.round(vw * 0.88), 1180);
  const w = Math.max(minW, Math.min(maxW, desiredW));
  const h = Math.max(minH, Math.min(maxH, Math.round(targetRect.h)));

  const x = Math.max(12, Math.min(Math.round(targetRect.x), Math.max(12, vw - w - 12)));
  const y = Math.max(MAXIMIZE_MARGIN, Math.min(Math.round(targetRect.y), Math.max(MAXIMIZE_MARGIN, vh - h - MAXIMIZE_MARGIN)));
  return { x, y, w, h };
}

/** 第 3/4 列并入已有对比窗时平滑扩展宽度并钳制在视口内 */
export function computeExpandedCompareRect(currentRect: WindowRect): WindowRect {
  const { vw, vh } = getViewport();
  const maxW = Math.max(MIN_WINDOW_WIDTH, vw - 24);
  const maxH = Math.max(MIN_WINDOW_HEIGHT, vh - MAXIMIZE_MARGIN * 2);
  const targetW = Math.min(maxW, Math.min(Math.round(vw * 0.88), 1180));
  const w = Math.min(maxW, Math.max(Math.round(currentRect.w), targetW));
  const h = Math.min(maxH, Math.max(MIN_COMPARE_HEIGHT, Math.round(currentRect.h)));
  const x = Math.max(12, Math.min(Math.round(currentRect.x), Math.max(12, vw - w - 12)));
  const y = Math.max(MAXIMIZE_MARGIN, Math.min(Math.round(currentRect.y), Math.max(MAXIMIZE_MARGIN, vh - h - MAXIMIZE_MARGIN)));
  return { x, y, w, h };
}

export function computeMaximizedRect(minW = MIN_WINDOW_WIDTH, minH = MIN_WINDOW_HEIGHT): WindowRect {
  const { vw, vh } = getViewport();
  return {
    x: MAXIMIZE_MARGIN,
    y: MAXIMIZE_MARGIN,
    w: Math.max(Math.min(minW, vw - MAXIMIZE_MARGIN * 2), vw - MAXIMIZE_MARGIN * 2),
    h: Math.max(Math.min(minH, vh - MAXIMIZE_MARGIN * 2), vh - MAXIMIZE_MARGIN * 2),
  };
}

/** 拖拽钳制：保证标题栏顶部 >= 0 且至少 80px 水平可见，松手时 12px 边缘吸附 */
export function clampDragRect(
  rect: WindowRect,
  snapEdges: boolean,
  minWidth = MIN_WINDOW_WIDTH,
  minHeight = MIN_WINDOW_HEIGHT,
): WindowRect {
  const { vw, vh } = getViewport();
  const effMinW = Math.min(minWidth, vw);
  const effMinH = Math.min(minHeight, vh);
  const w = Math.min(vw, Math.max(effMinW, Math.round(rect.w)));
  const h = Math.min(vh, Math.max(effMinH, Math.round(rect.h)));
  let x = Math.round(rect.x);
  let y = Math.round(rect.y);

  if (snapEdges) {
    if (Math.abs(x) <= EDGE_SNAP_PX) x = 0;
    else if (Math.abs(x + w - vw) <= EDGE_SNAP_PX) x = vw - w;

    if (Math.abs(y) <= EDGE_SNAP_PX) y = 0;
    else if (Math.abs(y + h - vh) <= EDGE_SNAP_PX) y = Math.max(0, vh - h);
  }

  const minX = MIN_VISIBLE_X - w;
  const maxX = vw - MIN_VISIBLE_X;
  const maxY = Math.max(0, vh - 48);

  x = Math.max(minX, Math.min(maxX, x));
  y = Math.max(0, Math.min(maxY, y));
  return { x, y, w, h };
}

export function clampRectToViewport(
  rect: WindowRect,
  minWidth = MIN_WINDOW_WIDTH,
  minHeight = MIN_WINDOW_HEIGHT,
): WindowRect {
  return clampDragRect(rect, false, minWidth, minHeight);
}

/** 八向边角缩放计算：不小于最小宽高，最大不超视口 */
export function computeResizedRect(
  start: WindowRect,
  dir: ResizeDirection,
  dx: number,
  dy: number,
  minWidth = MIN_WINDOW_WIDTH,
  minHeight = MIN_WINDOW_HEIGHT,
): WindowRect {
  const { vw, vh } = getViewport();
  const effMinW = Math.min(minWidth, vw);
  const effMinH = Math.min(minHeight, vh);
  let { x, y, w, h } = start;

  if (dir.includes("e")) {
    const maxW = Math.max(effMinW, Math.min(vw, vw - start.x));
    w = Math.max(effMinW, Math.min(maxW, Math.round(start.w + dx)));
  }
  if (dir.includes("w")) {
    const right = start.x + start.w;
    const maxW = Math.max(effMinW, Math.min(vw, right));
    w = Math.max(effMinW, Math.min(maxW, Math.round(start.w - dx)));
    x = right - w;
  }
  if (dir.includes("s")) {
    const maxH = Math.max(effMinH, Math.min(vh, vh - start.y));
    h = Math.max(effMinH, Math.min(maxH, Math.round(start.h + dy)));
  }
  if (dir.includes("n")) {
    const bottom = start.y + start.h;
    const maxH = Math.max(effMinH, Math.min(vh, bottom));
    h = Math.max(effMinH, Math.min(maxH, Math.round(start.h - dy)));
    y = Math.max(0, bottom - h);
    h = bottom - y;
  }
  return { x: Math.round(x), y: Math.round(y), w: Math.round(w), h: Math.round(h) };
}

export function getMinSizeForKind(kind: "single" | "compare"): { minW: number; minH: number } {
  return kind === "compare"
    ? { minW: MIN_COMPARE_WIDTH, minH: MIN_COMPARE_HEIGHT }
    : { minW: MIN_WINDOW_WIDTH, minH: MIN_WINDOW_HEIGHT };
}

const RESIZE_CURSORS: Record<ResizeDirection, string> = {
  n: "ns-resize",
  s: "ns-resize",
  e: "ew-resize",
  w: "ew-resize",
  ne: "nesw-resize",
  sw: "nesw-resize",
  nw: "nwse-resize",
  se: "nwse-resize",
};

/** rAF 节流直接驱动 DOM transform / 尺寸，松手优先判定磁吸结果（merged / rejected / none） */
export function useWindowGeometry({
  winId,
  rect,
  maximized,
  minWidth = MIN_WINDOW_WIDTH,
  minHeight = MIN_WINDOW_HEIGHT,
  frameRef,
  onFocus,
  onCommitRect,
  onDragMove,
  onDragEnd,
}: {
  winId: string;
  rect: WindowRect;
  maximized: boolean;
  minWidth?: number;
  minHeight?: number;
  frameRef: RefObject<HTMLDivElement | null>;
  onFocus: () => void;
  onCommitRect: (rect: WindowRect) => void;
} & FloatingDragCallbacks) {
  const rectRef = useRef(rect);
  rectRef.current = rect;
  const cleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      cleanupRef.current?.();
      cleanupRef.current = null;
    };
  }, []);

  const applyDomRect = useCallback(
    (next: WindowRect) => {
      const el = frameRef.current;
      if (!el) return;
      el.style.transform = `translate3d(${next.x}px, ${next.y}px, 0)`;
      el.style.width = `${next.w}px`;
      el.style.height = `${next.h}px`;
    },
    [frameRef],
  );

  const startDrag = useCallback(
    (e: ReactPointerEvent<HTMLElement>) => {
      if (e.button !== 0 || maximized) return;
      onFocus();
      e.preventDefault();
      cleanupRef.current?.();

      const startX = e.clientX;
      const startY = e.clientY;
      const startRect = { ...rectRef.current };
      let liveRect = startRect;
      let moved = false;
      let rafId = 0;

      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = "grabbing";

      const onMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startX;
        const dy = ev.clientY - startY;
        if (!moved && Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
        moved = true;
        liveRect = clampDragRect(
          { x: startRect.x + dx, y: startRect.y + dy, w: startRect.w, h: startRect.h },
          false,
          minWidth,
          minHeight,
        );
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            applyDomRect(liveRect);
            onDragMove?.(winId, liveRect);
          });
        }
      };

      const finish = () => {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", finish);
        window.removeEventListener("pointercancel", finish);
        cleanupRef.current = null;

        if (!moved) return;

        const outcome = onDragEnd?.(winId, liveRect, startRect) ?? "none";
        if (outcome === "merged") {
          return;
        }
        if (outcome === "rejected") {
          const safeBack = clampDragRect(startRect, false, minWidth, minHeight);
          applyDomRect(safeBack);
          onCommitRect(safeBack);
          return;
        }
        const snapped = clampDragRect(liveRect, true, minWidth, minHeight);
        applyDomRect(snapped);
        onCommitRect(snapped);
      };

      cleanupRef.current = () => {
        if (rafId) window.cancelAnimationFrame(rafId);
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", finish);
        window.removeEventListener("pointercancel", finish);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", finish);
      window.addEventListener("pointercancel", finish);
    },
    [winId, maximized, minWidth, minHeight, onFocus, applyDomRect, onCommitRect, onDragMove, onDragEnd],
  );

  const startResize = useCallback(
    (dir: ResizeDirection, e: ReactPointerEvent<HTMLElement>) => {
      if (e.button !== 0 || maximized) return;
      onFocus();
      e.preventDefault();
      e.stopPropagation();
      cleanupRef.current?.();

      const startX = e.clientX;
      const startY = e.clientY;
      const startRect = { ...rectRef.current };
      let liveRect = startRect;
      let rafId = 0;

      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = RESIZE_CURSORS[dir];

      const onMove = (ev: PointerEvent) => {
        liveRect = computeResizedRect(
          startRect,
          dir,
          ev.clientX - startX,
          ev.clientY - startY,
          minWidth,
          minHeight,
        );
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            applyDomRect(liveRect);
          });
        }
      };

      const finish = () => {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", finish);
        window.removeEventListener("pointercancel", finish);
        cleanupRef.current = null;

        applyDomRect(liveRect);
        onCommitRect(liveRect);
      };

      cleanupRef.current = () => {
        if (rafId) window.cancelAnimationFrame(rafId);
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", finish);
        window.removeEventListener("pointercancel", finish);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", finish);
      window.addEventListener("pointercancel", finish);
    },
    [maximized, minWidth, minHeight, onFocus, applyDomRect, onCommitRect],
  );

  return { startDrag, startResize };
}
