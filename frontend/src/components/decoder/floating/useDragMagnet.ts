import { useCallback, useRef, useState } from "react";
import {
  type FloatingWindowRecord,
  MAGNET_DISTANCE_PX,
  MAGNET_OVERLAP_RATIO,
  MAX_COMPARE_FRAMES,
  MAX_TILT_DEG,
  type MagnetPreviewState,
  type WindowRect,
} from "./types.ts";

/** 磁吸纯函数几何判定：单窗可并入单窗或 2~3 列对比窗；>=4 列标记 rejectFull=true */
export function evaluateMagnetTarget(
  sourceId: string,
  sourceRect: WindowRect,
  windows: FloatingWindowRecord[],
): MagnetPreviewState | null {
  const sourceWin = windows.find((w) => w.id === sourceId);
  if (!sourceWin || sourceWin.kind !== "single") return null;

  const srcArea = Math.max(1, sourceRect.w * sourceRect.h);
  let best: {
    win: FloatingWindowRecord;
    rejectFull: boolean;
    overlapArea: number;
    dist: number;
  } | null = null;

  for (const cand of windows) {
    if (cand.id === sourceId) continue;

    const rejectFull = cand.kind === "compare" && cand.frames.length >= MAX_COMPARE_FRAMES;

    const b = cand.rect;
    const dx = Math.max(0, Math.max(sourceRect.x - (b.x + b.w), b.x - (sourceRect.x + sourceRect.w)));
    const dy = Math.max(0, Math.max(sourceRect.y - (b.y + b.h), b.y - (sourceRect.y + sourceRect.h)));
    const dist = Math.hypot(dx, dy);

    const ox = Math.max(0, Math.min(sourceRect.x + sourceRect.w, b.x + b.w) - Math.max(sourceRect.x, b.x));
    const oy = Math.max(0, Math.min(sourceRect.y + sourceRect.h, b.y + b.h) - Math.max(sourceRect.y, b.y));
    const overlapArea = ox * oy;
    const overlapRatio = overlapArea / srcArea;

    if (dist >= MAGNET_DISTANCE_PX && overlapRatio <= MAGNET_OVERLAP_RATIO) continue;

    if (!best) {
      best = { win: cand, rejectFull, overlapArea, dist };
      continue;
    }

    const betterOverlap = overlapArea > best.overlapArea;
    const tiedOverlap = overlapArea === best.overlapArea;
    const betterDist = tiedOverlap && dist < best.dist;
    const betterZ = tiedOverlap && dist === best.dist && cand.zIndex > best.win.zIndex;

    if (betterOverlap || betterDist || betterZ) {
      best = { win: cand, rejectFull, overlapArea, dist };
    }
  }

  if (!best) return null;

  const srcCx = sourceRect.x + sourceRect.w / 2;
  const tgtCx = best.win.rect.x + best.win.rect.w / 2;
  const norm = Math.max(-1, Math.min(1, (srcCx - tgtCx) / Math.max(120, best.win.rect.w * 0.6)));
  // 0.2deg 离散步进，顺滑微倾且避免拖动每帧无谓重渲染
  const tiltDeg = Math.max(-MAX_TILT_DEG, Math.min(MAX_TILT_DEG, Math.round(norm * MAX_TILT_DEG * 5) / 5));

  return {
    sourceId,
    targetId: best.win.id,
    rejectFull: best.rejectFull,
    tiltDeg,
  };
}

/** 磁吸预告状态管理：仅在目标窗、拒收态或倾斜角步进变化时触发 React 状态更新 */
export function useDragMagnet() {
  const [magnet, setMagnet] = useState<MagnetPreviewState | null>(null);
  const magnetRef = useRef<MagnetPreviewState | null>(null);

  const updateMagnet = useCallback((next: MagnetPreviewState | null) => {
    const prev = magnetRef.current;
    if (
      prev === next ||
      (prev &&
        next &&
        prev.sourceId === next.sourceId &&
        prev.targetId === next.targetId &&
        prev.rejectFull === next.rejectFull &&
        prev.tiltDeg === next.tiltDeg)
    ) {
      return;
    }
    magnetRef.current = next;
    setMagnet(next);
  }, []);

  const clearMagnet = useCallback(() => {
    if (magnetRef.current !== null) {
      magnetRef.current = null;
      setMagnet(null);
    }
  }, []);

  return { magnet, magnetRef, updateMagnet, clearMagnet };
}
