import {
  type PointerEvent as ReactPointerEvent,
  type RefObject,
  memo,
  useCallback,
  useEffect,
  useRef,
  useState,
} from "react";
import { createPortal } from "react-dom";
import { ArrowUpRight, GripVertical } from "lucide-react";
import type { DecoderFrameDetailResponse } from "../../../api/types";
import { cn } from "../../ui/primitives";
import { directionTone } from "../decoderUtils";
import {
  DETACH_OUTSIDE_PX,
  type DropPoint,
  type FrameWindowItem,
  MIN_COMPARE_COL_WIDTH,
} from "./types";

const DETACH_START_PX = 8;
const MIN_PATH_COL_WIDTH = 200;
const MAX_PATH_COL_WIDTH = 480;

interface DetachDragState {
  frame: number;
  title: string;
  direction: string;
  willDetach: boolean;
  initX: number;
  initY: number;
}

export const CompareColumnHeader = memo(function CompareColumnHeader({
  winFrameRef,
  frames,
  detailsMap,
  colWidths,
  pathColWidth,
  visibleRowCount,
  reducedMotion,
  onSplitColumn,
  onChangeColWidths,
  onResetColWidths,
  onChangePathColWidth,
  onResetPathColWidth,
  onCopy,
}: {
  winFrameRef: RefObject<HTMLDivElement | null>;
  frames: FrameWindowItem[];
  detailsMap: Record<number, DecoderFrameDetailResponse>;
  colWidths: number[];
  pathColWidth: number;
  visibleRowCount: number;
  reducedMotion: boolean;
  onSplitColumn: (frame: number, dropPoint?: DropPoint) => void;
  onChangeColWidths: (next: number[]) => void;
  onResetColWidths: () => void;
  onChangePathColWidth: (next: number) => void;
  onResetPathColWidth: () => void;
  onCopy: (text: string, label: string) => void;
}) {
  const [detachDrag, setDetachDrag] = useState<DetachDragState | null>(null);
  const previewRef = useRef<HTMLDivElement | null>(null);
  const cleanupRef = useRef<(() => void) | null>(null);

  useEffect(() => {
    return () => {
      cleanupRef.current?.();
      cleanupRef.current = null;
    };
  }, []);

  const startColumnDetach = useCallback(
    (
      e: ReactPointerEvent<HTMLDivElement>,
      frame: number,
      title: string,
      direction: string,
    ) => {
      if (e.button !== 0) return;
      if ((e.target as HTMLElement).closest("button, [data-col-divider='true']")) return;
      e.stopPropagation();
      cleanupRef.current?.();

      const startX = e.clientX;
      const startY = e.clientY;
      let active = false;
      let willDetach = false;
      let liveX = startX;
      let liveY = startY;
      let rafId = 0;

      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;

      const updatePreviewPos = () => {
        const el = previewRef.current;
        if (el) {
          el.style.transform = `translate3d(${Math.round(liveX + 14)}px, ${Math.round(liveY + 14)}px, 0)`;
        }
      };

      const onMove = (ev: PointerEvent) => {
        liveX = ev.clientX;
        liveY = ev.clientY;
        if (!active) {
          if (Math.hypot(liveX - startX, liveY - startY) < DETACH_START_PX) return;
          active = true;
          document.body.style.userSelect = "none";
          document.body.style.cursor = "grabbing";
          setDetachDrag({
            frame,
            title,
            direction,
            willDetach: false,
            initX: liveX + 14,
            initY: liveY + 14,
          });
        }

        const hostRect = winFrameRef.current?.getBoundingClientRect();
        let nextDetach = false;
        if (hostRect) {
          const outX = Math.max(0, hostRect.left - liveX, liveX - hostRect.right);
          const outY = Math.max(0, hostRect.top - liveY, liveY - hostRect.bottom);
          nextDetach = Math.hypot(outX, outY) > DETACH_OUTSIDE_PX;
        }
        if (nextDetach !== willDetach) {
          willDetach = nextDetach;
          setDetachDrag((prev) => (prev ? { ...prev, willDetach } : prev));
        }
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            updatePreviewPos();
          });
        }
      };

      const finish = (cancelled: boolean) => {
        if (rafId) {
          window.cancelAnimationFrame(rafId);
          rafId = 0;
        }
        if (active) {
          document.body.style.userSelect = prevSelect;
          document.body.style.cursor = prevCursor;
        }
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onCancel);
        cleanupRef.current = null;
        setDetachDrag(null);

        if (!cancelled && active && willDetach) {
          onSplitColumn(frame, { x: liveX, y: liveY });
        }
      };

      const onUp = () => finish(false);
      const onCancel = () => finish(true);

      cleanupRef.current = () => finish(true);
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onCancel);
    },
    [winFrameRef, onSplitColumn],
  );

  const startDividerResize = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>, leftIdx: number) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      cleanupRef.current?.();

      const startX = e.clientX;
      const startWidths = [...colWidths];
      let liveWidths = startWidths;
      let rafId = 0;

      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = "col-resize";

      const onMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startX;
        const leftStart = startWidths[leftIdx] ?? MIN_COMPARE_COL_WIDTH;
        const rightStart = startWidths[leftIdx + 1] ?? MIN_COMPARE_COL_WIDTH;
        const nextLeft = Math.max(MIN_COMPARE_COL_WIDTH, Math.round(leftStart + dx));
        const consumed = nextLeft - leftStart;
        const nextRight = Math.max(MIN_COMPARE_COL_WIDTH, Math.round(rightStart - consumed));
        const next = [...startWidths];
        next[leftIdx] = nextLeft;
        next[leftIdx + 1] = nextRight;
        liveWidths = next;
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            onChangeColWidths(liveWidths);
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
        onChangeColWidths(liveWidths);
      };

      cleanupRef.current = finish;
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", finish);
      window.addEventListener("pointercancel", finish);
    },
    [colWidths, onChangeColWidths],
  );

  const startPathColResize = useCallback(
    (e: ReactPointerEvent<HTMLDivElement>) => {
      if (e.button !== 0) return;
      e.preventDefault();
      e.stopPropagation();
      cleanupRef.current?.();

      const startX = e.clientX;
      const startW = pathColWidth;
      let liveW = startW;
      let rafId = 0;

      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = "col-resize";

      const onMove = (ev: PointerEvent) => {
        liveW = Math.max(MIN_PATH_COL_WIDTH, Math.min(MAX_PATH_COL_WIDTH, Math.round(startW + (ev.clientX - startX))));
        if (!rafId) {
          rafId = window.requestAnimationFrame(() => {
            rafId = 0;
            onChangePathColWidth(liveW);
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
        onChangePathColWidth(liveW);
      };

      cleanupRef.current = finish;
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", finish);
      window.addEventListener("pointercancel", finish);
    },
    [pathColWidth, onChangePathColWidth],
  );

  const totalWidth = pathColWidth + colWidths.reduce((sum, w) => sum + w, 0);

  return (
    <>
      <div
        style={{ width: totalWidth, minWidth: "100%" }}
        className="flex items-stretch border-b border-[#E6EBEE] bg-white select-none"
      >
        {/* 左上角双向粘性字段路径头（右边缘支持 200~480px 拖拽调宽，双击恢复默认） */}
        <div
          style={{ width: pathColWidth }}
          className="sticky left-0 z-30 shrink-0 px-3.5 py-2 border-r border-[#E6EBEE] bg-[#F7F9F9] flex items-center justify-between gap-2"
        >
          <span className="text-[12px] font-bold text-[#536471] truncate">字段路径（IE）</span>
          <span className="text-[11px] text-[#8B98A5] tabular-nums shrink-0">{visibleRowCount} 行</span>
          <div
            data-col-divider="true"
            role="separator"
            aria-orientation="vertical"
            aria-label="拖动调整左侧字段路径列宽（双击恢复默认）"
            title="拖动调整字段路径列宽（200~480px），双击恢复默认"
            onPointerDown={startPathColResize}
            onDoubleClick={(e) => {
              e.stopPropagation();
              onResetPathColWidth();
            }}
            className="absolute top-0 bottom-0 -right-1 w-2 z-30 cursor-col-resize group/pdiv flex justify-center"
          >
            <div className="h-full w-[2px] bg-transparent group-hover/pdiv:bg-[#1D9BF0] transition-colors duration-[160ms]" />
          </div>
        </div>

        {/* 各对比帧列身份头 + 拆出按钮 + 列分隔拖拽手柄 */}
        {frames.map((item, idx) => {
          const det = detailsMap[item.frame];
          const dir = det?.row_meta?.direction || item.meta?.direction || "";
          const msg = det?.msg_types || det?.row_meta?.message || item.meta?.message || `第 #${item.frame} 帧`;
          const rnti = det?.row_meta?.c_rnti || item.meta?.c_rnti || "";
          const imsi = det?.row_meta?.imsi || item.meta?.imsi || "";
          const dirStyle = directionTone(dir);
          const isDetachingThis = detachDrag?.frame === item.frame && detachDrag.willDetach;
          const colW = colWidths[idx] ?? MIN_COMPARE_COL_WIDTH;

          return (
            <div
              key={item.frame}
              data-compare-col-idx={idx}
              style={{ width: colW }}
              onPointerDown={(e) => startColumnDetach(e, item.frame, msg, dir)}
              title="按住列头拖出窗口外 > 80px 可拆为独立浮窗"
              className={cn(
                "relative shrink-0 px-3 py-2 flex flex-col gap-1 border-r border-[#EFF3F4] cursor-grab active:cursor-grabbing transition-[opacity,background-color] duration-[160ms]",
                isDetachingThis
                  ? "opacity-45 bg-[rgba(29,155,240,0.06)] outline-2 outline-dashed -outline-offset-2 outline-[#1D9BF0]"
                  : "bg-white hover:bg-[#F7F9F9]/60",
              )}
            >
              <div className="flex items-center gap-1.5 min-w-0">
                <GripVertical className="h-3.5 w-3.5 text-[#CBD5E1] shrink-0" aria-hidden="true" />
                {dir && (
                  <span
                    className={cn(
                      "inline-flex px-1.5 py-0 rounded-full text-[10.5px] font-semibold leading-[18px] whitespace-nowrap shrink-0",
                      dirStyle.bg,
                      dirStyle.text,
                    )}
                  >
                    {dir}
                  </span>
                )}
                <span className="text-[12.5px] font-extrabold text-[#0F1419] truncate min-w-0 flex-1" title={msg}>
                  {msg}
                </span>
                <span className="px-1.5 py-0 rounded-full bg-[#F7F9F9] border border-[#E6EBEE] font-mono-code text-[11px] font-bold text-[#1A8CD8] tabular-nums shrink-0">
                  #{item.frame}
                </span>
                <button
                  type="button"
                  aria-label={`将第 ${item.frame} 帧拆出为独立浮窗`}
                  title="拆出为独立浮窗"
                  onPointerDown={(e) => e.stopPropagation()}
                  onClick={() => onSplitColumn(item.frame)}
                  className="p-1 rounded-full text-[#536471] hover:text-[#1D9BF0] hover:bg-[rgba(29,155,240,0.12)] cursor-pointer shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
                >
                  <ArrowUpRight className="h-3.5 w-3.5" />
                </button>
              </div>

              {(rnti || imsi) && (
                <div
                  className="flex items-center gap-1.5 flex-wrap min-w-0 pl-4"
                  onPointerDown={(e) => e.stopPropagation()}
                >
                  {rnti && (
                    <button
                      type="button"
                      onClick={() => onCopy(rnti, " C-RNTI")}
                      title={`点击复制 C-RNTI：${rnti}`}
                      className="inline-flex items-center gap-0.5 px-1.5 py-0 rounded-full bg-[#F7F9F9] border border-[#E6EBEE] hover:border-[#1D9BF0] font-mono-code text-[10.5px] text-[#0F1419] tabular-nums cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
                    >
                      <span className="text-[#536471]">R:</span>
                      <span className="font-semibold">{rnti}</span>
                    </button>
                  )}
                  {imsi && (
                    <button
                      type="button"
                      onClick={() => onCopy(imsi, " IMSI")}
                      title={`点击复制 IMSI：${imsi}`}
                      className="inline-flex items-center gap-0.5 px-1.5 py-0 rounded-full bg-[#F7F9F9] border border-[#E6EBEE] hover:border-[#1D9BF0] font-mono-code text-[10.5px] text-[#0F1419] tabular-nums cursor-pointer max-w-full truncate focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#1D9BF0]/45"
                    >
                      <span className="text-[#536471]">IMSI:</span>
                      <span className="font-semibold truncate">{imsi}</span>
                    </button>
                  )}
                </div>
              )}

              {/* 列间 8px 宽拖拽调宽手柄（双击重置均分） */}
              {idx < frames.length - 1 && (
                <div
                  data-col-divider="true"
                  role="separator"
                  aria-orientation="vertical"
                  aria-label="拖动调整相邻列宽（双击重置均分）"
                  title="拖动调整列宽（最小 220px），双击均分"
                  onPointerDown={(e) => startDividerResize(e, idx)}
                  onDoubleClick={(e) => {
                    e.stopPropagation();
                    onResetColWidths();
                  }}
                  className="absolute top-0 bottom-0 -right-1 w-2 z-20 cursor-col-resize group/div flex justify-center"
                >
                  <div className="h-full w-[2px] bg-transparent group-hover/div:bg-[#1D9BF0] transition-colors duration-[160ms]" />
                </div>
              )}
            </div>
          );
        })}
      </div>

      {/* 列头拖出迷你跟随预览胶囊（Portal + rAF transform，零全表重渲染） */}
      {detachDrag &&
        typeof document !== "undefined" &&
        createPortal(
          <div
            ref={previewRef}
            style={{
              position: "fixed",
              left: 0,
              top: 0,
              transform: `translate3d(${Math.round(detachDrag.initX)}px, ${Math.round(detachDrag.initY)}px, 0)`,
            }}
            className={cn(
              "pointer-events-none z-50 inline-flex items-center gap-2 px-3.5 py-2 rounded-full border shadow-[0_12px_30px_rgba(15,20,25,0.18)] text-[12.5px] font-bold whitespace-nowrap",
              !reducedMotion && "transition-[background-color,border-color,color] duration-[160ms]",
              detachDrag.willDetach
                ? "bg-[#1D9BF0] border-[#1D9BF0] text-white"
                : "bg-white/95 border-[#E6EBEE] text-[#0F1419]",
            )}
          >
            <ArrowUpRight className="h-3.5 w-3.5 shrink-0" />
            <span className="max-w-[180px] truncate">{detachDrag.title}</span>
            <span className="font-mono-code tabular-nums opacity-90">#{detachDrag.frame}</span>
            <span
              className={cn(
                "px-2 py-0 rounded-full text-[11px] font-semibold",
                detachDrag.willDetach
                  ? "bg-white/20 text-white"
                  : "bg-[#F7F9F9] text-[#536471]",
              )}
            >
              {detachDrag.willDetach ? "松手拆为独立浮窗" : "拖出窗外拆列"}
            </span>
          </div>,
          document.body,
        )}
    </>
  );
});
