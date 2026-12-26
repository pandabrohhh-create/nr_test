import { type PointerEvent, type ReactNode, type WheelEvent, useCallback, useEffect, useRef, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { AlertCircle, CheckCircle2, Info, Maximize2, RotateCcw, X, ZoomIn, ZoomOut } from "lucide-react";
import { Button, SPRING_OVERLAY, cn } from "./primitives";

// 模块级轻量浮层栈：保证多浮层叠加时 Esc 仅关闭栈顶，并支持外部探测活跃浮层
let overlaySeq = 0;
const overlayStack: number[] = [];

export function pushOverlay(): number {
  const id = ++overlaySeq;
  overlayStack.push(id);
  return id;
}

export function popOverlay(id: number): void {
  const idx = overlayStack.lastIndexOf(id);
  if (idx >= 0) overlayStack.splice(idx, 1);
}

export function isTopOverlay(id: number): boolean {
  return overlayStack.length > 0 && overlayStack[overlayStack.length - 1] === id;
}

export function hasOpenOverlay(): boolean {
  return overlayStack.length > 0;
}

export interface ToastItem {
  id: number;
  tone: "info" | "success" | "warn" | "error";
  message: string;
}

export function useToasts() {
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const seq = useRef(0);
  const timersRef = useRef<Map<number, number>>(new Map());

  const dismiss = useCallback((id: number) => {
    const tid = timersRef.current.get(id);
    if (tid !== undefined) {
      window.clearTimeout(tid);
      timersRef.current.delete(id);
    }
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const push = useCallback(
    (message: string, tone: ToastItem["tone"] = "info", durationMs?: number) => {
      const id = ++seq.current;
      const ttl = durationMs ?? (tone === "error" ? 5500 : 3600);
      setToasts((prev) => [...prev.slice(-3), { id, tone, message }]);
      const tid = window.setTimeout(() => {
        timersRef.current.delete(id);
        setToasts((prev) => prev.filter((t) => t.id !== id));
      }, ttl);
      timersRef.current.set(id, tid);
    },
    [],
  );

  useEffect(() => {
    const timers = timersRef.current;
    return () => {
      timers.forEach((tid) => window.clearTimeout(tid));
      timers.clear();
    };
  }, []);

  return { toasts, push, dismiss };
}

const TOAST_STYLE: Record<ToastItem["tone"], string> = {
  info: "bg-white border-[rgba(29,155,240,0.30)] text-[#0F1419]",
  success: "bg-white border-[rgba(0,186,124,0.32)] text-[#0F1419]",
  warn: "bg-[#FFFDF5] border-[rgba(245,166,35,0.38)] text-[#9A6206]",
  error: "bg-[#FFF5FA] border-[rgba(249,24,128,0.32)] text-[#C4006B]",
};

export function ToastContainer({
  toasts,
  onDismiss,
}: {
  toasts: ToastItem[];
  onDismiss: (id: number) => void;
}) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed bottom-5 right-5 z-50 flex flex-col gap-2.5 pointer-events-none max-w-sm"
    >
      <AnimatePresence>
        {toasts.map((t) => (
          <motion.div
            key={t.id}
            initial={{ opacity: 0, y: 16, scale: 0.92 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: 10, scale: 0.94 }}
            transition={SPRING_OVERLAY}
            className={cn(
              "pointer-events-auto flex items-start gap-2.5 rounded-[18px] border px-4 py-3 text-[13px] shadow-[0_8px_24px_rgba(15,20,25,0.09)]",
              TOAST_STYLE[t.tone],
            )}
          >
            {t.tone === "success" && <CheckCircle2 className="h-4 w-4 text-[#00BA7C] shrink-0 mt-0.5" />}
            {t.tone === "error" && <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0 mt-0.5" />}
            {t.tone === "warn" && <AlertCircle className="h-4 w-4 text-[#F5A623] shrink-0 mt-0.5" />}
            {t.tone === "info" && <Info className="h-4 w-4 text-[#1D9BF0] shrink-0 mt-0.5" />}
            <span className="flex-1 leading-5 break-words font-medium">{t.message}</span>
            <button
              type="button"
              aria-label="关闭提示"
              onClick={() => onDismiss(t.id)}
              className="text-[#64748B] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90"
            >
              <X className="h-4 w-4" />
            </button>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

export function Modal({
  open,
  title,
  description,
  onClose,
  children,
  footer,
  widthClass = "max-w-lg",
}: {
  open: boolean;
  title: string;
  description?: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  widthClass?: string;
}) {
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const oid = pushOverlay();
    triggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    window.requestAnimationFrame(() => {
      dialogRef.current?.focus({ preventScroll: true });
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
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F1419]/35 p-4"
        >
          <motion.div
            ref={dialogRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={{ opacity: 0, scale: 0.93, y: 12 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.94, y: 10 }}
            transition={SPRING_OVERLAY}
            className={cn(
              "w-full max-h-[calc(100dvh-32px)] flex flex-col bg-white border border-[#E6EBEE] rounded-[22px] shadow-[0_16px_42px_rgba(15,20,25,0.14)] overflow-hidden focus:outline-none",
              widthClass,
            )}
          >
            <div className="flex items-start justify-between gap-3 px-5 py-4 border-b border-[#EFF3F4] shrink-0">
              <div className="min-w-0">
                <h3 className="text-[16px] font-bold text-[#0F1419]">{title}</h3>
                {description && <p className="text-[13px] text-[#536471] mt-0.5">{description}</p>}
              </div>
              <button
                type="button"
                aria-label="关闭窗口"
                onClick={onClose}
                className="p-1.5 rounded-full text-[#536471] hover:bg-[#F0F3F4] hover:text-[#0F1419] cursor-pointer spring-press active:scale-90 shrink-0"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-5 overflow-y-auto min-h-0 flex-1">{children}</div>
            {footer && (
              <div className="flex items-center justify-end gap-2.5 px-5 py-3.5 bg-[#F7F9F9] border-t border-[#EFF3F4] shrink-0">
                {footer}
              </div>
            )}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}

export function PastePathsModal({
  open,
  title,
  placeholder,
  multiple = true,
  onClose,
  onConfirm,
}: {
  open: boolean;
  title: string;
  placeholder?: string;
  multiple?: boolean;
  onClose: () => void;
  onConfirm: (paths: string[]) => void;
}) {
  const [text, setText] = useState("");

  useEffect(() => {
    if (open) setText("");
  }, [open]);

  const handleSubmit = () => {
    const cleaned = text
      .split(/\r?\n/)
      .map((line) => line.trim().replace(/^["']|["']$/g, "").trim())
      .filter(Boolean);
    if (!cleaned.length) return;
    onConfirm(multiple ? cleaned : [cleaned[0]]);
    onClose();
  };

  return (
    <Modal
      open={open}
      title={title}
      description={
        multiple
          ? "每行粘贴一个本地绝对路径，将自动去除首尾引号与空行。"
          : "粘贴单个本地绝对路径，将自动去除首尾引号。"
      }
      onClose={onClose}
      footer={
        <>
          <Button variant="secondary" size="sm" onClick={onClose}>
            取消
          </Button>
          <Button variant="primary" size="sm" disabled={!text.trim()} onClick={handleSubmit}>
            确认载入
          </Button>
        </>
      }
    >
      <textarea
        rows={multiple ? 5 : 2}
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder={placeholder ?? "例如：D:\\logs\\gnb_du_1.yzb.log"}
        className="w-full rounded-[14px] border border-[#E6EBEE] bg-[#F7F9F9] px-3.5 py-2.5 text-[13px] font-mono-code text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20"
      />
    </Modal>
  );
}

export function Lightbox({
  src,
  title,
  onClose,
}: {
  src: string | null;
  title: string;
  onClose: () => void;
}) {
  const [scale, setScale] = useState(1);
  const [offset, setOffset] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const dragStartRef = useRef<{ px: number; py: number; ox: number; oy: number } | null>(null);
  const imgRef = useRef<HTMLImageElement | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);

  const clampScale = (next: number) => Math.min(6, Math.max(0.5, +next.toFixed(2)));

  const resetFit = useCallback(() => {
    setScale(1);
    setOffset({ x: 0, y: 0 });
  }, []);

  const zoomToActual = useCallback(() => {
    const img = imgRef.current;
    const stage = stageRef.current;
    if (img && stage && img.naturalWidth > 0 && img.naturalHeight > 0) {
      const boxW = Math.max(1, stage.clientWidth - 32);
      const boxH = Math.max(1, stage.clientHeight - 32);
      const fitRatio = Math.min(boxW / img.naturalWidth, boxH / img.naturalHeight, 1);
      const target = fitRatio > 0 ? clampScale(1 / fitRatio) : 1.5;
      setScale(target > 1.05 ? target : 1.5);
    } else {
      setScale(1.5);
    }
    setOffset({ x: 0, y: 0 });
  }, []);

  const stepScale = useCallback((delta: number) => {
    setScale((prev) => {
      const next = clampScale(prev + delta);
      if (next <= 1) setOffset({ x: 0, y: 0 });
      return next;
    });
  }, []);

  useEffect(() => {
    setScale(1);
    setOffset({ x: 0, y: 0 });
    setDragging(false);
    dragStartRef.current = null;
    if (!src) return;
    const oid = pushOverlay();
    triggerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    window.requestAnimationFrame(() => {
      dialogRef.current?.focus({ preventScroll: true });
    });
    const onKey = (e: KeyboardEvent) => {
      if (!isTopOverlay(oid)) return;
      if (e.key === "Escape") {
        e.stopPropagation();
        onClose();
      }
      if (e.key === "+" || e.key === "=") stepScale(0.25);
      if (e.key === "-") stepScale(-0.25);
      if (e.key === "0") resetFit();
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
  }, [src, onClose, stepScale, resetFit]);

  const handleWheel = (e: WheelEvent<HTMLDivElement>) => {
    e.preventDefault();
    setScale((prev) => {
      const factor = e.deltaY < 0 ? 1.16 : 1 / 1.16;
      const next = clampScale(prev * factor);
      if (next <= 1) setOffset({ x: 0, y: 0 });
      return next;
    });
  };

  const handleDoubleClick = () => {
    if (scale > 1.05) {
      resetFit();
    } else {
      setScale(2.2);
      setOffset({ x: 0, y: 0 });
    }
  };

  const handlePointerDown = (e: PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || scale <= 1) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
    setDragging(true);
    dragStartRef.current = { px: e.clientX, py: e.clientY, ox: offset.x, oy: offset.y };
  };

  const handlePointerMove = (e: PointerEvent<HTMLDivElement>) => {
    if (!dragging || !dragStartRef.current) return;
    const dx = e.clientX - dragStartRef.current.px;
    const dy = e.clientY - dragStartRef.current.py;
    setOffset({ x: dragStartRef.current.ox + dx, y: dragStartRef.current.oy + dy });
  };

  const handlePointerEnd = () => {
    setDragging(false);
    dragStartRef.current = null;
  };

  return (
    <AnimatePresence>
      {src && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.16 }}
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) onClose();
          }}
          className="fixed inset-0 z-50 flex flex-col bg-[#0F1419]/75 p-5"
        >
          <motion.div
            ref={dialogRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label={title}
            initial={{ opacity: 0, scale: 0.96, y: 8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: 8 }}
            transition={SPRING_OVERLAY}
            className="flex-1 min-h-0 flex flex-col rounded-[22px] overflow-hidden border border-[#E6EBEE] bg-white shadow-[0_20px_56px_rgba(15,20,25,0.22)] focus:outline-none"
          >
            <div className="flex items-center justify-between gap-3 bg-white border-b border-[#E6EBEE] px-5 py-3 shrink-0">
              <span className="text-[14px] font-bold text-[#0F1419] truncate">{title}</span>
              <div className="flex items-center gap-1.5 shrink-0">
                <Button size="xs" variant="secondary" onClick={() => stepScale(-0.25)} title="缩小 (-)">
                  <ZoomOut className="h-3.5 w-3.5" />
                </Button>
                <span className="text-[12.5px] text-[#536471] tabular-nums w-12 text-center font-semibold">
                  {Math.round(scale * 100)}%
                </span>
                <Button size="xs" variant="secondary" onClick={() => stepScale(0.25)} title="放大 (+)">
                  <ZoomIn className="h-3.5 w-3.5" />
                </Button>
                <Button size="xs" variant="secondary" onClick={zoomToActual} title="查看原始像素比例">
                  <Maximize2 className="h-3.5 w-3.5" />
                  1:1
                </Button>
                <Button size="xs" variant="secondary" onClick={resetFit} title="恢复适应窗口 (0)">
                  <RotateCcw className="h-3.5 w-3.5" />
                  适应窗口
                </Button>
                <Button size="xs" variant="ghost" onClick={onClose} aria-label="关闭放大预览">
                  <X className="h-4 w-4" />
                </Button>
              </div>
            </div>

            <div
              ref={stageRef}
              onWheel={handleWheel}
              onDoubleClick={handleDoubleClick}
              onPointerDown={handlePointerDown}
              onPointerMove={handlePointerMove}
              onPointerUp={handlePointerEnd}
              onPointerCancel={handlePointerEnd}
              className={cn(
                "flex-1 min-h-0 overflow-hidden bg-[#F7F9F9] flex items-center justify-center p-4 select-none",
                scale > 1 ? (dragging ? "cursor-grabbing" : "cursor-grab") : "cursor-zoom-in",
              )}
            >
              <img
                ref={imgRef}
                src={src}
                alt={title}
                draggable={false}
                style={{
                  transform: `translate3d(${offset.x}px, ${offset.y}px, 0) scale(${scale})`,
                  transformOrigin: "center center",
                }}
                className={cn(
                  "max-h-full max-w-full object-contain select-none pointer-events-none",
                  !dragging && "transition-transform duration-150 ease-out",
                )}
              />
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
