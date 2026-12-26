import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, CheckSquare, Eraser, Filter, Search, X } from "lucide-react";
import { isTopOverlay, popOverlay, pushOverlay } from "../ui/overlays";
import { cn } from "../ui/primitives";

export interface ColumnFilterOption {
  value: string;
  count: number;
  searchHint?: string;
}

const MAX_RENDER_OPTIONS = 400;

export function ColumnFilterTrigger({
  label,
  selectedCount,
  open,
  onToggle,
}: {
  label: string;
  selectedCount: number;
  open: boolean;
  onToggle: (anchor: HTMLElement) => void;
}) {
  const active = selectedCount > 0;
  return (
    <button
      type="button"
      data-col-filter-trigger="true"
      aria-label={`筛选${label}${active ? `（已选 ${selectedCount} 项）` : ""}`}
      aria-expanded={open}
      title={active ? `${label}已选 ${selectedCount} 项，点击编辑筛选` : `按${label}多选筛选`}
      onClick={(e) => {
        e.stopPropagation();
        onToggle(e.currentTarget);
      }}
      className={cn(
        "inline-flex items-center justify-center h-[18px] rounded-[5px] border transition-colors cursor-pointer shrink-0 select-none",
        active
          ? "min-w-[18px] px-1 gap-0.5 bg-[#1D9BF0] border-[#1D9BF0] text-white hover:bg-[#1A8CD8]"
          : open
            ? "w-[18px] bg-[rgba(29,155,240,0.12)] border-[#1D9BF0] text-[#1D9BF0]"
            : "w-[18px] bg-white border-[#D8E1E8] text-[#64748B] hover:border-[#1D9BF0] hover:text-[#1D9BF0]",
      )}
    >
      <Filter className="h-2.5 w-2.5 shrink-0" />
      {active && <span className="text-[10px] font-bold leading-none tabular-nums">{selectedCount}</span>}
    </button>
  );
}

export function ColumnFilterPopover({
  open,
  title,
  placeholder,
  anchorEl,
  options,
  selected,
  onChange,
  onClose,
}: {
  open: boolean;
  title: string;
  placeholder?: string;
  anchorEl: HTMLElement | null;
  options: ColumnFilterOption[];
  selected: string[];
  onChange: (next: string[]) => void;
  onClose: () => void;
}) {
  const panelRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [query, setQuery] = useState("");
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 8, top: 8 });

  useEffect(() => {
    if (open) {
      setQuery("");
      window.requestAnimationFrame(() => inputRef.current?.focus({ preventScroll: true }));
    }
  }, [open, title]);

  useLayoutEffect(() => {
    if (!open || !anchorEl) return;
    const pad = 8;
    const rect = anchorEl.getBoundingClientRect();
    const panelW = panelRef.current?.offsetWidth || 276;
    const panelH = panelRef.current?.offsetHeight || 340;
    const left = Math.max(pad, Math.min(rect.left, window.innerWidth - panelW - pad));
    const belowTop = rect.bottom + 6;
    const fitsBelow = belowTop + panelH <= window.innerHeight - pad;
    const top = fitsBelow ? belowTop : Math.max(pad, rect.top - panelH - 6);
    setPos({ left, top });
  }, [open, anchorEl, options.length]);

  useEffect(() => {
    if (!open) return;
    const oid = pushOverlay();

    const onMouseDown = (e: MouseEvent) => {
      const target = e.target as Node | null;
      if (!target) return;
      if (panelRef.current?.contains(target)) return;
      if (anchorEl?.contains(target)) return;
      onClose();
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopOverlay(oid)) {
        e.stopPropagation();
        onClose();
      }
    };
    const onResize = () => onClose();

    window.addEventListener("mousedown", onMouseDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("resize", onResize);
    return () => {
      window.removeEventListener("mousedown", onMouseDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("resize", onResize);
      popOverlay(oid);
    };
  }, [open, anchorEl, onClose]);

  const selectedSet = useMemo(() => new Set(selected), [selected]);
  const kw = query.trim().toLowerCase();

  const filtered = useMemo(() => {
    if (!kw) return options;
    return options.filter(
      (opt) => opt.value.toLowerCase().includes(kw) || (opt.searchHint ? opt.searchHint.includes(kw) : false),
    );
  }, [options, kw]);

  if (!open || !anchorEl) return null;

  const visibleOpts = filtered.slice(0, MAX_RENDER_OPTIONS);
  const truncated = filtered.length > MAX_RENDER_OPTIONS;

  const toggleVal = (val: string) => {
    const next = new Set(selectedSet);
    if (next.has(val)) next.delete(val);
    else next.add(val);
    onChange(Array.from(next));
  };

  const selectAllFiltered = () => {
    const next = new Set(selectedSet);
    for (const opt of filtered) next.add(opt.value);
    onChange(Array.from(next));
  };

  const clearColumn = () => onChange([]);

  return createPortal(
    <div
      ref={panelRef}
      role="dialog"
      aria-label={`${title}列筛选`}
      style={{ left: pos.left, top: pos.top }}
      onContextMenu={(e) => {
        // 允许浮层内输入框正常使用全局编辑右键，其余区域抑制原生菜单
        if (!(e.target instanceof HTMLInputElement)) e.preventDefault();
      }}
      className="fixed z-50 w-[276px] rounded-[16px] border border-[#E6EBEE] bg-white shadow-[0_14px_36px_rgba(15,20,25,0.16)] overflow-hidden"
    >
      {/* 标题栏 */}
      <div className="flex items-center justify-between gap-2 px-3 py-2.5 border-b border-[#EFF3F4] bg-[#F7F9F9]">
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="text-[12.5px] font-bold text-[#0F1419] truncate">{title}筛选</span>
          {selected.length > 0 && (
            <span className="px-1.5 py-0 rounded-full bg-[rgba(29,155,240,0.14)] text-[#1A8CD8] text-[11px] font-bold tabular-nums">
              已选 {selected.length}
            </span>
          )}
        </div>
        <button
          type="button"
          aria-label="关闭列筛选浮层"
          onClick={onClose}
          className="p-1 rounded-full text-[#64748B] hover:bg-[#E6EBEE] hover:text-[#0F1419] cursor-pointer"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>

      {/* 搜索输入框 */}
      <div className="p-2.5 pb-2 space-y-2 border-b border-[#EFF3F4]">
        <div className="relative">
          <Search className="h-3.5 w-3.5 text-[#64748B] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={placeholder || `搜索${title}…`}
            className="w-full h-8 pl-8 pr-7 rounded-full border border-[#E6EBEE] bg-[#F7F9F9] text-[12.5px] text-[#0F1419] focus:bg-white focus:border-[#1D9BF0] focus:outline-none"
          />
          {query && (
            <button
              type="button"
              aria-label="清空搜索词"
              onClick={() => setQuery("")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-[#64748B] hover:text-[#0F1419] cursor-pointer"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>

        <div className="flex items-center justify-between gap-2 text-[11.5px]">
          <button
            type="button"
            disabled={filtered.length === 0}
            onClick={selectAllFiltered}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[#1A8CD8] hover:bg-[rgba(29,155,240,0.10)] font-semibold disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer tabular-nums"
          >
            <CheckSquare className="h-3 w-3" />
            全选命中 ({filtered.length})
          </button>
          <button
            type="button"
            disabled={selected.length === 0}
            onClick={clearColumn}
            className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[#536471] hover:bg-[#F0F3F4] hover:text-[#0F1419] font-semibold disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
          >
            <Eraser className="h-3 w-3" />
            清空本列
          </button>
        </div>
      </div>

      {/* 多选列表 */}
      <div className="max-h-[250px] overflow-y-auto py-1 px-1.5">
        {visibleOpts.length === 0 ? (
          <div className="py-8 text-center text-[12px] text-[#8B98A5]">
            {options.length === 0 ? "当前数据暂无可选项" : "无匹配项"}
          </div>
        ) : (
          visibleOpts.map((opt) => {
            const checked = selectedSet.has(opt.value);
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() => toggleVal(opt.value)}
                title={opt.value}
                className={cn(
                  "w-full flex items-center justify-between gap-2 px-2 py-1.5 rounded-[10px] text-left text-[12.5px] transition-colors cursor-pointer",
                  checked ? "bg-[rgba(29,155,240,0.10)] text-[#0F1419]" : "text-[#0F1419] hover:bg-[#F7F9F9]",
                )}
              >
                <span className="flex items-center gap-2 min-w-0 flex-1">
                  <span
                    className={cn(
                      "h-4 w-4 rounded-[4px] border flex items-center justify-center shrink-0 transition-colors",
                      checked ? "bg-[#1D9BF0] border-[#1D9BF0] text-white" : "bg-white border-[#CBD5E1]",
                    )}
                  >
                    {checked && <Check className="h-3 w-3 stroke-[3]" />}
                  </span>
                  <span className="truncate font-mono-code text-[12px]">{opt.value}</span>
                </span>
                <span className="text-[11.5px] text-[#8B98A5] tabular-nums shrink-0">{opt.count}</span>
              </button>
            );
          })
        )}
        {truncated && (
          <div className="px-2 py-1.5 text-center text-[11px] text-[#8B98A5]">
            仅展示前 {MAX_RENDER_OPTIONS} 项，请输入关键词缩小范围
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}
