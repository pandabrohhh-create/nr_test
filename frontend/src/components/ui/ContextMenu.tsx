import { type ReactNode, useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { CheckSquare, Clipboard, Copy, Scissors } from "lucide-react";
import { isTopOverlay, popOverlay, pushOverlay } from "./overlays";
import { cn, copyText } from "./primitives";

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: ReactNode;
  shortcut?: string;
  disabled?: boolean;
  danger?: boolean;
  dividerBefore?: boolean;
  onSelect: () => void;
}

export interface ContextMenuState {
  x: number;
  y: number;
  items: ContextMenuItem[];
}

export function ContextMenu({
  menu,
  onClose,
}: {
  menu: ContextMenuState | null;
  onClose: () => void;
}) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState<{ left: number; top: number }>({ left: 0, top: 0 });

  useLayoutEffect(() => {
    if (!menu) return;
    const pad = 8;
    const estW = 224;
    const estH = Math.min(360, menu.items.length * 36 + 16);
    const el = menuRef.current;
    const rect = el ? el.getBoundingClientRect() : { width: estW, height: estH };
    const w = rect.width || estW;
    const h = rect.height || estH;
    const left = Math.max(pad, Math.min(menu.x, window.innerWidth - w - pad));
    const top = Math.max(pad, Math.min(menu.y, window.innerHeight - h - pad));
    setPos({ left, top });
  }, [menu]);

  useEffect(() => {
    if (!menu) return;
    const oid = pushOverlay();

    const handlePointerDown = (e: MouseEvent) => {
      if (menuRef.current?.contains(e.target as Node)) return;
      onClose();
    };
    const handleContextMenuCapture = (e: MouseEvent) => {
      if (menuRef.current?.contains(e.target as Node)) return;
      onClose();
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && isTopOverlay(oid)) {
        e.stopPropagation();
        onClose();
      }
    };
    const handleDismiss = () => onClose();

    window.addEventListener("mousedown", handlePointerDown, true);
    window.addEventListener("contextmenu", handleContextMenuCapture, true);
    window.addEventListener("scroll", handleDismiss, true);
    window.addEventListener("resize", handleDismiss);
    window.addEventListener("blur", handleDismiss);
    window.addEventListener("keydown", handleKeyDown, true);

    return () => {
      window.removeEventListener("mousedown", handlePointerDown, true);
      window.removeEventListener("contextmenu", handleContextMenuCapture, true);
      window.removeEventListener("scroll", handleDismiss, true);
      window.removeEventListener("resize", handleDismiss);
      window.removeEventListener("blur", handleDismiss);
      window.removeEventListener("keydown", handleKeyDown, true);
      popOverlay(oid);
    };
  }, [menu, onClose]);

  if (!menu || menu.items.length === 0) return null;

  return createPortal(
    <div
      ref={menuRef}
      role="menu"
      style={{ left: pos.left, top: pos.top }}
      onMouseDown={(e) => e.preventDefault()}
      onContextMenu={(e) => e.preventDefault()}
      className="fixed z-50 min-w-[186px] max-w-[270px] rounded-[14px] border border-[#E6EBEE] bg-white py-1.5 shadow-[0_12px_32px_rgba(15,20,25,0.14)] select-none"
    >
      {menu.items.map((item) => (
        <div key={item.id}>
          {item.dividerBefore && <div className="my-1 border-t border-[#EFF3F4]" />}
          <button
            type="button"
            role="menuitem"
            disabled={item.disabled}
            onMouseDown={(e) => e.preventDefault()}
            onClick={() => {
              if (item.disabled) return;
              onClose();
              item.onSelect();
            }}
            className={cn(
              "w-full flex items-center justify-between gap-3 px-3 py-1.5 text-left text-[13px] font-medium transition-colors",
              item.disabled
                ? "text-[#B8C4CC] cursor-not-allowed"
                : item.danger
                  ? "text-[#C4006B] hover:bg-[rgba(249,24,128,0.08)] cursor-pointer"
                  : "text-[#0F1419] hover:bg-[#F0F3F4] cursor-pointer",
            )}
          >
            <span className="inline-flex items-center gap-2 min-w-0 truncate">
              {item.icon && (
                <span className={cn("shrink-0", item.disabled ? "text-[#CBD5E1]" : "text-[#536471]")}>
                  {item.icon}
                </span>
              )}
              <span className="truncate">{item.label}</span>
            </span>
            {item.shortcut && (
              <span className="text-[11px] text-[#8B98A5] tabular-nums shrink-0">{item.shortcut}</span>
            )}
          </button>
        </div>
      ))}
    </div>,
    document.body,
  );
}

const TEXT_INPUT_TYPES = new Set(["", "text", "search", "url", "email", "tel", "number", "password"]);

function isTextEditable(el: EventTarget | null): el is HTMLInputElement | HTMLTextAreaElement {
  if (el instanceof HTMLTextAreaElement) return true;
  if (el instanceof HTMLInputElement) {
    return TEXT_INPUT_TYPES.has((el.type || "").toLowerCase());
  }
  return false;
}

function setReactInputValue(el: HTMLInputElement | HTMLTextAreaElement, nextValue: string, caret: number) {
  const proto =
    el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
  const descriptor = Object.getOwnPropertyDescriptor(proto, "value");
  if (descriptor?.set) {
    descriptor.set.call(el, nextValue);
  } else {
    el.value = nextValue;
  }
  el.focus();
  try {
    el.setSelectionRange(caret, caret);
  } catch {
    // number 等输入类型不支持 setSelectionRange，忽略即可
  }
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

export function GlobalContextMenu({
  onNotify,
}: {
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [menu, setMenu] = useState<ContextMenuState | null>(null);
  const close = useCallback(() => setMenu(null), []);

  useEffect(() => {
    const onContextMenu = (e: MouseEvent) => {
      if (e.defaultPrevented) return;
      const target = e.target;

      if (isTextEditable(target)) {
        e.preventDefault();
        const isPassword = target instanceof HTMLInputElement && target.type.toLowerCase() === "password";
        const isReadOnly = target.readOnly || target.disabled;
        const start = target.selectionStart ?? 0;
        const end = target.selectionEnd ?? 0;
        const hasSel = end > start;
        const hasVal = target.value.length > 0;

        const items: ContextMenuItem[] = [
          {
            id: "edit-copy",
            label: "复制",
            icon: <Copy className="h-3.5 w-3.5" />,
            shortcut: "Ctrl+C",
            disabled: isPassword || !hasSel,
            onSelect: () => {
              const slice = target.value.slice(start, end);
              void copyText(slice).then((ok) => {
                if (ok) onNotify("已复制选中内容", "success", 1800);
              });
            },
          },
          {
            id: "edit-cut",
            label: "剪切",
            icon: <Scissors className="h-3.5 w-3.5" />,
            shortcut: "Ctrl+X",
            disabled: isPassword || isReadOnly || !hasSel,
            onSelect: () => {
              const slice = target.value.slice(start, end);
              void copyText(slice);
              const nextVal = target.value.slice(0, start) + target.value.slice(end);
              setReactInputValue(target, nextVal, start);
            },
          },
          {
            id: "edit-paste",
            label: "粘贴",
            icon: <Clipboard className="h-3.5 w-3.5" />,
            shortcut: "Ctrl+V",
            disabled: isReadOnly,
            onSelect: () => {
              if (!navigator.clipboard?.readText) {
                onNotify("当前环境限制读取剪贴板，请直接使用 Ctrl+V 粘贴", "info", 3200);
                return;
              }
              void navigator.clipboard
                .readText()
                .then((clip) => {
                  if (!clip) return;
                  const s = target.selectionStart ?? start;
                  const en = target.selectionEnd ?? end;
                  const nextVal = target.value.slice(0, s) + clip + target.value.slice(en);
                  setReactInputValue(target, nextVal, s + clip.length);
                })
                .catch(() => {
                  onNotify("当前环境限制读取剪贴板，请直接使用 Ctrl+V 粘贴", "info", 3200);
                });
            },
          },
          {
            id: "edit-select-all",
            label: "全选",
            icon: <CheckSquare className="h-3.5 w-3.5" />,
            shortcut: "Ctrl+A",
            dividerBefore: true,
            disabled: !hasVal,
            onSelect: () => {
              target.focus();
              target.select();
            },
          },
        ];

        setMenu({ x: e.clientX, y: e.clientY, items });
        return;
      }

      const selText = window.getSelection()?.toString() ?? "";
      if (selText.trim().length > 0) {
        e.preventDefault();
        setMenu({
          x: e.clientX,
          y: e.clientY,
          items: [
            {
              id: "selection-copy",
              label: "复制选中文本",
              icon: <Copy className="h-3.5 w-3.5" />,
              shortcut: "Ctrl+C",
              onSelect: () => {
                void copyText(selText).then((ok) => {
                  onNotify(ok ? "已复制选中文本" : "复制失败", ok ? "success" : "error", 1800);
                });
              },
            },
          ],
        });
        return;
      }

      // 空白无选区处抑制浏览器原生「查看源码 / 检查」菜单，保持干净桌面应用感
      e.preventDefault();
      setMenu(null);
    };

    document.addEventListener("contextmenu", onContextMenu);
    return () => document.removeEventListener("contextmenu", onContextMenu);
  }, [onNotify]);

  return <ContextMenu menu={menu} onClose={close} />;
}
