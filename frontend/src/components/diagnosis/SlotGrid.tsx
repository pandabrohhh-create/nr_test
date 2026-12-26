import { ChevronDown, ChevronUp, ClipboardPaste, FolderOpen, Radio, Trash2 } from "lucide-react";
import type { FollowupRec, SlotPaths } from "../../api/types";
import { Badge, Button, basename, cn, truncateName } from "../ui/primitives";

export type UiSlotKey = "pcap" | "du" | "cu" | "phy";

const SLOT_META: { key: UiSlotKey; title: string; hint: string }[] = [
  { key: "pcap", title: "信令抓包", hint: ".pcap / .pcapng" },
  { key: "du", title: "DU 调测", hint: "支持多选 *.log" },
  { key: "cu", title: "CU 调测/统计", hint: "多选 · 自动分流" },
  { key: "phy", title: "PHY 频偏", hint: "支持多选 *.log" },
];

function getSlotFiles(slots: SlotPaths, key: UiSlotKey): string[] {
  if (key === "cu") return [...slots.cu_debug, ...slots.cu_stats];
  return slots[key];
}

function getFollowupPriority(recs: FollowupRec[], key: UiSlotKey): "HIGH" | "MEDIUM" | null {
  let matched: "HIGH" | "MEDIUM" | null = null;
  for (const r of recs) {
    if (r.slot_key !== key) continue;
    if (r.priority === "HIGH") return "HIGH";
    if (r.priority === "MEDIUM") matched = "MEDIUM";
  }
  return matched;
}

export function SlotGrid({
  slots,
  locked,
  collapsed,
  canCollapse,
  followups,
  onToggleCollapse,
  onPickSlot,
  onPasteSlot,
  onClearSlot,
  onOpenDecoder,
}: {
  slots: SlotPaths;
  locked: boolean;
  collapsed: boolean;
  canCollapse: boolean;
  followups: FollowupRec[];
  onToggleCollapse: () => void;
  onPickSlot: (key: UiSlotKey) => void;
  onPasteSlot: (key: UiSlotKey) => void;
  onClearSlot: (key: UiSlotKey) => void;
  onOpenDecoder: () => void;
}) {
  if (collapsed && canCollapse) {
    return (
      <div className="flex items-center justify-between gap-3 px-4 py-2.5 bg-[#F7F9F9] border border-[#E6EBEE] rounded-[14px]">
        <div className="flex items-center gap-2 flex-wrap min-w-0">
          <span className="text-[12.5px] font-semibold text-[#536471]">已载入槽位</span>
          {SLOT_META.map((meta) => {
            const files = getSlotFiles(slots, meta.key);
            const pri = getFollowupPriority(followups, meta.key);
            const tone =
              pri === "HIGH" ? "rose" : pri === "MEDIUM" ? "amber" : files.length > 0 ? "green" : "neutral";
            return (
              <Badge key={meta.key} tone={tone} className="tabular-nums">
                {meta.title} {files.length > 0 ? `(${files.length})` : "未选"}
              </Badge>
            );
          })}
        </div>
        <Button size="xs" variant="secondary" onClick={onToggleCollapse}>
          <ChevronDown className="h-3.5 w-3.5" />
          展开槽位
        </Button>
      </div>
    );
  }

  return (
    <div className="space-y-2.5">
      {canCollapse && (
        <div className="flex items-center justify-between">
          <span className="text-[12.5px] font-medium text-[#536471]">日志输入槽位（任选一类即可开始诊断）</span>
          <Button size="xs" variant="ghost" onClick={onToggleCollapse}>
            <ChevronUp className="h-3.5 w-3.5" />
            收起槽位
          </Button>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {SLOT_META.map((meta) => {
          const files = getSlotFiles(slots, meta.key);
          const pri = getFollowupPriority(followups, meta.key);
          const ready = files.length > 0;
          const borderClass =
            pri === "HIGH"
              ? "border-[#F91880]"
              : pri === "MEDIUM"
                ? "border-[#F5A623]"
                : ready
                  ? "border-[rgba(0,186,124,0.45)]"
                  : "border-[#E6EBEE]";
          const badgeTone =
            pri === "HIGH" ? "rose" : pri === "MEDIUM" ? "amber" : ready ? "green" : "neutral";
          const badgeText = pri ? "建议补充" : ready ? "已就绪" : "可选";
          const firstCaption = ready ? truncateName(basename(files[0]), 24) : "未选择文件";
          const fullTooltip = ready ? files.join("\n") : meta.hint;

          return (
            <div
              key={meta.key}
              className={cn(
                "bg-white border rounded-[14px] px-3.5 py-3 flex flex-col gap-2.5 min-w-0 transition-colors",
                borderClass,
              )}
            >
              <div className="flex items-center justify-between gap-2 min-w-0">
                <div className="flex items-center gap-2 min-w-0">
                  <span className="text-[14px] font-bold text-[#0F1419] whitespace-nowrap">
                    {meta.title}
                  </span>
                  <span className="text-[12px] text-[#64748B] truncate">{meta.hint}</span>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {meta.key === "cu" && ready && (
                    <span className="text-[11.5px] text-[#536471] tabular-nums whitespace-nowrap">
                      调测 {slots.cu_debug.length} · 统计 {slots.cu_stats.length}
                    </span>
                  )}
                  <Badge tone={badgeTone}>{badgeText}</Badge>
                  {meta.key === "pcap" && (
                    <Button
                      size="xs"
                      variant="secondary"
                      disabled={locked}
                      onClick={onOpenDecoder}
                      title="进入信令解码器工作区"
                    >
                      <Radio className="h-3.5 w-3.5 text-[#1D9BF0]" />
                      详细解码
                    </Button>
                  )}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 min-w-0">
                <div
                  title={fullTooltip}
                  className={cn(
                    "text-[12.5px] truncate min-w-0 flex-1 tabular-nums",
                    ready ? "text-[#0F1419] font-medium" : "text-[#64748B]",
                  )}
                >
                  {files.length > 1 ? `${files.length} 份 · ${firstCaption}` : firstCaption}
                </div>
                <div className="flex items-center gap-1 shrink-0">
                  <Button size="xs" variant="secondary" disabled={locked} onClick={() => onPickSlot(meta.key)}>
                    <FolderOpen className="h-3.5 w-3.5" />
                    选择
                  </Button>
                  <Button size="xs" variant="secondary" disabled={locked} onClick={() => onPasteSlot(meta.key)}>
                    <ClipboardPaste className="h-3.5 w-3.5" />
                    粘贴
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    disabled={locked || !ready}
                    onClick={() => onClearSlot(meta.key)}
                    title="清除当前槽位"
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
