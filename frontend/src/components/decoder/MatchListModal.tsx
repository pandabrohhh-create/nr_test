import { Copy, FileSearch } from "lucide-react";
import type { DecoderFrameRow } from "../../api/types";
import { Modal } from "../ui/overlays";
import { Badge, Button, copyText } from "../ui/primitives";
import { directionTone, formatRowClipboard, protocolBadgeTone } from "./decoderUtils";

export interface TreeMatchRow {
  id: string;
  label: string;
  path: string;
}

export function FrameMatchListModal({
  open,
  query,
  matches,
  onClose,
  onJumpFrame,
  onOpenDetail,
  onNotify,
}: {
  open: boolean;
  query: string;
  matches: DecoderFrameRow[];
  onClose: () => void;
  onJumpFrame: (frame: number) => void;
  onOpenDetail: (frame: number) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const handleCopyAll = async () => {
    const text = matches.map((r, i) => `${i + 1}. ${formatRowClipboard(r)}`).join("\n");
    const ok = await copyText(text);
    onNotify(ok ? `已复制全部 ${matches.length} 条匹配信令` : "复制失败", ok ? "success" : "error");
  };

  return (
    <Modal
      open={open}
      title={`全部匹配信令帧（共 ${matches.length} 条）`}
      description={`关键词 “${query}” · 单击立即滚动定位至主表，双击直接打开 PDML 协议树`}
      widthClass="max-w-4xl"
      onClose={onClose}
      footer={
        <>
          <Button size="sm" variant="secondary" disabled={matches.length === 0} onClick={() => void handleCopyAll()}>
            <Copy className="h-3.5 w-3.5" />
            复制全部匹配
          </Button>
          <Button size="sm" variant="primary" onClick={onClose}>
            关闭
          </Button>
        </>
      }
    >
      <div className="rounded-[14px] border border-[#E6EBEE] overflow-hidden">
        <div className="max-h-[56vh] overflow-y-auto overflow-x-auto">
          <table className="w-full border-collapse text-left text-[12.5px]">
            <thead className="sticky top-0 bg-[#F7F9F9] border-b border-[#E6EBEE] text-[#536471] font-semibold">
              <tr>
                <th className="py-2 pl-3 pr-2 w-[48px]">#</th>
                <th className="py-2 px-2 w-[66px]">帧号</th>
                <th className="py-2 px-2 w-[82px]">协议</th>
                <th className="py-2 px-2 min-w-[160px]">消息</th>
                <th className="py-2 px-2 w-[92px]">方向</th>
                <th className="py-2 px-2 min-w-[130px]">源 → 目的</th>
                <th className="py-2 px-2 w-[120px]">C-RNTI / IMSI</th>
                <th className="py-2 pl-1 pr-3 w-[68px] text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#EFF3F4] bg-white">
              {matches.map((row, idx) => {
                const fnum = Number(row.frame);
                const dirStyle = directionTone(row.direction);
                const ueText = [row.c_rnti && `R:${row.c_rnti}`, row.imsi && `I:${row.imsi}`].filter(Boolean).join(" ");
                return (
                  <tr
                    key={`${row.row_index}-${row.frame}`}
                    onClick={() => {
                      onJumpFrame(fnum);
                      onClose();
                    }}
                    onDoubleClick={() => {
                      onJumpFrame(fnum);
                      onOpenDetail(fnum);
                      onClose();
                    }}
                    className="h-[34px] hover:bg-[rgba(29,155,240,0.08)] cursor-pointer transition-colors"
                  >
                    <td className="py-1.5 pl-3 pr-2 text-[#8B98A5] tabular-nums">{idx + 1}</td>
                    <td className="py-1.5 px-2 font-mono-code font-semibold text-[#1A8CD8] tabular-nums">#{row.frame}</td>
                    <td className="py-1.5 px-2">
                      <Badge tone={protocolBadgeTone(row.protocol)} className="px-2 py-0 text-[11px]">
                        {row.protocol || "—"}
                      </Badge>
                    </td>
                    <td className="py-1.5 px-2 font-medium text-[#0F1419] max-w-[220px] truncate" title={row.info}>
                      {row.message || row.info}
                    </td>
                    <td className="py-1.5 px-2 whitespace-nowrap">
                      <span className={`inline-flex px-2 py-0.5 rounded-full text-[11px] font-semibold ${dirStyle.bg} ${dirStyle.text}`}>
                        {row.direction || "—"}
                      </span>
                    </td>
                    <td className="py-1.5 px-2 font-mono-code text-[11.5px] text-[#536471] truncate max-w-[150px]">
                      {row.src} → {row.dst}
                    </td>
                    <td className="py-1.5 px-2 font-mono-code text-[11.5px] text-[#536471] tabular-nums truncate max-w-[130px]" title={ueText}>
                      {ueText || "—"}
                    </td>
                    <td className="py-1.5 pl-1 pr-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                      <div className="inline-flex items-center gap-0.5">
                        <button
                          type="button"
                          title="查看协议树"
                          onClick={() => {
                            onJumpFrame(fnum);
                            onOpenDetail(fnum);
                            onClose();
                          }}
                          className="p-1 rounded-full text-[#536471] hover:text-[#1D9BF0] hover:bg-[rgba(29,155,240,0.12)] cursor-pointer"
                        >
                          <FileSearch className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          title="复制此条"
                          onClick={() =>
                            void copyText(formatRowClipboard(row)).then((ok) =>
                              onNotify(ok ? `已复制第 #${row.frame} 帧` : "复制失败", ok ? "success" : "error", 1800),
                            )
                          }
                          className="p-1 rounded-full text-[#536471] hover:text-[#0F1419] hover:bg-[#F0F3F4] cursor-pointer"
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </Modal>
  );
}

export function TreeMatchListModal({
  open,
  query,
  matches,
  onClose,
  onSelectNode,
  onNotify,
}: {
  open: boolean;
  query: string;
  matches: TreeMatchRow[];
  onClose: () => void;
  onSelectNode: (index: number) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const handleCopyAll = async () => {
    const text = matches.map((m, i) => `${i + 1}. ${m.path}`).join("\n");
    const ok = await copyText(text);
    onNotify(ok ? `已复制全部 ${matches.length} 条匹配路径` : "复制失败", ok ? "success" : "error");
  };

  return (
    <Modal
      open={open}
      title={`协议树全部匹配节点（共 ${matches.length} 条）`}
      description={`关键词 “${query}” · 点击任意节点自动展开祖先并滚动定位`}
      widthClass="max-w-3xl"
      onClose={onClose}
      footer={
        <>
          <Button size="sm" variant="secondary" disabled={matches.length === 0} onClick={() => void handleCopyAll()}>
            <Copy className="h-3.5 w-3.5" />
            复制全部路径
          </Button>
          <Button size="sm" variant="primary" onClick={onClose}>
            关闭
          </Button>
        </>
      }
    >
      <div className="rounded-[14px] border border-[#E6EBEE] overflow-hidden">
        <div className="max-h-[54vh] overflow-y-auto divide-y divide-[#EFF3F4] bg-white">
          {matches.map((m, idx) => (
            <div
              key={m.id}
              onClick={() => {
                onSelectNode(idx);
                onClose();
              }}
              className="flex items-start gap-2.5 px-3.5 py-2 hover:bg-[rgba(29,155,240,0.08)] cursor-pointer transition-colors group"
            >
              <span className="text-[12px] text-[#8B98A5] tabular-nums w-7 shrink-0 pt-0.5">{idx + 1}</span>
              <div className="flex-1 min-w-0">
                <div className="text-[12.5px] font-mono-code font-semibold text-[#0F1419] break-all">{m.label}</div>
                <div className="text-[11.5px] font-mono-code text-[#536471] break-all mt-0.5">{m.path}</div>
              </div>
              <button
                type="button"
                onClick={(e) => {
                  e.stopPropagation();
                  void copyText(m.path).then((ok) =>
                    onNotify(ok ? "已复制层级路径" : "复制失败", ok ? "success" : "error", 1800),
                  );
                }}
                title="复制此层级路径"
                className="p-1.5 rounded-full text-[#536471] hover:text-[#1D9BF0] hover:bg-white cursor-pointer shrink-0"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      </div>
    </Modal>
  );
}
