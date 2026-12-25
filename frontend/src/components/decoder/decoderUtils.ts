import type { DecoderFrameRow, DecoderFramesParams } from "../../api/types";
import type { BadgeTone } from "../ui/primitives";

export interface FrameFilters {
  page: number;
  page_size: number;
  hide_mr_paging: boolean;
  protocol: string;
  direction: "ALL" | "UL" | "DL";
  crnti: string;
  imsi: string;
  attempt_id: string;
  q: string;
  only_matches: boolean;
}

export const DEFAULT_FRAME_FILTERS: FrameFilters = {
  page: 1,
  page_size: 100,
  hide_mr_paging: false,
  protocol: "ALL",
  direction: "ALL",
  crnti: "ALL",
  imsi: "ALL",
  attempt_id: "",
  q: "",
  only_matches: false,
};

export function hasActiveFrameFilters(f: FrameFilters): boolean {
  return (
    f.hide_mr_paging ||
    f.protocol !== "ALL" ||
    f.direction !== "ALL" ||
    f.crnti !== "ALL" ||
    f.imsi !== "ALL" ||
    Boolean(f.attempt_id) ||
    (f.only_matches && Boolean(f.q.trim()))
  );
}

export function toApiFrameFilters(f: FrameFilters, includeQuery = true): DecoderFramesParams {
  return {
    all: true,
    hide_mr_paging: f.hide_mr_paging,
    protocol: f.protocol,
    direction: f.direction,
    crnti: f.crnti === "ALL" ? "" : f.crnti,
    imsi: f.imsi === "ALL" ? "" : f.imsi,
    attempt_id: f.attempt_id,
    q: includeQuery && f.only_matches ? f.q.trim() : "",
  };
}

export function rowMatchesKeyword(row: DecoderFrameRow, kwLower: string): boolean {
  if (!kwLower) return false;
  const hay = [
    row.frame,
    row.protocol,
    row.message,
    row.info,
    row.src,
    row.dst,
    row.src_port || "",
    row.dst_port || "",
    row.c_rnti,
    row.imsi,
    row.attempt_id,
    row.analysis_text,
  ]
    .join(" ")
    .toLowerCase();
  return hay.includes(kwLower);
}

export function protocolBadgeTone(protocol: string): BadgeTone {
  const p = protocol.toUpperCase();
  if (p.includes("NAS")) return "purple";
  if (p.includes("NGAP")) return "blue";
  if (p.includes("F1AP") || p.includes("NR-RRC")) return "green";
  if (p.includes("XNAP")) return "amber";
  return "neutral";
}

export function directionTone(dir: string): { text: string; bg: string } {
  const up = dir.toUpperCase();
  if (up.includes("UE →") || up.includes("UE ->") || up.includes("GNB → 5GC") || up.includes("DU → CU")) {
    return { text: "text-[#1A8CD8]", bg: "bg-[rgba(29,155,240,0.09)]" };
  }
  if (up.includes("→ UE") || up.includes("-> UE") || up.includes("5GC → GNB") || up.includes("CU → DU")) {
    return { text: "text-[#00754F]", bg: "bg-[rgba(0,186,124,0.10)]" };
  }
  return { text: "text-[#536471]", bg: "bg-[#F7F9F9]" };
}

export function markerBadgeTone(marker: string): BadgeTone {
  if (marker === "success_terminal") return "green";
  if (marker === "failure_point") return "rose";
  if (marker === "timeout_point") return "amber";
  if (marker === "mixed_conflict") return "purple";
  return "neutral";
}

export function outcomeBadgeTone(outcome: string): BadgeTone {
  if (outcome === "success") return "green";
  if (outcome === "explicit_failure") return "rose";
  if (outcome === "timeout_failure") return "amber";
  if (outcome === "ue_terminated") return "purple";
  return "neutral";
}

export function pduBadgeTone(status: string): BadgeTone {
  if (status === "established") return "green";
  if (status === "rejected") return "rose";
  if (status === "in_progress" || status === "ambiguous") return "amber";
  return "neutral";
}

export function stageDotColor(status: string, completed: boolean): { dot: string; text: string } {
  if (completed || status === "complete") {
    return { dot: "bg-[#00BA7C]", text: "text-[#00754F]" };
  }
  if (status === "failed") {
    return { dot: "bg-[#F91880]", text: "text-[#C4006B]" };
  }
  if (status === "in_progress") {
    return { dot: "bg-[#1D9BF0]", text: "text-[#1A8CD8]" };
  }
  if (status === "not_observable") {
    return { dot: "bg-[#F5A623]", text: "text-[#9A6206]" };
  }
  return { dot: "bg-[#CFD9DE]", text: "text-[#8B98A5]" };
}

export const FAILURE_CATEGORY_META: { key: string; label: string; bar: string }[] = [
  { key: "reject", label: "拒绝", bar: "bg-[#F91880]" },
  { key: "timeout", label: "超时", bar: "bg-[#F5A623]" },
  { key: "ue_terminated", label: "终端主动终止", bar: "bg-[#7856FF]" },
  { key: "context_release", label: "上下文释放", bar: "bg-[#1D9BF0]" },
  { key: "protocol", label: "协议失败", bar: "bg-[#E0245E]" },
  { key: "capture_incomplete", label: "抓包不完整", bar: "bg-[#8B98A5]" },
  { key: "other", label: "其他", bar: "bg-[#536471]" },
];

export function compactTime(raw: string): string {
  if (!raw) return "—";
  const m = raw.match(/(\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?)/);
  return m ? m[1] : raw.slice(0, 18);
}

export function formatRowClipboard(row: DecoderFrameRow): string {
  return [
    `#${row.frame}`,
    row.time,
    row.protocol,
    row.message,
    row.direction,
    `${row.src} -> ${row.dst}`,
    row.c_rnti ? `C-RNTI=${row.c_rnti}` : "",
    row.imsi ? `IMSI=${row.imsi}` : "",
    row.attempt_id ? `Attempt=${row.attempt_id}` : "",
    row.info,
  ]
    .filter(Boolean)
    .join(" | ");
}

export function defaultCsvFilename(pcapName: string): string {
  const stem = pcapName ? pcapName.replace(/\.[^.]+$/, "") : "signaling";
  return `${stem}_frames.csv`;
}
