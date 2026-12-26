import type { DecoderFrameRow, DecoderFramesParams } from "../../api/types";
import type { BadgeTone } from "../ui/primitives";

export type ColumnFilterKey =
  | "time"
  | "protocol"
  | "message"
  | "direction"
  | "endpoint"
  | "crnti"
  | "imsi";

export type ColumnFilters = Record<ColumnFilterKey, string[]>;

export const COLUMN_FILTER_ORDER: ColumnFilterKey[] = [
  "time",
  "protocol",
  "message",
  "direction",
  "endpoint",
  "crnti",
  "imsi",
];

export const COLUMN_FILTER_LABELS: Record<ColumnFilterKey, string> = {
  time: "时间",
  protocol: "协议",
  message: "消息名",
  direction: "方向",
  endpoint: "源 → 目的",
  crnti: "C-RNTI",
  imsi: "IMSI",
};

export function createEmptyColumnFilters(): ColumnFilters {
  return {
    time: [],
    protocol: [],
    message: [],
    direction: [],
    endpoint: [],
    crnti: [],
    imsi: [],
  };
}

export interface FrameFilters {
  page: number;
  page_size: number;
  hide_mr_paging: boolean;
  direction: "ALL" | "UL" | "DL";
  attempt_id: string;
  q: string;
  only_matches: boolean;
  columns: ColumnFilters;
}

export function createDefaultFrameFilters(pageSize = 100): FrameFilters {
  return {
    page: 1,
    page_size: pageSize,
    hide_mr_paging: false,
    direction: "ALL",
    attempt_id: "",
    q: "",
    only_matches: false,
    columns: createEmptyColumnFilters(),
  };
}

export const DEFAULT_FRAME_FILTERS: FrameFilters = createDefaultFrameFilters();

export function hasActiveColumnFilters(columns: ColumnFilters): boolean {
  return COLUMN_FILTER_ORDER.some((k) => columns[k].length > 0);
}

export function hasActiveFrameFilters(f: FrameFilters): boolean {
  return (
    f.hide_mr_paging ||
    f.direction !== "ALL" ||
    Boolean(f.attempt_id) ||
    hasActiveColumnFilters(f.columns) ||
    (f.only_matches && Boolean(f.q.trim()))
  );
}

export function toApiFrameFilters(
  f: FrameFilters,
  opts: { includeQuery?: boolean; includeSingleColumns?: boolean } = {},
): DecoderFramesParams {
  const { includeQuery = true, includeSingleColumns = false } = opts;
  return {
    all: true,
    hide_mr_paging: f.hide_mr_paging,
    protocol: includeSingleColumns && f.columns.protocol.length === 1 ? f.columns.protocol[0] : "ALL",
    direction: f.direction,
    crnti: includeSingleColumns && f.columns.crnti.length === 1 ? f.columns.crnti[0] : "",
    imsi: includeSingleColumns && f.columns.imsi.length === 1 ? f.columns.imsi[0] : "",
    attempt_id: f.attempt_id,
    q: includeQuery && f.only_matches ? f.q.trim() : "",
  };
}

function dedupSplit(raw: string): string[] {
  if (!raw) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(",")) {
    const t = part.trim();
    if (t && !seen.has(t)) {
      seen.add(t);
      out.push(t);
    }
  }
  return out;
}

export function extractTimeSecond(raw: string): string {
  if (!raw) return "";
  const m = raw.match(/(\d{2}:\d{2}:\d{2})/);
  return m ? m[1] : raw.slice(0, 8);
}

export function extractRowColumnValues(row: DecoderFrameRow, col: ColumnFilterKey): string[] {
  switch (col) {
    case "time": {
      const sec = extractTimeSecond(row.time);
      return sec ? [sec] : [];
    }
    case "protocol": {
      const p = row.protocol.trim();
      return p ? [p] : [];
    }
    case "message":
      return dedupSplit(row.message || row.info || "");
    case "direction": {
      const d = row.direction.trim();
      return d ? [d] : [];
    }
    case "endpoint": {
      if (!row.src && !row.dst) return [];
      return [`${row.src} → ${row.dst}`];
    }
    case "crnti":
      return dedupSplit(row.c_rnti);
    case "imsi":
      return dedupSplit(row.imsi);
  }
}

export interface IndexedFrameRow {
  time: string[];
  protocol: string[];
  message: string[];
  direction: string[];
  endpoint: string[];
  crnti: string[];
  imsi: string[];
  haystack: string;
}

export function indexFrameRow(row: DecoderFrameRow): IndexedFrameRow {
  return {
    time: extractRowColumnValues(row, "time"),
    protocol: extractRowColumnValues(row, "protocol"),
    message: extractRowColumnValues(row, "message"),
    direction: extractRowColumnValues(row, "direction"),
    endpoint: extractRowColumnValues(row, "endpoint"),
    crnti: extractRowColumnValues(row, "crnti"),
    imsi: extractRowColumnValues(row, "imsi"),
    haystack: buildRowHaystack(row),
  };
}

export type ColumnFilterSets = Record<ColumnFilterKey, Set<string> | null>;

export function buildColumnFilterSets(columns: ColumnFilters): ColumnFilterSets {
  return {
    time: columns.time.length ? new Set(columns.time) : null,
    protocol: columns.protocol.length ? new Set(columns.protocol) : null,
    message: columns.message.length ? new Set(columns.message) : null,
    direction: columns.direction.length ? new Set(columns.direction) : null,
    endpoint: columns.endpoint.length ? new Set(columns.endpoint) : null,
    crnti: columns.crnti.length ? new Set(columns.crnti) : null,
    imsi: columns.imsi.length ? new Set(columns.imsi) : null,
  };
}

export function indexedRowMatchesColumnSets(
  indexed: IndexedFrameRow,
  sets: ColumnFilterSets,
  ignoreCol?: ColumnFilterKey,
): boolean {
  for (const col of COLUMN_FILTER_ORDER) {
    if (col === ignoreCol) continue;
    const set = sets[col];
    if (!set) continue;
    const vals = indexed[col];
    let hit = false;
    for (let i = 0; i < vals.length; i += 1) {
      if (set.has(vals[i])) {
        hit = true;
        break;
      }
    }
    if (!hit) return false;
  }
  return true;
}

export function findConflictingColumns(
  row: DecoderFrameRow,
  columns: ColumnFilters,
): ColumnFilterKey[] {
  const conflicts: ColumnFilterKey[] = [];
  for (const col of COLUMN_FILTER_ORDER) {
    const selected = columns[col];
    if (selected.length === 0) continue;
    const set = new Set(selected);
    const vals = extractRowColumnValues(row, col);
    if (!vals.some((v) => set.has(v))) {
      conflicts.push(col);
    }
  }
  return conflicts;
}

export function buildMessageSearchHint(label: string): string {
  const low = label.toLowerCase();
  const compact = low.replace(/[\s_-]+/g, "");
  const extras: string[] = [];
  if (compact.includes("rrcsetuprequest")) extras.push("msg3 rrc setup request");
  else if (compact.includes("rrcsetupcomplete")) extras.push("msg5 rrc setup complete");
  else if (compact.includes("rrcsetup")) extras.push("msg4 rrc setup");
  if (compact.includes("rrcreestablishmentrequest")) extras.push("msg3 reest 重建立");
  if (compact.includes("rrcreconfiguration")) extras.push("重配置");
  if (compact.includes("registrationrequest")) extras.push("注册请求");
  if (compact.includes("registrationaccept")) extras.push("注册接受");
  if (compact.includes("registrationreject")) extras.push("注册拒绝");
  if (compact.includes("uecontextrelease")) extras.push("释放 release");
  if (compact.includes("pdusession")) extras.push("pdu 会话");
  return extras.length ? `${low} ${extras.join(" ")}` : low;
}

export function buildRowHaystack(row: DecoderFrameRow): string {
  return [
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
}

export function rowMatchesKeyword(row: DecoderFrameRow, kwLower: string): boolean {
  if (!kwLower) return false;
  return buildRowHaystack(row).includes(kwLower);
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
  return { dot: "bg-[#CFD9DE]", text: "text-[#64748B]" };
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
