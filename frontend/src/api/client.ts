import type {
  AccessAnalysisReport,
  ChatAskRequest,
  ChatAskResponse,
  ChatHistoryResponse,
  ClassifyCuResponse,
  DecoderAccessStartResponse,
  DecoderDecodeRequest,
  DecoderDecodeResponse,
  DecoderExportCsvResponse,
  DecoderFrameDetailResponse,
  DecoderFramesParams,
  DecoderFramesResponse,
  DecoderLocateResponse,
  DecoderOpenResponse,
  DecoderPreheatResponse,
  DecoderStatus,
  DiagnoseRequest,
  DiagnosisResultPayload,
  DialogPickRequest,
  DialogPickResponse,
  HealthResponse,
  OpenLocalRequest,
  PhyExportRequest,
  PhyExportResponse,
  PhyStatus,
  PingRunResponse,
  PingSaveResponse,
  SessionSnapshot,
  SettingsResponse,
  SettingsSaveRequest,
  SettingsSaveResponse,
  SlotPaths,
  TaskStartResponse,
} from "./types";

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

let csrfToken = "";
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string): void {
  csrfToken = token;
}

export function setUnauthorizedHandler(fn: (() => void) | null): void {
  unauthorizedHandler = fn;
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string; message?: string };
    if (data && typeof data.error === "string" && data.error.trim()) {
      return data.error.trim();
    }
    if (data && typeof data.message === "string" && data.message.trim()) {
      return data.message.trim();
    }
  } catch {
    // 非 JSON 错误体回退状态文案
  }
  if (res.status === 401) return "本地会话已失效，请重新从桌面工作台启动。";
  if (res.status === 403) return "安全校验未通过，请刷新或重启工作台。";
  if (res.status === 409) return "已有同类任务在运行中，请稍候重试。";
  return `请求失败（HTTP ${res.status}）`;
}

async function requestJson<T>(
  url: string,
  options: { method?: "GET" | "POST" | "PUT" | "DELETE"; body?: unknown; signal?: AbortSignal } = {},
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (method !== "GET" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let res: Response;
  try {
    res = await fetch(url, {
      method,
      credentials: "same-origin",
      headers,
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      signal: options.signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(0, "无法连接到本地诊断后端，请确认工作台服务正在运行。");
  }

  if (res.status === 401) {
    unauthorizedHandler?.();
  }
  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorMessage(res));
  }
  return (await res.json()) as T;
}

export async function fetchImageBlobUrl(url: string, signal?: AbortSignal): Promise<string> {
  let res: Response;
  try {
    res = await fetch(url, {
      method: "GET",
      credentials: "same-origin",
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") {
      throw err;
    }
    throw new ApiError(0, "图表加载失败，无法连接本地服务。");
  }
  if (res.status === 401) {
    unauthorizedHandler?.();
  }
  if (!res.ok) {
    throw new ApiError(res.status, await parseErrorMessage(res));
  }
  const blob = await res.blob();
  if (!blob.size) {
    throw new ApiError(500, "返回的图表数据为空。");
  }
  return URL.createObjectURL(blob);
}

export const api = {
  getHealth: () => requestJson<HealthResponse>("/api/health"),

  async getSession(): Promise<SessionSnapshot> {
    const snap = await requestJson<SessionSnapshot>("/api/session");
    if (snap.csrf_token) {
      setCsrfToken(snap.csrf_token);
    }
    return snap;
  },

  pickDialog: (req: DialogPickRequest) =>
    requestJson<DialogPickResponse>("/api/dialog/pick", { method: "POST", body: req }),

  classifyDir: (directory: string) =>
    requestJson<SlotPaths>("/api/classify-dir", { method: "POST", body: { directory } }),

  classifyCu: (paths: string[]) =>
    requestJson<ClassifyCuResponse>("/api/classify-cu", { method: "POST", body: { paths } }),

  startDiagnose: (req: DiagnoseRequest) =>
    requestJson<TaskStartResponse>("/api/diagnose", { method: "POST", body: req }),

  getLatestResult: () => requestJson<DiagnosisResultPayload>("/api/result/latest"),

  fetchChartFile: (chartId: string, signal?: AbortSignal) =>
    fetchImageBlobUrl(`/api/charts/file?id=${encodeURIComponent(chartId)}`, signal),

  fetchDuChart: (key: string, signal?: AbortSignal, diagSeq?: number) => {
    const qs = new URLSearchParams({ key });
    if (diagSeq !== undefined) qs.set("v", String(diagSeq));
    return fetchImageBlobUrl(`/api/charts/du?${qs.toString()}`, signal);
  },

  runPhy: (logPath: string) =>
    requestJson<TaskStartResponse>("/api/tools/phy/run", { method: "POST", body: { log_path: logPath } }),

  getPhyStatus: () => requestJson<PhyStatus>("/api/tools/phy/status"),

  exportPhy: (req: PhyExportRequest) =>
    requestJson<PhyExportResponse>("/api/tools/phy/export", { method: "POST", body: req }),

  runPing: (logPath: string) =>
    requestJson<PingRunResponse>("/api/tools/ping/run", { method: "POST", body: { log_path: logPath } }),

  savePing: (targetPath: string) =>
    requestJson<PingSaveResponse>("/api/tools/ping/save", { method: "POST", body: { target_path: targetPath } }),

  openDecoder: (pcapPath?: string) =>
    requestJson<DecoderOpenResponse>("/api/tools/decoder/open", {
      method: "POST",
      body: pcapPath ? { pcap_path: pcapPath } : {},
    }),

  openLocal: (req: OpenLocalRequest) =>
    requestJson<{ ok: boolean; target: string }>("/api/open-local", { method: "POST", body: req }),

  getSettings: () => requestJson<SettingsResponse>("/api/settings"),

  saveSettings: (req: SettingsSaveRequest) =>
    requestJson<SettingsSaveResponse>("/api/settings", { method: "POST", body: req }),

  getDecoderStatus: () => requestJson<DecoderStatus>("/api/decoder/status"),

  startDecoderDecode: (req: DecoderDecodeRequest) =>
    requestJson<DecoderDecodeResponse>("/api/decoder/decode", { method: "POST", body: req }),

  getDecoderFrames: (params: DecoderFramesParams, signal?: AbortSignal) => {
    const qs = new URLSearchParams();
    if (params.all || params.mode === "all") {
      qs.set("all", "1");
    } else {
      if (params.page !== undefined) qs.set("page", String(params.page));
      if (params.page_size !== undefined) qs.set("page_size", String(params.page_size));
    }
    if (params.hide_mr_paging) qs.set("hide_mr_paging", "1");
    if (params.protocol && params.protocol !== "ALL") qs.set("protocol", params.protocol);
    if (params.direction && params.direction !== "ALL") qs.set("direction", params.direction);
    if (params.crnti && params.crnti !== "ALL") qs.set("crnti", params.crnti);
    if (params.imsi && params.imsi !== "ALL") qs.set("imsi", params.imsi);
    if (params.attempt_id) qs.set("attempt_id", params.attempt_id);
    if (params.q?.trim()) qs.set("q", params.q.trim());
    const suffix = qs.toString();
    return requestJson<DecoderFramesResponse>(`/api/decoder/frames${suffix ? `?${suffix}` : ""}`, { signal });
  },

  locateDecoderFrame: (frame: number, params?: DecoderFramesParams) => {
    const qs = new URLSearchParams({ frame: String(frame) });
    if (params?.page_size !== undefined) qs.set("page_size", String(params.page_size));
    if (params?.hide_mr_paging) qs.set("hide_mr_paging", "1");
    if (params?.protocol && params.protocol !== "ALL") qs.set("protocol", params.protocol);
    if (params?.direction && params.direction !== "ALL") qs.set("direction", params.direction);
    if (params?.crnti && params.crnti !== "ALL") qs.set("crnti", params.crnti);
    if (params?.imsi && params.imsi !== "ALL") qs.set("imsi", params.imsi);
    if (params?.attempt_id) qs.set("attempt_id", params.attempt_id);
    if (params?.q?.trim()) qs.set("q", params.q.trim());
    return requestJson<DecoderLocateResponse>(`/api/decoder/locate?${qs.toString()}`);
  },

  getDecoderFrameDetail: (frame: number, includeRaw = false, signal?: AbortSignal) => {
    const qs = new URLSearchParams({ frame: String(frame) });
    if (includeRaw) qs.set("include_raw", "1");
    return requestJson<DecoderFrameDetailResponse>(`/api/decoder/frame-detail?${qs.toString()}`, { signal });
  },

  startDecoderAccess: (force = false) =>
    requestJson<DecoderAccessStartResponse>("/api/decoder/access-analysis", {
      method: "POST",
      body: { force },
    }),

  getDecoderAccessReport: () => requestJson<AccessAnalysisReport>("/api/decoder/access-analysis"),

  exportDecoderCsv: (
    targetPath: string,
    opts?: {
      filters?: DecoderFramesParams;
      decode_gen?: number;
      row_indices?: number[];
      row_ranges?: [number, number][];
    },
  ) =>
    requestJson<DecoderExportCsvResponse>("/api/decoder/export-csv", {
      method: "POST",
      body: {
        target_path: targetPath,
        ...(opts?.decode_gen !== undefined ? { decode_gen: opts.decode_gen } : {}),
        ...(opts?.row_ranges !== undefined ? { row_ranges: opts.row_ranges } : {}),
        ...(opts?.row_indices !== undefined ? { row_indices: opts.row_indices } : {}),
        ...(opts?.filters ? { filters: opts.filters } : {}),
      },
    }),

  preheatDecoderFrames: (frames: number[]) =>
    requestJson<DecoderPreheatResponse>("/api/decoder/preheat", {
      method: "POST",
      body: { frames },
    }),

  getChatHistory: (signal?: AbortSignal) =>
    requestJson<ChatHistoryResponse>("/api/chat/history", { signal }),

  askChat: (req: ChatAskRequest, signal?: AbortSignal) =>
    requestJson<ChatAskResponse>("/api/chat", { method: "POST", body: req, signal }),

  resetChat: () =>
    requestJson<{ ok: boolean }>("/api/chat/reset", { method: "POST", body: {} }),
};
