import { type PointerEvent as ReactPointerEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import { AlertCircle, Sparkles, WifiOff } from "lucide-react";
import { ApiError, api, setUnauthorizedHandler } from "./api/client";
import type {
  AccessAnalysisReport,
  ChatMessage,
  DecoderProgressState,
  DecoderStatus,
  DiagnosisResultPayload,
  PhyStatus,
  PingStatus,
  PipelineStep,
  SlotPaths,
} from "./api/types";
import { AiAssistantDrawer } from "./components/assistant/AiAssistantDrawer";
import { DecoderWorkspace } from "./components/decoder/DecoderWorkspace";
import { ChartsTab } from "./components/diagnosis/ChartsTab";
import { EvidenceTab } from "./components/diagnosis/EvidenceTab";
import { OverviewTab } from "./components/diagnosis/OverviewTab";
import { RightRail } from "./components/layout/RightRail";
import { type NavKey, Sidebar } from "./components/layout/Sidebar";
import { SettingsView } from "./components/settings/SettingsView";
import { PhyView } from "./components/tools/PhyView";
import { PingView } from "./components/tools/PingView";
import { GlobalContextMenu } from "./components/ui/ContextMenu";
import { Lightbox, ToastContainer, useToasts } from "./components/ui/overlays";
import { useSSE } from "./hooks/useSSE";

const LEFT_DEFAULT = 240;
const LEFT_MIN = 204;
const LEFT_MAX = 310;
const RIGHT_DEFAULT = 316;
const RIGHT_MIN = 260;
const RIGHT_MAX = 480;
const MAIN_MIN = 620;

function clampRailWidths(
  rawLeft: number,
  rawRight: number,
  winW: number,
  priority: "left" | "right" = "right",
): [number, number] {
  let l = Math.min(LEFT_MAX, Math.max(LEFT_MIN, Math.round(rawLeft)));
  const effRightMax = winW < 1360 ? Math.min(RIGHT_MAX, 340) : RIGHT_MAX;
  let r = Math.min(effRightMax, Math.max(RIGHT_MIN, Math.round(rawRight)));
  if (winW >= 1180) {
    const budget = Math.max(LEFT_MIN + RIGHT_MIN, winW - MAIN_MIN);
    if (l + r > budget) {
      if (priority === "left") {
        r = Math.max(RIGHT_MIN, budget - l);
        l = Math.max(LEFT_MIN, Math.min(l, budget - r));
      } else {
        l = Math.max(LEFT_MIN, budget - r);
        r = Math.max(RIGHT_MIN, Math.min(r, budget - l));
      }
    }
  }
  return [l, r];
}

const EMPTY_SLOTS: SlotPaths = { pcap: [], du: [], cu_debug: [], cu_stats: [], phy: [] };
const EMPTY_PHY: PhyStatus = {
  running: false,
  has_result: false,
  source_name: null,
  error: null,
  stream_type: null,
  is_single_stream: null,
  stream2_all_zero: null,
  metrics_text: {},
  stats: null,
  charts: {},
};
const EMPTY_PING: PingStatus = { has_result: false, chart_id: null, summary_metrics: null };
const EMPTY_DECODER: DecoderStatus = {
  decode_gen: 0,
  decoding: false,
  analyzing: false,
  pcap_path: "",
  pcap_name: "",
  tshark_path: "",
  tshark_ready: true,
  total_rows: 0,
  elapsed: 0,
  truncation_warning: "",
  backfill_applied: false,
  has_access_report: false,
  available_protocols: [],
  available_crntis: [],
  available_imsis: [],
  error: null,
  access_error: null,
};

function normalizePathKey(path: string): string {
  return path.trim().replace(/\//g, "\\").toLowerCase();
}

function ResizeHandle({
  side,
  onStartDrag,
  onReset,
}: {
  side: "left" | "right";
  onStartDrag: (e: ReactPointerEvent<HTMLDivElement>) => void;
  onReset: () => void;
}) {
  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={side === "left" ? "拖动调整左侧导航栏宽度（双击恢复默认）" : "拖动调整右侧信息栏宽度（双击恢复默认）"}
      title="拖动调整宽度，双击恢复默认"
      onPointerDown={onStartDrag}
      onDoubleClick={onReset}
      className="w-1 shrink-0 h-full cursor-col-resize relative group select-none z-20 -mx-[2px]"
    >
      <div className="absolute inset-y-0 left-1/2 -translate-x-1/2 w-[2px] bg-transparent group-hover:bg-[#1D9BF0] group-active:bg-[#1D9BF0] transition-colors" />
    </div>
  );
}

export function App() {
  const { toasts, push: notify, dismiss } = useToasts();
  const [nav, setNav] = useState<NavKey>("overview");
  const [sessionReady, setSessionReady] = useState(false);
  const [sessionExpired, setSessionExpired] = useState(false);

  // 左右侧栏可拖拽宽度（双击恢复默认，自动随视口钳制保证主区 >= 620px）
  const [leftWidth, setLeftWidth] = useState(LEFT_DEFAULT);
  const [rightWidth, setRightWidth] = useState(RIGHT_DEFAULT);
  const leftWidthRef = useRef(leftWidth);
  leftWidthRef.current = leftWidth;
  const rightWidthRef = useRef(rightWidth);
  rightWidthRef.current = rightWidth;

  useEffect(() => {
    const clampOnResize = () => {
      const [nl, nr] = clampRailWidths(leftWidthRef.current, rightWidthRef.current, window.innerWidth);
      setLeftWidth(nl);
      setRightWidth(nr);
    };
    clampOnResize();
    window.addEventListener("resize", clampOnResize);
    return () => window.removeEventListener("resize", clampOnResize);
  }, []);

  // 跨页持久化状态统一托管在 App 顶层，7 页切换零丢失
  const [slots, setSlots] = useState<SlotPaths>(EMPTY_SLOTS);
  const [diagMode, setDiagMode] = useState<"mock" | "api">("mock");
  const [maskIp, setMaskIp] = useState(true);
  const [slotsCollapsed, setSlotsCollapsed] = useState(false);
  const [phySelectedPath, setPhySelectedPath] = useState("");
  const [phyStream, setPhyStream] = useState<"流1" | "流2">("流1");
  const [pingSelectedPath, setPingSelectedPath] = useState("");

  const [result, setResult] = useState<DiagnosisResultPayload | null>(null);
  const [diagResultSeq, setDiagResultSeq] = useState(0);
  const [staleInput, setStaleInput] = useState(false);
  const [diagRunning, setDiagRunning] = useState(false);
  const [diagError, setDiagError] = useState<string | null>(null);
  const [progressPct, setProgressPct] = useState(0);
  const [progressMsg, setProgressMsg] = useState("");
  const [pipelineSteps, setPipelineSteps] = useState<PipelineStep[]>([]);
  const [elapsedSec, setElapsedSec] = useState(0);
  const startedAtRef = useRef<number | null>(null);

  const [jumpTarget, setJumpTarget] = useState<{ id: string; seq: number } | null>(null);
  const [phyStatus, setPhyStatus] = useState<PhyStatus>(EMPTY_PHY);
  const [pingStatus, setPingStatus] = useState<PingStatus>(EMPTY_PING);
  const [decoderStatus, setDecoderStatus] = useState<DecoderStatus>(EMPTY_DECODER);
  const [decoderStatusLoaded, setDecoderStatusLoaded] = useState(false);
  const [decoderProgress, setDecoderProgress] = useState<DecoderProgressState | null>(null);
  const [decoderSelectedPath, setDecoderSelectedPath] = useState("");
  const [decoderAutoAccess, setDecoderAutoAccess] = useState(true);
  const [accessReport, setAccessReport] = useState<AccessAnalysisReport | null>(null);
  const [decoderRefreshSeq, setDecoderRefreshSeq] = useState(0);
  const userOverrodeDecoderPathRef = useRef(false);
  const lastMainPcapRef = useRef("");
  const autoDecodedPathRef = useRef("");
  const [apiKeySet, setApiKeySet] = useState(false);
  const [assistantOpen, setAssistantOpen] = useState(false);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);
  const [chatModel, setChatModel] = useState("");
  const [chatSending, setChatSending] = useState(false);
  const chatSendingRef = useRef(false);
  chatSendingRef.current = chatSending;
  const chatSessionSeqRef = useRef(0);
  const chatAskAbortRef = useRef<AbortController | null>(null);
  const chatHistAbortRef = useRef<AbortController | null>(null);
  const [chatPendingQuestion, setChatPendingQuestion] = useState<string | null>(null);
  const [chatError, setChatError] = useState<string | null>(null);
  const [chatLastFailedQuestion, setChatLastFailedQuestion] = useState<string | null>(null);
  const [lightbox, setLightbox] = useState<{ src: string; title: string } | null>(null);

  const startResize = useCallback(
    (side: "left" | "right", startWidth: number, e: ReactPointerEvent<HTMLDivElement>) => {
      e.preventDefault();
      const startX = e.clientX;
      const prevSelect = document.body.style.userSelect;
      const prevCursor = document.body.style.cursor;
      document.body.style.userSelect = "none";
      document.body.style.cursor = "col-resize";

      const onMove = (ev: PointerEvent) => {
        const dx = ev.clientX - startX;
        if (side === "left") {
          const [nl, nr] = clampRailWidths(startWidth + dx, rightWidthRef.current, window.innerWidth, "left");
          setLeftWidth(nl);
          setRightWidth(nr);
        } else {
          const [nl, nr] = clampRailWidths(leftWidthRef.current, startWidth - dx, window.innerWidth, "right");
          setLeftWidth(nl);
          setRightWidth(nr);
        }
      };

      const onUp = () => {
        document.body.style.userSelect = prevSelect;
        document.body.style.cursor = prevCursor;
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
      };

      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
    },
    [],
  );

  const alertCount = useMemo(() => {
    if (!result) return 0;
    return result.evidences.filter((e) => e.severity === "CRITICAL" || e.severity === "WARN").length;
  }, [result]);

  const invalidateChatSession = useCallback(() => {
    chatSessionSeqRef.current += 1;
    chatAskAbortRef.current?.abort();
    chatAskAbortRef.current = null;
    chatHistAbortRef.current?.abort();
    chatHistAbortRef.current = null;
    setChatSending(false);
    setChatPendingQuestion(null);
    setChatMessages([]);
    setChatError(null);
    setChatLastFailedQuestion(null);
  }, []);

  const refreshLatestResult = useCallback(async () => {
    try {
      const latest = await api.getLatestResult();
      setResult(latest);
      setDiagResultSeq((n) => n + 1);
      if (latest.pipeline_steps && latest.pipeline_steps.length === 4) {
        setPipelineSteps(latest.pipeline_steps);
      }
      setDiagError(null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) return;
      notify(err instanceof ApiError ? err.message : "读取最新诊断结果失败", "error");
    }
  }, [notify]);

  const refreshPhyStatus = useCallback(async () => {
    try {
      const next = await api.getPhyStatus();
      setPhyStatus(next);
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "同步 PHY 状态失败", "error");
    }
  }, [notify]);

  const refreshDecoderAccessReport = useCallback(async () => {
    try {
      const rep = await api.getDecoderAccessReport();
      setAccessReport(rep);
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setAccessReport(null);
        return;
      }
      notify(err instanceof ApiError ? err.message : "读取接入流程分析报告失败", "error");
    }
  }, [notify]);

  const refreshDecoderStatus = useCallback(async () => {
    try {
      const st = await api.getDecoderStatus();
      setDecoderStatus(st);
      setDecoderRefreshSeq((n) => n + 1);
      if (st.pcap_path) {
        setDecoderSelectedPath((prev) => prev || st.pcap_path);
      }
      if (st.has_access_report) {
        void refreshDecoderAccessReport();
      } else {
        setAccessReport(null);
      }
    } catch {
      // 初始同步异常静默忽略，由用户触发时明确提示
    } finally {
      setDecoderStatusLoaded(true);
    }
  }, [refreshDecoderAccessReport]);

  useEffect(() => {
    setUnauthorizedHandler(() => setSessionExpired(true));
    let alive = true;
    api
      .getSession()
      .then((snap) => {
        if (!alive) return;
        setPhyStatus(snap.tools.phy);
        setPingStatus(snap.tools.ping);
        setDiagRunning(snap.diagnosis.running);
        setDiagError(snap.diagnosis.error);
        if (typeof snap.diagnosis.progress_pct === "number") {
          setProgressPct(snap.diagnosis.progress_pct);
        }
        if (snap.diagnosis.progress_message) {
          setProgressMsg(snap.diagnosis.progress_message);
        }
        if (snap.diagnosis.pipeline_steps && snap.diagnosis.pipeline_steps.length === 4) {
          setPipelineSteps(snap.diagnosis.pipeline_steps);
        }
        if (snap.diagnosis.running) {
          startedAtRef.current = performance.now();
        }
        setSessionReady(true);
        if (snap.diagnosis.has_result) {
          void refreshLatestResult();
        }
        void refreshDecoderStatus();
        void api
          .getSettings()
          .then((cfg) => {
            if (!alive) return;
            setApiKeySet(cfg.api_key_set);
            setChatModel(cfg.model || "");
          })
          .catch(() => undefined);
        const initChatSeq = chatSessionSeqRef.current;
        const initHistCtrl = new AbortController();
        chatHistAbortRef.current?.abort();
        chatHistAbortRef.current = initHistCtrl;
        void api
          .getChatHistory(initHistCtrl.signal)
          .then((hist) => {
            if (!alive || initChatSeq !== chatSessionSeqRef.current) return;
            setChatMessages(hist.messages || []);
            setApiKeySet(hist.api_key_set);
            if (hist.model) setChatModel(hist.model);
          })
          .catch(() => undefined);
      })
      .catch((err) => {
        if (!alive) return;
        if (err instanceof ApiError && err.status === 401) {
          setSessionExpired(true);
        } else {
          notify(err instanceof ApiError ? err.message : "初始化本地会话失败", "error");
        }
      });
    return () => {
      alive = false;
      setUnauthorizedHandler(null);
    };
  }, [notify, refreshLatestResult, refreshDecoderStatus]);

  useEffect(() => {
    if (!diagRunning) return;
    if (startedAtRef.current === null) startedAtRef.current = performance.now();
    const timer = window.setInterval(() => {
      if (startedAtRef.current !== null) {
        setElapsedSec((performance.now() - startedAtRef.current) / 1000);
      }
    }, 100);
    return () => window.clearInterval(timer);
  }, [diagRunning]);

  const { status: sseStatus } = useSSE(sessionReady && !sessionExpired, {
    onTaskStarted: (d) => {
      startedAtRef.current = performance.now();
      setElapsedSec(0);
      setDiagRunning(true);
      setDiagError(null);
      setProgressPct(typeof d.pct === "number" ? d.pct : 0);
      setProgressMsg("已提交诊断任务，准备解析日志...");
      if (d.steps && d.steps.length === 4) {
        setPipelineSteps(d.steps);
      }
    },
    onTaskProgress: (d) => {
      if (typeof d.pct === "number") {
        setProgressPct((prev) => Math.max(prev, d.pct ?? prev));
      }
      if (d.message) {
        setProgressMsg(d.message);
      }
      if (d.steps && d.steps.length === 4) {
        setPipelineSteps(d.steps);
      }
    },
    onTaskCompleted: (d) => {
      setDiagRunning(false);
      setDiagError(null);
      startedAtRef.current = null;
      setStaleInput(false);
      setProgressPct(100);
      setProgressMsg("");
      if (d.steps && d.steps.length === 4) {
        setPipelineSteps(d.steps);
      }
      invalidateChatSession();
      void refreshLatestResult();
      notify(`诊断完成（${d.elapsed.toFixed(2)}s · ${d.evidence_count} 条证据 · ${d.chart_count} 张图表）`, "success");
    },
    onTaskFailed: (d) => {
      setDiagRunning(false);
      setDiagError(d.error || "诊断执行失败");
      startedAtRef.current = null;
      setProgressMsg("");
      notify(d.error || "诊断执行失败", "error", 5000);
    },
    onPhyStarted: () => {
      setPhyStatus((prev) => ({ ...prev, running: true, error: null }));
    },
    onPhyCompleted: () => {
      void refreshPhyStatus();
      notify("独立 PHY 频偏分析完成", "success");
    },
    onPhyFailed: (d) => {
      void refreshPhyStatus();
      notify(`PHY 频偏分析失败（${d.stage_label}）：${d.reason}`, "error", 5000);
    },
    onDecoderStarted: (d) => {
      setDecoderProgress({ decode_gen: d.decode_gen, parsed: 0, frame: 0 });
      setAccessReport(null);
      setDecoderStatus((prev) => ({
        ...prev,
        decode_gen: d.decode_gen,
        decoding: true,
        analyzing: false,
        pcap_name: d.pcap_name,
        total_rows: 0,
        has_access_report: false,
        error: null,
        access_error: null,
      }));
    },
    onDecoderProgress: (d) => {
      setDecoderProgress({
        decode_gen: d.decode_gen,
        parsed: d.parsed ?? d.parsed_count ?? 0,
        frame: d.frame ?? d.current_frame ?? 0,
      });
    },
    onDecoderCompleted: (d) => {
      setDecoderProgress(null);
      void refreshDecoderStatus();
      notify(`信令解码完成（${d.total_rows} 帧 · ${d.elapsed.toFixed(2)}s）`, "success");
    },
    onDecoderFailed: (d) => {
      setDecoderProgress(null);
      void refreshDecoderStatus();
      notify(d.error || "信令解码失败", "error", 5000);
    },
    onDecoderAccessStarted: () => {
      setDecoderStatus((prev) => ({ ...prev, analyzing: true, access_error: null }));
    },
    onDecoderAccessCompleted: (d) => {
      void refreshDecoderStatus();
      void refreshDecoderAccessReport();
      notify(`接入流程分析完成（${d.total_attempts} 次 · 成功 ${d.success_count} · 失败 ${d.failure_total}）`, "success");
    },
    onDecoderAccessFailed: (d) => {
      void refreshDecoderStatus();
      notify(d.error || "接入流程深度分析失败", "error", 5000);
    },
  });

  const handleChangeSlots = (next: SlotPaths, markStale = true) => {
    setSlots(next);
    if (markStale && result) setStaleInput(true);
  };

  const handleClearAllSlots = () => {
    setSlots(EMPTY_SLOTS);
    setSlotsCollapsed(false);
    if (result) {
      setStaleInput(true);
      notify("输入槽位已清空，下方仍保留上次诊断结果。", "info");
    } else {
      notify("已清空全部输入槽位", "info");
    }
  };

  const handleStartDiagnose = async () => {
    try {
      startedAtRef.current = performance.now();
      setElapsedSec(0);
      setDiagRunning(true);
      setDiagError(null);
      setProgressPct(0);
      setProgressMsg("正在启动跨源诊断流程...");
      await api.startDiagnose({
        mode: diagMode,
        mask_ip: maskIp,
        pcap: slots.pcap,
        du: slots.du,
        cu_debug: slots.cu_debug,
        cu_stats: slots.cu_stats,
        phy: slots.phy,
      });
    } catch (err) {
      setDiagRunning(false);
      startedAtRef.current = null;
      if (err instanceof ApiError && err.status === 409) {
        notify("已有诊断任务正在运行中，请等待当前任务完成。", "warn");
      } else {
        const msg = err instanceof ApiError ? err.message : "启动诊断失败";
        setDiagError(msg);
        notify(msg, "error", 5000);
      }
    }
  };

  const handleManualSelectDecoderPath = useCallback((path: string) => {
    userOverrodeDecoderPathRef.current = true;
    setDecoderSelectedPath(path);
  }, []);

  const handleOpenWebDecoderFromSlot = useCallback(() => {
    userOverrodeDecoderPathRef.current = false;
    autoDecodedPathRef.current = "";
    if (slots.pcap[0]) {
      setDecoderSelectedPath(slots.pcap[0]);
    }
    setNav("decoder");
  }, [slots.pcap]);

  const handleStartDecoderDecode = useCallback(
    async (pcapPath: string, opts?: { autoAccess?: boolean; forceRestart?: boolean }) => {
      try {
        setDecoderSelectedPath(pcapPath);
        await api.startDecoderDecode({
          pcap_path: pcapPath,
          auto_access: opts?.autoAccess ?? false,
          force_restart: opts?.forceRestart ?? false,
        });
      } catch (err) {
        notify(err instanceof ApiError ? err.message : "启动信令解码失败", "error", 5000);
      }
    },
    [notify],
  );

  // 主槽抓包变化时自动同步到信令解码器，并清除用户手动覆盖标记
  const mainPcap = slots.pcap[0] || "";
  useEffect(() => {
    if (mainPcap === lastMainPcapRef.current) return;
    lastMainPcapRef.current = mainPcap;
    if (mainPcap) {
      userOverrodeDecoderPathRef.current = false;
      autoDecodedPathRef.current = "";
      setDecoderSelectedPath(mainPcap);
    }
  }, [mainPcap]);

  // 切入「信令解码器」时自动带入主槽抓包并触发首次解码（已解码则复用，手动覆盖则不覆盖）
  useEffect(() => {
    if (nav !== "decoder" || !sessionReady || sessionExpired || !decoderStatusLoaded) return;
    if (!mainPcap || userOverrodeDecoderPathRef.current) return;
    if (!decoderStatus.tshark_ready || decoderStatus.decoding) return;
    const normMain = normalizePathKey(mainPcap);
    const normLoaded = normalizePathKey(decoderStatus.pcap_path);
    if (normLoaded === normMain && decoderStatus.total_rows > 0) {
      autoDecodedPathRef.current = normMain;
      return;
    }
    if (autoDecodedPathRef.current === normMain) return;
    autoDecodedPathRef.current = normMain;
    setDecoderSelectedPath(mainPcap);
    void handleStartDecoderDecode(mainPcap, { autoAccess: decoderAutoAccess, forceRestart: false });
  }, [
    nav,
    sessionReady,
    sessionExpired,
    decoderStatusLoaded,
    mainPcap,
    decoderStatus.tshark_ready,
    decoderStatus.decoding,
    decoderStatus.pcap_path,
    decoderStatus.total_rows,
    decoderAutoAccess,
    handleStartDecoderDecode,
  ]);

  const handleRunDecoderAccess = useCallback(
    async (force: boolean) => {
      try {
        const res = await api.startDecoderAccess(force);
        if (res.cached) {
          await refreshDecoderAccessReport();
          notify("已载入缓存的接入流程深度分析报告", "info");
        } else {
          setDecoderStatus((prev) => ({ ...prev, analyzing: true, access_error: null }));
        }
      } catch (err) {
        notify(err instanceof ApiError ? err.message : "启动接入流程深度分析失败", "error", 5000);
      }
    },
    [notify, refreshDecoderAccessReport],
  );

  const handleOpenLocal = useCallback(
    async (target: "report" | "output_dir") => {
      try {
        await api.openLocal({ target });
      } catch (err) {
        notify(err instanceof ApiError ? err.message : "打开本地文件失败", "error");
      }
    },
    [notify],
  );

  const handleJumpEvidence = useCallback((id: string) => {
    setNav("evidence");
    setJumpTarget((prev) => ({ id, seq: (prev?.seq ?? 0) + 1 }));
  }, []);

  const handleOpenAssistant = useCallback(() => {
    setAssistantOpen(true);
    const reqSeq = chatSessionSeqRef.current;
    chatHistAbortRef.current?.abort();
    const ctrl = new AbortController();
    chatHistAbortRef.current = ctrl;
    void api
      .getChatHistory(ctrl.signal)
      .then((hist) => {
        if (reqSeq !== chatSessionSeqRef.current) return;
        setApiKeySet(hist.api_key_set);
        if (hist.model) setChatModel(hist.model);
        if (!chatSendingRef.current) setChatMessages(hist.messages || []);
      })
      .catch(() => undefined);
  }, []);

  const handleSendChat = useCallback(
    async (question: string): Promise<boolean> => {
      if (chatSending || !result) return false;
      const reqSeq = chatSessionSeqRef.current;
      chatAskAbortRef.current?.abort();
      const ctrl = new AbortController();
      chatAskAbortRef.current = ctrl;
      setChatSending(true);
      setChatPendingQuestion(question);
      setChatError(null);
      try {
        const res = await api.askChat({ question, mask_ip: maskIp }, ctrl.signal);
        if (reqSeq !== chatSessionSeqRef.current) return false;
        setChatMessages((prev) => [...prev, res.user_message, res.assistant_message]);
        if (res.model) setChatModel(res.model);
        setChatLastFailedQuestion(null);
        return true;
      } catch (err) {
        if (err instanceof DOMException && err.name === "AbortError") return false;
        if (reqSeq !== chatSessionSeqRef.current) return false;
        const msg = err instanceof ApiError ? err.message : "AI 追问请求失败，请稍后重试";
        setChatError(msg);
        setChatLastFailedQuestion(question);
        return false;
      } finally {
        if (reqSeq === chatSessionSeqRef.current) {
          setChatSending(false);
          setChatPendingQuestion(null);
        }
      }
    },
    [chatSending, result, maskIp],
  );

  const handleResetChat = useCallback(async () => {
    invalidateChatSession();
    try {
      await api.resetChat();
      notify("已清空本次诊断对话历史", "info");
    } catch (err) {
      notify(err instanceof ApiError ? err.message : "清空对话失败", "error");
    }
  }, [invalidateChatSession, notify]);

  const handleJumpEvidenceFromAssistant = useCallback(
    (id: string) => {
      setAssistantOpen(false);
      handleJumpEvidence(id);
    },
    [handleJumpEvidence],
  );

  const handleZoomImage = useCallback((src: string, title: string) => {
    setLightbox({ src, title });
  }, []);

  return (
    <MotionConfig reducedMotion="user">
      <div className="h-screen w-screen overflow-hidden flex bg-white text-[#0F1419]">
        <Sidebar active={nav} alertCount={alertCount} width={leftWidth} onSelect={setNav} />
        <ResizeHandle
          side="left"
          onStartDrag={(e) => startResize("left", leftWidth, e)}
          onReset={() => setLeftWidth(LEFT_DEFAULT)}
        />

        <main className="flex-1 min-w-0 h-full overflow-y-auto overflow-x-hidden">
          <div className={nav === "decoder" ? "w-full max-w-[1440px] mx-auto px-5 py-4" : "max-w-[880px] mx-auto px-6 py-5"}>
            {sessionExpired && (
              <div className="mb-4 flex items-center gap-2.5 px-4 py-3 rounded-[16px] bg-[rgba(249,24,128,0.10)] border border-[rgba(249,24,128,0.24)] text-[13px] text-[#C4006B] font-medium">
                <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0" />
                本地安全会话已失效（HTTP 401）。请关闭当前窗口并重新启动工作台。
              </div>
            )}

            {!sessionExpired && sseStatus === "reconnecting" && (
              <div className="mb-4 flex items-center gap-2.5 px-4 py-2.5 rounded-[16px] bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.28)] text-[13px] text-[#9A6206] font-medium">
                <WifiOff className="h-4 w-4 text-[#F5A623] shrink-0" />
                与本地诊断服务的实时连接暂时中断，正在自动重连…
              </div>
            )}

            {nav === "overview" && (
              <OverviewTab
                slots={slots}
                result={result}
                running={diagRunning}
                progressPct={progressPct}
                progressMsg={progressMsg}
                elapsedSec={elapsedSec}
                staleInput={staleInput}
                apiKeySet={apiKeySet}
                diagMode={diagMode}
                maskIp={maskIp}
                slotsCollapsed={slotsCollapsed}
                onChangeMode={setDiagMode}
                onChangeMaskIp={setMaskIp}
                onToggleSlotsCollapsed={() => setSlotsCollapsed((v) => !v)}
                onChangeSlots={handleChangeSlots}
                onClearAllSlots={handleClearAllSlots}
                onStartDiagnose={() => void handleStartDiagnose()}
                onJumpEvidence={handleJumpEvidence}
                onOpenDecoder={handleOpenWebDecoderFromSlot}
                onOpenReport={() => void handleOpenLocal("report")}
                onOpenOutputDir={() => void handleOpenLocal("output_dir")}
                onGoSettings={() => setNav("settings")}
                onOpenAssistant={handleOpenAssistant}
                onNotify={notify}
              />
            )}

            {nav === "evidence" && (
              <EvidenceTab
                evidences={result?.evidences ?? []}
                hasResult={Boolean(result)}
                jumpTarget={jumpTarget}
                onGoOverview={() => setNav("overview")}
                onNotify={notify}
              />
            )}

            {nav === "charts" && (
              <ChartsTab
                charts={result?.charts ?? []}
                diagSeq={diagResultSeq}
                onZoom={handleZoomImage}
                onGoOverview={() => setNav("overview")}
                onNotify={notify}
              />
            )}

            {nav === "phy" && (
              <PhyView
                status={phyStatus}
                selectedPath={phySelectedPath}
                stream={phyStream}
                mainPhyFiles={slots.phy}
                onChangeSelectedPath={setPhySelectedPath}
                onChangeStream={setPhyStream}
                onRefreshStatus={refreshPhyStatus}
                onZoomImage={handleZoomImage}
                onNotify={notify}
              />
            )}

            {nav === "ping" && (
              <PingView
                status={pingStatus}
                selectedPath={pingSelectedPath}
                onChangeSelectedPath={setPingSelectedPath}
                onUpdateStatus={setPingStatus}
                onZoomImage={handleZoomImage}
                onNotify={notify}
              />
            )}

            {nav === "decoder" && (
              <DecoderWorkspace
                status={decoderStatus}
                progress={decoderProgress}
                selectedPath={decoderSelectedPath}
                autoAccess={decoderAutoAccess}
                accessReport={accessReport}
                refreshSeq={decoderRefreshSeq}
                mainPcapFiles={slots.pcap}
                signalingOverview={result?.signaling_overview ?? null}
                onManualSelectPath={handleManualSelectDecoderPath}
                onChangeAutoAccess={setDecoderAutoAccess}
                onStartDecode={handleStartDecoderDecode}
                onRunAccess={handleRunDecoderAccess}
                onNotify={notify}
              />
            )}

            {nav === "settings" && (
              <SettingsView
                aiMeta={result?.ai_meta ?? null}
                onApiKeyStatusChange={setApiKeySet}
                onNotify={notify}
              />
            )}
          </div>
        </main>

        {nav !== "decoder" && (
          <div className="hidden min-[1180px]:flex shrink-0 h-full">
            <ResizeHandle
              side="right"
              onStartDrag={(e) => startResize("right", rightWidth, e)}
              onReset={() => setRightWidth(RIGHT_DEFAULT)}
            />
            <RightRail
              width={rightWidth}
              slots={slots}
              result={result}
              running={diagRunning}
              diagError={diagError}
              diagMode={diagMode}
              elapsedSec={elapsedSec}
              pipelineSteps={pipelineSteps}
              onOpenReport={() => void handleOpenLocal("report")}
              onOpenOutputDir={() => void handleOpenLocal("output_dir")}
            />
          </div>
        )}

        {result && !assistantOpen && (
          <button
            type="button"
            onClick={handleOpenAssistant}
            style={{ bottom: toasts.length > 0 ? 24 + toasts.length * 74 : 20 }}
            title="向 AI 助手追问本次诊断结果"
            aria-label="打开 AI 追问助手"
            className="group fixed right-5 z-40 inline-flex items-center gap-1.5 h-10 px-4 rounded-full bg-white border border-[rgba(120,86,255,0.34)] text-[#3D2F7A] hover:bg-[#7856FF] hover:text-white hover:border-[#7856FF] shadow-[0_8px_24px_rgba(120,86,255,0.18)] text-[13px] font-bold whitespace-nowrap cursor-pointer transition-[bottom,background-color,color,border-color] duration-200 spring-press active:scale-[0.95] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#7856FF]/40"
          >
            <Sparkles className="h-4 w-4 shrink-0" />
            <span>AI 追问</span>
            {chatMessages.length > 0 && (
              <span className="ml-0.5 px-1.5 py-0 rounded-full bg-[rgba(120,86,255,0.14)] group-hover:bg-white/20 text-[11px] font-bold tabular-nums">
                {Math.floor(chatMessages.length / 2)}
              </span>
            )}
          </button>
        )}

        <AiAssistantDrawer
          open={assistantOpen && Boolean(result)}
          messages={chatMessages}
          sending={chatSending}
          pendingQuestion={chatPendingQuestion}
          error={chatError}
          lastFailedQuestion={chatLastFailedQuestion}
          apiKeySet={apiKeySet}
          model={chatModel || result?.model || ""}
          maskIp={maskIp}
          evidenceIds={result?.evidences.map((e) => e.id) ?? []}
          domainLabel={result?.root_cause_domain_label ?? ""}
          onClose={() => setAssistantOpen(false)}
          onSend={handleSendChat}
          onReset={() => void handleResetChat()}
          onDismissError={() => setChatError(null)}
          onJumpEvidence={handleJumpEvidenceFromAssistant}
          onGoSettings={() => setNav("settings")}
          onNotify={notify}
        />

        <Lightbox
          src={lightbox?.src ?? null}
          title={lightbox?.title ?? ""}
          onClose={() => setLightbox(null)}
        />
        <GlobalContextMenu onNotify={notify} />
        <ToastContainer toasts={toasts} onDismiss={dismiss} />
      </div>
    </MotionConfig>
  );
}
