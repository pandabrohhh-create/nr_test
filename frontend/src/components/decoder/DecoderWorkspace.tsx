import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardPaste,
  Download,
  ExternalLink,
  FolderOpen,
  Loader2,
  Play,
  Radio,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type {
  AccessAnalysisReport,
  DecoderProgressState,
  DecoderStatus,
  SignalingOverview,
} from "../../api/types";
import { SignalingTab } from "../diagnosis/SignalingTab";
import { PastePathsModal } from "../ui/overlays";
import { Badge, Button, Card, SegmentedControl, StaggerSection, Switch, basename } from "../ui/primitives";
import { AccessAnalysisPanel } from "./AccessAnalysisPanel";
import { FrameDetailDrawer } from "./FrameDetailDrawer";
import { FramesPanel } from "./FramesPanel";
import {
  DEFAULT_FRAME_FILTERS,
  type FrameFilters,
  defaultCsvFilename,
  toApiFrameFilters,
} from "./decoderUtils";

type SubView = "frames" | "access" | "overview";

export function DecoderWorkspace({
  status,
  progress,
  selectedPath,
  autoAccess,
  accessReport,
  refreshSeq,
  mainPcapFiles,
  signalingOverview,
  openingLegacy,
  onManualSelectPath,
  onChangeAutoAccess,
  onStartDecode,
  onRunAccess,
  onOpenLegacyDecoder,
  onNotify,
}: {
  status: DecoderStatus;
  progress: DecoderProgressState | null;
  selectedPath: string;
  autoAccess: boolean;
  accessReport: AccessAnalysisReport | null;
  refreshSeq: number;
  mainPcapFiles: string[];
  signalingOverview: SignalingOverview | null;
  openingLegacy: boolean;
  onManualSelectPath: (path: string) => void;
  onChangeAutoAccess: (next: boolean) => void;
  onStartDecode: (pcapPath: string, opts?: { autoAccess?: boolean; forceRestart?: boolean }) => Promise<void>;
  onRunAccess: (force: boolean) => Promise<void>;
  onOpenLegacyDecoder: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const [subView, setSubView] = useState<SubView>("frames");
  const [filters, setFilters] = useState<FrameFilters>(DEFAULT_FRAME_FILTERS);
  const [drawerFrame, setDrawerFrame] = useState<number | null>(null);
  const [jumpHighlight, setJumpHighlight] = useState<{ frame: number; seq: number } | null>(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [exportingCsv, setExportingCsv] = useState(false);

  const jumpSeqRef = useRef(0);
  const lastPcapRef = useRef(status.pcap_path);

  // 切换新抓包完成解码时重置旧筛选与抽屉，防止残留跨包过滤条件
  useEffect(() => {
    if (status.pcap_path && status.pcap_path !== lastPcapRef.current) {
      lastPcapRef.current = status.pcap_path;
      setFilters((prev) => ({ ...DEFAULT_FRAME_FILTERS, page_size: prev.page_size }));
      setDrawerFrame(null);
      setJumpHighlight(null);
    }
  }, [status.pcap_path]);

  // 主诊断概览消失时若停留在 overview 子视图则自动回切 frames
  useEffect(() => {
    if (!signalingOverview && subView === "overview") {
      setSubView("frames");
    }
  }, [signalingOverview, subView]);

  const effectivePath = selectedPath || status.pcap_path;

  const handlePickPcap = async () => {
    try {
      const res = await api.pickDialog({
        mode: "file",
        title: "选择 5G 控制面信令抓包文件",
        filters: [
          ["抓包文件", "*.pcap *.pcapng"],
          ["全部文件", "*.*"],
        ],
      });
      if (!res.cancelled && res.paths[0]) {
        onManualSelectPath(res.paths[0]);
      }
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "打开文件选择框失败", "error");
    }
  };

  const handleExportCsv = async () => {
    if (exportingCsv || status.total_rows === 0) return;
    setExportingCsv(true);
    try {
      const pick = await api.pickDialog({
        mode: "save_png",
        title: "导出过滤后的信令表为 CSV",
        filters: [["CSV 表格", "*.csv"]],
        default_name: defaultCsvFilename(status.pcap_name),
      });
      if (pick.cancelled || !pick.paths[0]) return;
      let dst = pick.paths[0];
      if (!dst.toLowerCase().endsWith(".csv") && dst.toLowerCase().endsWith(".png")) {
        dst = `${dst.slice(0, -4)}.csv`;
      }
      const res = await api.exportDecoderCsv(dst, toApiFrameFilters(filters));
      onNotify(`已导出 ${res.exported_rows} 条信令至 ${basename(res.saved_path)}`, "success");
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "导出 CSV 失败", "error");
    } finally {
      setExportingCsv(false);
    }
  };

  const handleFilterFromAccess = useCallback(
    (patch: { attempt_id?: string; crnti?: string; imsi?: string }) => {
      setFilters((prev) => ({
        ...DEFAULT_FRAME_FILTERS,
        page_size: prev.page_size,
        attempt_id: patch.attempt_id ?? "",
        crnti: patch.crnti ?? "ALL",
        imsi: patch.imsi ?? "ALL",
        page: 1,
      }));
      setSubView("frames");
    },
    [],
  );

  const handleJumpFrame = useCallback(
    async (frameNum: number, openDrawer = false) => {
      try {
        const loc = await api.locateDecoderFrame(frameNum, toApiFrameFilters(filters, true));
        if (!loc.found) {
          onNotify(`未在已解码信令表中找到第 #${frameNum} 帧`, "warn");
          return;
        }
        if (loc.hidden_by_filter) {
          onNotify(`第 #${frameNum} 帧被当前筛选隐藏，已自动重置筛选并定位`, "info");
          setFilters({ ...DEFAULT_FRAME_FILTERS });
        }
        setSubView("frames");
        setJumpHighlight({ frame: frameNum, seq: ++jumpSeqRef.current });
        if (openDrawer) {
          setDrawerFrame(frameNum);
        }
      } catch (err) {
        onNotify(err instanceof ApiError ? err.message : "跳帧定位失败", "error");
      }
    },
    [filters, onNotify],
  );

  const subOptions: { value: SubView; label: string }[] = [
    { value: "frames", label: `信令帧列表 (${status.total_rows})` },
    {
      value: "access",
      label: accessReport
        ? `接入流程深度分析 (${accessReport.summary.total_attempts})`
        : "接入流程深度分析（待分析）",
    },
    ...(signalingOverview ? [{ value: "overview" as SubView, label: "群体诊断概览" }] : []),
  ];

  return (
    <div className="space-y-4 min-w-0 pb-6">
      {/* 顶部 X 风格大圆角控制卡 */}
      <StaggerSection index={0}>
        <Card className="p-4 space-y-3">
          <div className="flex items-center justify-between gap-2.5 flex-wrap">
            <div className="flex items-center gap-2.5">
              <div className="h-9 w-9 rounded-[12px] bg-[rgba(29,155,240,0.12)] text-[#1D9BF0] flex items-center justify-center shrink-0">
                <Radio className="h-5 w-5" />
              </div>
              <h1 className="text-[20px] font-extrabold text-[#0F1419] tracking-tight">信令解码器</h1>
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <Button size="sm" variant="secondary" onClick={() => void handlePickPcap()}>
                <FolderOpen className="h-3.5 w-3.5 text-[#1D9BF0]" />
                选择抓包
              </Button>
              <Button size="sm" variant="secondary" onClick={() => setPasteOpen(true)}>
                <ClipboardPaste className="h-3.5 w-3.5" />
                粘贴路径
              </Button>

              <Switch checked={autoAccess} onChange={onChangeAutoAccess} label="解码后自动分析接入" />

              <Button
                size="sm"
                variant="primary"
                disabled={!effectivePath || !status.tshark_ready}
                onClick={() =>
                  effectivePath && void onStartDecode(effectivePath, { autoAccess, forceRestart: status.decoding })
                }
              >
                {status.decoding ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Play className="h-3.5 w-3.5" />}
                {status.decoding ? "重新解码" : "解码提取信令"}
              </Button>

              <Button
                size="sm"
                variant="secondary"
                disabled={status.total_rows === 0 || status.decoding || exportingCsv}
                onClick={() => void handleExportCsv()}
              >
                <Download className="h-3.5 w-3.5" />
                导出 CSV
              </Button>

              <Button
                size="xs"
                variant="ghost"
                disabled={openingLegacy}
                onClick={onOpenLegacyDecoder}
                title="使用旧版独立桌面信令解码器窗口打开"
                className="text-[#8B98A5] hover:text-[#536471]"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                旧版窗口
              </Button>
            </div>
          </div>

          {/* 抓包路径与状态摘要条 */}
          <div className="flex items-center justify-between gap-2.5 flex-wrap px-3.5 py-2 rounded-[14px] bg-[#F7F9F9] border border-[#EFF3F4] text-[12.5px]">
            <div className="flex items-center gap-2 min-w-0 flex-1">
              <span className="text-[#536471] shrink-0">当前抓包：</span>
              <span className="font-mono-code font-medium text-[#0F1419] truncate" title={effectivePath || "未选择抓包文件"}>
                {effectivePath || "尚未选择 .pcap / .pcapng 文件"}
              </span>
            </div>

            <div className="flex items-center gap-2 flex-wrap shrink-0 tabular-nums">
              {!status.tshark_ready ? (
                <Badge tone="rose">
                  <AlertTriangle className="h-3 w-3" />
                  TShark 未就绪
                </Badge>
              ) : (
                <Badge tone="neutral">
                  共 {status.total_rows} 帧{status.elapsed > 0 ? ` · ${status.elapsed.toFixed(2)}s` : ""}
                </Badge>
              )}
              {status.backfill_applied && (
                <Badge tone="green">
                  <CheckCircle2 className="h-3 w-3" />
                  已命中共享回填缓存
                </Badge>
              )}
              {status.truncation_warning && (
                <Badge tone="amber" className="max-w-[280px] truncate">
                  <AlertTriangle className="h-3 w-3 shrink-0" />
                  尾包截断容错
                </Badge>
              )}
            </div>
          </div>

          {/* 解码实时 SSE 进度条 */}
          {status.decoding && (
            <div className="space-y-1.5 pt-0.5">
              <div className="flex items-center justify-between text-[12.5px] text-[#1A8CD8] font-medium tabular-nums">
                <span className="inline-flex items-center gap-1.5">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  正在调用 TShark 解码控制面信令…
                </span>
                <span>
                  {progress
                    ? `已提取 ${progress.parsed} 条 · 当前帧 #${progress.frame}`
                    : "正在初始化 TShark 流…"}
                </span>
              </div>
              <div className="h-1.5 w-full rounded-full bg-[#EFF3F4] overflow-hidden">
                <div className="h-full w-2/5 rounded-full bg-[#1D9BF0] animate-pulse" />
              </div>
            </div>
          )}

          {status.truncation_warning && !status.decoding && (
            <div className="px-3.5 py-2 rounded-[12px] bg-[rgba(245,166,35,0.12)] border border-[rgba(245,166,35,0.28)] text-[12.5px] text-[#9A6206]">
              {status.truncation_warning}
            </div>
          )}

          {(status.error || status.access_error) && (
            <div className="px-3.5 py-2 rounded-[12px] bg-[rgba(249,24,128,0.08)] border border-[rgba(249,24,128,0.22)] text-[12.5px] text-[#C4006B]">
              {status.error || status.access_error}
            </div>
          )}
        </Card>
      </StaggerSection>

      {/* 内部弹性分段切换子视图 */}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <SegmentedControl
          layoutId="decoder-workspace-subview"
          value={subView}
          onChange={setSubView}
          options={subOptions}
        />
      </div>

      {subView === "frames" && (
        <FramesPanel
          status={status}
          refreshSeq={refreshSeq}
          filters={filters}
          onChangeFilters={setFilters}
          jumpHighlight={jumpHighlight}
          onOpenDetail={setDrawerFrame}
          onNotify={onNotify}
        />
      )}

      {subView === "access" && (
        <AccessAnalysisPanel
          status={status}
          report={accessReport}
          onRunAccess={(force) => void onRunAccess(force)}
          onFilterFrames={handleFilterFromAccess}
          onJumpFrame={(fn, openDrawer) => void handleJumpFrame(fn, openDrawer)}
          onNotify={onNotify}
        />
      )}

      {subView === "overview" && signalingOverview && (
        <SignalingTab
          embedded
          overview={signalingOverview}
          pcapFiles={mainPcapFiles}
          openingDecoder={openingLegacy}
          onOpenDecoder={onOpenLegacyDecoder}
        />
      )}

      <FrameDetailDrawer frame={drawerFrame} onClose={() => setDrawerFrame(null)} onNotify={onNotify} />

      <PastePathsModal
        open={pasteOpen}
        multiple={false}
        title="粘贴抓包文件绝对路径"
        placeholder="例如：D:\logs\5g_capture.pcap"
        onClose={() => setPasteOpen(false)}
        onConfirm={(paths) => paths[0] && onManualSelectPath(paths[0])}
      />
    </div>
  );
}
