import { type RefObject, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AppWindow,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  ClipboardPaste,
  Download,
  FolderOpen,
  Loader2,
  PanelRight,
  Play,
  Radio,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type {
  AccessAnalysisReport,
  DecoderFrameRow,
  DecoderProgressState,
  DecoderStatus,
  SignalingOverview,
} from "../../api/types";
import { SignalingTab } from "../diagnosis/SignalingTab";
import { PastePathsModal } from "../ui/overlays";
import { Badge, Button, Card, SegmentedControl, StaggerSection, Switch, basename, cn } from "../ui/primitives";
import { AccessAnalysisPanel } from "./AccessAnalysisPanel";
import { FrameDetailDrawer } from "./FrameDetailDrawer";
import { type CsvExportSnapshot, FramesPanel } from "./FramesPanel";
import { WindowManagerProvider, useWindowManager } from "./floating/WindowManager";
import { fetchFrameDetailCached } from "./floating/frameDetailStore";
import {
  COLUMN_FILTER_LABELS,
  type FrameFilters,
  createDefaultFrameFilters,
  createEmptyColumnFilters,
  defaultCsvFilename,
  findConflictingColumns,
  rowMatchesKeyword,
  toApiFrameFilters,
} from "./decoderUtils";

type SubView = "frames" | "access" | "overview";
type DetailViewMode = "floating" | "drawer";

interface DecoderWorkspaceProps {
  status: DecoderStatus;
  progress: DecoderProgressState | null;
  selectedPath: string;
  autoAccess: boolean;
  accessReport: AccessAnalysisReport | null;
  refreshSeq: number;
  mainPcapFiles: string[];
  signalingOverview: SignalingOverview | null;
  onManualSelectPath: (path: string) => void;
  onChangeAutoAccess: (next: boolean) => void;
  onStartDecode: (pcapPath: string, opts?: { autoAccess?: boolean; forceRestart?: boolean }) => Promise<void>;
  onRunAccess: (force: boolean) => Promise<void>;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}

const EMPTY_EXPORT_SNAP: CsvExportSnapshot = {
  ready: false,
  decodeGen: 0,
  filterSig: "",
  rowRanges: [],
  count: 0,
};

export function DecoderWorkspace(props: DecoderWorkspaceProps) {
  const tableFocusRef = useRef<HTMLDivElement | null>(null);
  const pcapKey = props.status.pcap_path || props.selectedPath;
  const cacheVersionKey = `g${props.status.decode_gen ?? 0}|b${props.status.backfill_ver ?? 0}`;
  return (
    <WindowManagerProvider
      pcapKey={pcapKey}
      cacheVersionKey={cacheVersionKey}
      returnFocusRef={tableFocusRef}
      onNotify={props.onNotify}
    >
      <DecoderWorkspaceInner {...props} tableFocusRef={tableFocusRef} />
    </WindowManagerProvider>
  );
}

function DecoderWorkspaceInner({
  status,
  progress,
  selectedPath,
  autoAccess,
  accessReport,
  refreshSeq,
  mainPcapFiles,
  signalingOverview,
  onManualSelectPath,
  onChangeAutoAccess,
  onStartDecode,
  onRunAccess,
  onNotify,
  tableFocusRef,
}: DecoderWorkspaceProps & { tableFocusRef: RefObject<HTMLDivElement | null> }) {
  const { windows, hasOpenWindows, openFrame, closeAllWindows, updateFrameMeta } = useWindowManager();
  const [subView, setSubView] = useState<SubView>("frames");
  const [detailMode, setDetailMode] = useState<DetailViewMode>("floating");
  const [filters, setFilters] = useState<FrameFilters>(() => createDefaultFrameFilters());
  const [exportSnap, setExportSnap] = useState<CsvExportSnapshot>(EMPTY_EXPORT_SNAP);
  const [headerCollapsed, setHeaderCollapsed] = useState(false);
  const [drawerFrame, setDrawerFrame] = useState<number | null>(null);
  const [jumpHighlight, setJumpHighlight] = useState<{ frame: number; seq: number } | null>(null);
  const [pasteOpen, setPasteOpen] = useState(false);
  const [exportingCsv, setExportingCsv] = useState(false);

  const filterSig = useMemo(() => JSON.stringify(filters), [filters]);
  const jumpSeqRef = useRef(0);
  const jumpReqIdRef = useRef(0);
  const lastPcapRef = useRef(status.pcap_path);
  const lastBackfillVerRef = useRef(status.backfill_ver ?? 0);
  const windowsRef = useRef(windows);
  windowsRef.current = windows;

  // 切换新抓包完成解码时重置旧筛选、作废导出快照、关闭全部浮窗与抽屉，防止跨包串帧
  useEffect(() => {
    if (status.pcap_path && status.pcap_path !== lastPcapRef.current) {
      lastPcapRef.current = status.pcap_path;
      setExportSnap(EMPTY_EXPORT_SNAP);
      setFilters((prev) => createDefaultFrameFilters(prev.page_size));
      setDrawerFrame(null);
      closeAllWindows(true);
      setJumpHighlight(null);
    }
  }, [status.pcap_path, closeAllWindows]);

  // 重新解码或清空时自动展开顶部并作废快照、清空已开浮窗与帧详情缓存
  useEffect(() => {
    if (status.decoding || status.total_rows === 0) {
      setExportSnap(EMPTY_EXPORT_SNAP);
      setHeaderCollapsed(false);
      setDrawerFrame(null);
      closeAllWindows(true);
    }
  }, [status.decoding, status.total_rows, closeAllWindows]);

  // 切离帧列表、解码代次变化或筛选变更时立即作废旧导出快照，彻底禁止陈旧快照/回退导出
  useEffect(() => {
    if (subView !== "frames") {
      setExportSnap(EMPTY_EXPORT_SNAP);
      return;
    }
    setExportSnap((prev) =>
      prev.decodeGen === status.decode_gen && prev.filterSig === filterSig ? prev : EMPTY_EXPORT_SNAP,
    );
  }, [subView, status.decode_gen, filterSig]);

  // 回填版本递增时（含同一 decode_gen 强制重分析），自动刷新已打开浮窗中的帧元数据（C-RNTI / IMSI）
  useEffect(() => {
    const curVer = status.backfill_ver ?? 0;
    if (curVer === lastBackfillVerRef.current) return;
    lastBackfillVerRef.current = curVer;
    if (curVer <= 0 || windowsRef.current.length === 0) return;
    const ctrl = new AbortController();
    const pairs: { winId: string; frame: number }[] = [];
    for (const w of windowsRef.current) {
      for (const f of w.frames) pairs.push({ winId: w.id, frame: f.frame });
    }
    void Promise.all(
      pairs.map(async ({ winId, frame }) => {
        try {
          const det = await fetchFrameDetailCached(frame, false, ctrl.signal);
          if (ctrl.signal.aborted || !det.row_meta) return;
          updateFrameMeta(winId, frame, {
            protocol: det.row_meta.protocol,
            message: det.msg_types || det.row_meta.message,
            direction: det.row_meta.direction,
            c_rnti: det.row_meta.c_rnti,
            imsi: det.row_meta.imsi,
            time: det.row_meta.time,
          });
        } catch {
          // 切包或中止时静默忽略
        }
      }),
    );
    return () => ctrl.abort();
  }, [status.backfill_ver, updateFrameMeta]);

  const openFrameDetail = useCallback(
    (frameNum: number, row?: DecoderFrameRow) => {
      if (detailMode === "drawer") {
        setDrawerFrame(frameNum);
        return;
      }
      openFrame(
        frameNum,
        row
          ? {
              protocol: row.protocol,
              message: row.message || row.info,
              direction: row.direction,
              c_rnti: row.c_rnti,
              imsi: row.imsi,
              time: row.time,
            }
          : undefined,
      );
    },
    [detailMode, openFrame],
  );

  const toggleDetailMode = useCallback(() => {
    const next: DetailViewMode = detailMode === "floating" ? "drawer" : "floating";
    setDetailMode(next);
    closeAllWindows();
    setDrawerFrame(null);
    onNotify(next === "floating" ? "已切换为多浮窗详情模式" : "已切回旧侧边抽屉模式", "info");
  }, [detailMode, closeAllWindows, onNotify]);

  // 主诊断概览消失时若停留在 overview 子视图则自动回切 frames
  useEffect(() => {
    if (!signalingOverview && subView === "overview") {
      setSubView("frames");
    }
  }, [signalingOverview, subView]);

  const effectivePath = selectedPath || status.pcap_path;
  const canCollapseHeader = status.total_rows > 0 && !status.decoding;
  const effectiveCollapsed = headerCollapsed && canCollapseHeader;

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

  const exportReady =
    subView === "frames" &&
    !status.decoding &&
    status.total_rows > 0 &&
    exportSnap.ready &&
    exportSnap.decodeGen === status.decode_gen &&
    exportSnap.filterSig === filterSig &&
    exportSnap.count > 0;

  const exportButtonTitle =
    subView !== "frames"
      ? "请切回「信令帧列表」视图后导出当前筛选结果"
      : status.decoding
        ? "信令解码进行中，请稍候"
        : !exportSnap.ready || exportSnap.decodeGen !== status.decode_gen || exportSnap.filterSig !== filterSig
          ? "正在同步当前筛选结果，请稍候"
          : exportSnap.count === 0
            ? "当前筛选结果为空，无可导出信令"
            : `导出当前筛选后的 ${exportSnap.count} 条信令为 CSV`;

  const handleExportCsv = async () => {
    if (exportingCsv || !exportReady) return;
    const snap = exportSnap;
    setExportingCsv(true);
    try {
      const pick = await api.pickDialog({
        mode: "save_csv",
        title: "导出当前筛选后的信令表为 CSV",
        filters: [["CSV 表格", "*.csv"]],
        default_name: defaultCsvFilename(status.pcap_name),
      });
      if (pick.cancelled || !pick.paths[0]) return;
      const dst = pick.paths[0];
      const res = await api.exportDecoderCsv(dst, {
        decode_gen: snap.decodeGen,
        row_ranges: snap.rowRanges,
      });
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
        ...createDefaultFrameFilters(prev.page_size),
        attempt_id: patch.attempt_id ?? "",
        columns: {
          ...createEmptyColumnFilters(),
          crnti: patch.crnti ? [patch.crnti] : [],
          imsi: patch.imsi ? [patch.imsi] : [],
        },
      }));
      setSubView("frames");
    },
    [],
  );

  const handleJumpFrame = useCallback(
    async (frameNum: number, openDrawer = false) => {
      const reqId = ++jumpReqIdRef.current;
      try {
        const loc = await api.locateDecoderFrame(
          frameNum,
          toApiFrameFilters(filters, { includeQuery: false, includeSingleColumns: false }),
        );
        if (reqId !== jumpReqIdRef.current) return;
        if (!loc.found) {
          onNotify(`未在已解码信令表中找到第 #${frameNum} 帧`, "warn");
          return;
        }
        const conflicts = loc.row ? findConflictingColumns(loc.row, filters.columns) : [];
        const kw = filters.q.trim().toLowerCase();
        const kwConflict = Boolean(
          filters.only_matches && kw && loc.row && !rowMatchesKeyword(loc.row, kw),
        );

        if (loc.hidden_by_filter) {
          onNotify(`第 #${frameNum} 帧被当前筛选隐藏，已自动重置筛选并定位`, "info");
          setFilters((prev) => createDefaultFrameFilters(prev.page_size));
        } else if (conflicts.length > 0 || kwConflict) {
          const labels = conflicts.map((c) => COLUMN_FILTER_LABELS[c]);
          if (kwConflict) labels.push("仅看匹配");
          onNotify(
            `第 #${frameNum} 帧被筛选（${labels.join("、")}）隐藏，已自动重置冲突条件并定位`,
            "info",
          );
          setFilters((prev) => {
            const nextCols = { ...prev.columns };
            for (const c of conflicts) nextCols[c] = [];
            return {
              ...prev,
              only_matches: kwConflict ? false : prev.only_matches,
              columns: nextCols,
            };
          });
        }
        setSubView("frames");
        setJumpHighlight({ frame: frameNum, seq: ++jumpSeqRef.current });
        if (openDrawer) {
          openFrameDetail(frameNum, loc.row);
        }
      } catch (err) {
        if (reqId !== jumpReqIdRef.current) return;
        onNotify(err instanceof ApiError ? err.message : "跳帧定位失败", "error");
      }
    },
    [filters, onNotify, openFrameDetail],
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

  const compactSubOptions: { value: SubView; label: string }[] = [
    { value: "frames", label: `信令帧 (${status.total_rows})` },
    { value: "access", label: accessReport ? `接入分析 (${accessReport.summary.total_attempts})` : "接入分析" },
    ...(signalingOverview ? [{ value: "overview" as SubView, label: "群体概览" }] : []),
  ];

  return (
    <div className={cn("min-w-0", effectiveCollapsed ? "space-y-2.5 pb-2" : "space-y-4 pb-6")}>
      {effectiveCollapsed ? (
        /* 收起态：约 36px 紧凑单行胶囊栏 */
        <div className="min-h-[36px] flex items-center justify-between gap-2.5 flex-wrap px-3.5 py-1 rounded-full bg-[#F7F9F9] border border-[#E6EBEE]">
          <div className="flex items-center gap-2 min-w-0 flex-wrap">
            <Radio className="h-3.5 w-3.5 text-[#1D9BF0] shrink-0" />
            <span
              className="font-mono-code text-[12.5px] font-semibold text-[#0F1419] truncate max-w-[220px]"
              title={effectivePath}
            >
              {basename(effectivePath) || status.pcap_name || "信令抓包"}
            </span>
            <Badge tone="neutral" className="py-0 text-[11px] tabular-nums">
              共 {status.total_rows} 帧
            </Badge>
            <div className="h-4 w-px bg-[#E6EBEE] hidden sm:block" />
            <div role="tablist" aria-label="信令子视图切换" className="inline-flex items-center gap-1">
              {compactSubOptions.map((opt) => {
                const active = opt.value === subView;
                return (
                  <button
                    key={opt.value}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setSubView(opt.value)}
                    className={cn(
                      "h-6 px-2.5 rounded-full text-[12px] font-semibold whitespace-nowrap cursor-pointer tabular-nums transition-colors spring-press active:scale-[0.96]",
                      active
                        ? "bg-white text-[#1A8CD8] border border-[rgba(29,155,240,0.28)] shadow-[0_1px_3px_rgba(15,20,25,0.06)]"
                        : "text-[#536471] hover:text-[#0F1419] hover:bg-[#EFF3F4] border border-transparent",
                    )}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            {detailMode === "floating" && windows.length > 0 && (
              <Badge tone="blue" className="py-0 text-[11px] tabular-nums">
                浮窗 {windows.length}
              </Badge>
            )}
            <Button
              size="xs"
              variant="ghost"
              onClick={toggleDetailMode}
              className="h-6 px-2 text-[11.5px] text-[#536471]"
              title={detailMode === "floating" ? "当前为多浮窗模式，点击切回旧侧边抽屉" : "当前为旧侧边抽屉，点击切回多浮窗模式"}
            >
              {detailMode === "floating" ? <PanelRight className="h-3.5 w-3.5" /> : <AppWindow className="h-3.5 w-3.5" />}
              {detailMode === "floating" ? "抽屉" : "浮窗"}
            </Button>
            <Button
              size="xs"
              variant="secondary"
              onClick={() => setHeaderCollapsed(false)}
              className="h-6 px-2.5 text-[12px]"
              title="展开顶部抓包控制区"
            >
              <ChevronDown className="h-3.5 w-3.5" />
              展开顶部
            </Button>
          </div>
        </div>
      ) : (
        <>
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
                    disabled={!exportReady || exportingCsv}
                    title={exportButtonTitle}
                    onClick={() => void handleExportCsv()}
                  >
                    <Download className="h-3.5 w-3.5" />
                    导出 CSV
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
                    <div className="h-full rounded-full bg-[#1D9BF0] progress-flow-bar" />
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

          {/* 内部弹性分段切换子视图 + 详情模式回退开关 + 收起顶部 */}
          <div className="flex items-center justify-between gap-3 flex-wrap">
            <SegmentedControl
              layoutId="decoder-workspace-subview"
              value={subView}
              onChange={setSubView}
              options={subOptions}
            />
            <div className="flex items-center gap-1.5 flex-wrap">
              {detailMode === "floating" && windows.length > 0 && (
                <Badge tone="blue" className="tabular-nums">
                  已开 {windows.length} 浮窗
                </Badge>
              )}
              <Button
                size="xs"
                variant="ghost"
                onClick={toggleDetailMode}
                title={detailMode === "floating" ? "当前为多浮窗模式，点击可回退旧侧边抽屉" : "当前为旧侧边抽屉，点击切换多浮窗模式"}
                className="text-[#536471]"
              >
                {detailMode === "floating" ? <PanelRight className="h-3.5 w-3.5" /> : <AppWindow className="h-3.5 w-3.5" />}
                {detailMode === "floating" ? "切回抽屉" : "切回浮窗"}
              </Button>
              {canCollapseHeader && (
                <Button
                  size="xs"
                  variant="secondary"
                  onClick={() => setHeaderCollapsed(true)}
                  title="收起顶部抓包控制区，扩展信令表可视空间"
                >
                  <ChevronUp className="h-3.5 w-3.5" />
                  收起顶部
                </Button>
              )}
            </div>
          </div>
        </>
      )}

      {subView === "frames" && (
        <FramesPanel
          status={status}
          refreshSeq={refreshSeq}
          filters={filters}
          filterSig={filterSig}
          headerCollapsed={effectiveCollapsed}
          overlayOpen={hasOpenWindows || drawerFrame !== null || pasteOpen}
          tableContainerRef={tableFocusRef}
          onExportSnapshotChange={setExportSnap}
          onChangeFilters={setFilters}
          jumpHighlight={jumpHighlight}
          onOpenDetail={openFrameDetail}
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
          openingDecoder={false}
          onOpenDecoder={() => undefined}
        />
      )}

      <FrameDetailDrawer
        frame={detailMode === "drawer" ? drawerFrame : null}
        onClose={() => setDrawerFrame(null)}
        onNotify={onNotify}
      />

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
