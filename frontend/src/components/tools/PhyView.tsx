import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ClipboardPaste,
  Download,
  ExternalLink,
  FolderOpen,
  FolderOutput,
  Import,
  Loader2,
  Maximize2,
  Play,
  Waves,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { PhyStatus, PhyStreamStats } from "../../api/types";
import { PastePathsModal } from "../ui/overlays";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  SegmentedControl,
  StaggerSection,
  basename,
} from "../ui/primitives";

function fmtVal(v: number | null | undefined, digits = 2): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "—";
  return Number.isInteger(v) ? String(v) : v.toFixed(digits);
}

export function PhyView({
  status,
  selectedPath,
  stream,
  mainPhyFiles,
  onChangeSelectedPath,
  onChangeStream,
  onRefreshStatus,
  onZoomImage,
  onNotify,
}: {
  status: PhyStatus;
  selectedPath: string;
  stream: "流1" | "流2";
  mainPhyFiles: string[];
  onChangeSelectedPath: (path: string) => void;
  onChangeStream: (s: "流1" | "流2") => void;
  onRefreshStatus: () => Promise<void>;
  onZoomImage: (src: string, title: string) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [pasteOpen, setPasteOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [exporting, setExporting] = useState(false);

  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [imgLoading, setImgLoading] = useState(false);
  const [imgError, setImgError] = useState<string | null>(null);
  const reqIdRef = useRef(0);
  const urlRef = useRef<string | null>(null);

  useEffect(() => {
    void onRefreshStatus();
  }, [onRefreshStatus]);

  useEffect(() => {
    return () => {
      if (urlRef.current) URL.revokeObjectURL(urlRef.current);
    };
  }, []);

  const chartId = status.has_result ? status.charts[stream] : undefined;

  useEffect(() => {
    const controller = new AbortController();
    const reqId = ++reqIdRef.current;
    if (urlRef.current) {
      URL.revokeObjectURL(urlRef.current);
      urlRef.current = null;
    }
    setImageUrl(null);
    setImgError(null);
    if (!chartId) {
      setImgLoading(false);
      return;
    }
    setImgLoading(true);
    api
      .fetchChartFile(chartId, controller.signal)
      .then((blobUrl) => {
        if (reqId !== reqIdRef.current) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        urlRef.current = blobUrl;
        setImageUrl(blobUrl);
        setImgLoading(false);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (reqId !== reqIdRef.current) return;
        setImgLoading(false);
        setImgError(err instanceof ApiError ? err.message : "频偏图加载失败");
      });
    return () => controller.abort();
  }, [chartId]);

  const startRun = async (logPath: string) => {
    if (!logPath || status.running || submitting) return;
    setSubmitting(true);
    try {
      await api.runPhy(logPath);
      onChangeStream("流1");
      await onRefreshStatus();
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "启动 PHY 频偏分析失败", "error");
    } finally {
      setSubmitting(false);
    }
  };

  const handlePick = async () => {
    try {
      const pick = await api.pickDialog({
        mode: "file",
        title: "选择 PHY 频偏日志",
        filters: [
          ["PHY 日志", "*.log *.txt"],
          ["全部文件", "*.*"],
        ],
      });
      if (!pick.cancelled && pick.paths[0]) {
        onChangeSelectedPath(pick.paths[0]);
      }
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "文件选择失败", "error");
    }
  };

  const handleSaveCurrent = async () => {
    if (!status.has_result) return;
    setExporting(true);
    try {
      const pick = await api.pickDialog({
        mode: "save_png",
        title: `保存 ${stream} 频偏分析图`,
        default_name: `${stream}_频偏分析图.png`,
        filters: [["PNG 图片", "*.png"]],
      });
      if (pick.cancelled || !pick.paths[0]) return;
      const res = await api.exportPhy({ mode: "image", stream, target_path: pick.paths[0] });
      onNotify(`已保存图片至 ${res.saved_path || pick.paths[0]}`, "success");
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "保存图片失败", "error");
    } finally {
      setExporting(false);
    }
  };

  const handleExportAll = async () => {
    if (!status.has_result) return;
    setExporting(true);
    try {
      const pick = await api.pickDialog({
        mode: "dir",
        title: "选择导出目标目录（将新建独立结果子目录）",
      });
      if (pick.cancelled || !pick.paths[0]) return;
      const res = await api.exportPhy({ mode: "all", target_dir: pick.paths[0] });
      onNotify(`已导出全部 6 份产物至 ${res.exported_dir}`, "success", 4600);
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "导出全部产物失败", "error");
    } finally {
      setExporting(false);
    }
  };

  const handleOpenExternal = async () => {
    if (!chartId) return;
    try {
      await api.openLocal({ target: "chart", chart_id: chartId });
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "无法外部打开图片", "error");
    }
  };

  const stream2Label = status.stream2_all_zero
    ? "流 2（单流全 0）"
    : status.is_single_stream
      ? "流 2（单流判定）"
      : "流 2 频偏图";
  const currentStats: PhyStreamStats | null = status.stats ? status.stats[stream] : null;

  return (
    <div className="space-y-4 min-w-0 pb-6">
      <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">PHY 频偏</h1>
          <p className="text-[13px] text-[#536471] mt-0.5">
            隔离子进程复用原频偏脚本内核，支持流 1 / 流 2 切换与 6 件套完整导出。
          </p>
        </div>
        {status.stream_type && <Badge tone="blue">{status.stream_type}</Badge>}
      </StaggerSection>

      <StaggerSection index={1}>
        <Card className="space-y-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <Button variant="secondary" size="md" disabled={status.running} onClick={handlePick}>
                <FolderOpen className="h-4 w-4 text-[#1D9BF0]" />
                选择 PHY 日志
              </Button>
              <Button variant="secondary" size="md" disabled={status.running} onClick={() => setPasteOpen(true)}>
                <ClipboardPaste className="h-4 w-4" />
                粘贴路径
              </Button>
              {mainPhyFiles.length > 0 && (
                <Button
                  variant="secondary"
                  size="md"
                  disabled={status.running}
                  onClick={() => {
                    onChangeSelectedPath(mainPhyFiles[0]);
                    onNotify(`已带入主槽日志：${basename(mainPhyFiles[0])}`, "info");
                  }}
                >
                  <Import className="h-4 w-4 text-[#1D9BF0]" />
                  带入主槽日志
                </Button>
              )}
            </div>

            <Button
              variant="primary"
              size="md"
              disabled={status.running || submitting || !selectedPath}
              onClick={() => void startRun(selectedPath)}
            >
              {status.running || submitting ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Play className="h-4 w-4" />
              )}
              {status.running ? "分析中..." : "开始分析"}
            </Button>
          </div>

          <div className="flex items-center gap-2 px-3.5 py-2 rounded-[12px] bg-[#F7F9F9] border border-[#EFF3F4] text-[12.5px]">
            <span className="text-[#536471] shrink-0">目标日志：</span>
            <span
              className="font-mono-code text-[#0F1419] truncate"
              title={selectedPath || status.source_name || ""}
            >
              {selectedPath || status.source_name || "尚未选择 PHY 日志"}
            </span>
          </div>

          {status.running && (
            <div className="flex items-center gap-2 px-4 py-2.5 rounded-[14px] bg-[rgba(29,155,240,0.08)] border border-[rgba(29,155,240,0.18)] text-[13px] text-[#1A8CD8] font-medium">
              <Loader2 className="h-4 w-4 animate-spin" />
              正在隔离子进程中解析并绘制流 1 / 流 2 频偏图，请稍候…
            </div>
          )}

          {status.error && !status.running && (
            <div className="flex items-center gap-2 px-4 py-2.5 rounded-[14px] bg-[rgba(249,24,128,0.10)] border border-[rgba(249,24,128,0.22)] text-[13px] text-[#C4006B] font-medium">
              <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0" />
              分析失败（{status.error.stage_label}）：{status.error.reason}
            </div>
          )}
        </Card>
      </StaggerSection>

      {status.has_result && currentStats ? (
        <StaggerSection index={2} className="space-y-4">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <SegmentedControl
                layoutId="phy-stream-seg"
                value={stream}
                onChange={onChangeStream}
                options={[
                  { value: "流1", label: "流 1 频偏图" },
                  { value: "流2", label: stream2Label },
                ]}
              />
              {status.running ? (
                <Badge tone="neutral">上一轮结果</Badge>
              ) : status.error ? (
                <span title={`下方图表仍属于上一次成功的日志：${status.source_name || "未知来源"}`}>
                  <Badge tone="amber">上一轮结果 · {status.source_name || "未知来源"}</Badge>
                </span>
              ) : null}
            </div>

            <div className="flex items-center gap-2 flex-wrap">
              <Button size="sm" variant="secondary" disabled={exporting || status.running} onClick={handleSaveCurrent}>
                <Download className="h-3.5 w-3.5" />
                保存当前图片
              </Button>
              <Button size="sm" variant="secondary" disabled={exporting || status.running} onClick={handleExportAll}>
                <FolderOutput className="h-3.5 w-3.5" />
                导出全部 6 件套
              </Button>
              <Button size="sm" variant="secondary" disabled={!chartId || imgLoading || status.running} onClick={handleOpenExternal}>
                <ExternalLink className="h-3.5 w-3.5" />
                外部看大图
              </Button>
            </div>
          </div>

          <div className="grid grid-cols-2 md:grid-cols-3 gap-3">
            {[
              ["总样本 / 有效", `${fmtVal(currentStats.总样本数, 0)} / ${fmtVal(currentStats.有效样本数, 0)}`],
              ["剔除 0 值", fmtVal(currentStats.剔除0值数, 0)],
              ["正 / 负样本", `+${fmtVal(currentStats.正样本数, 0)} / -${fmtVal(currentStats.负样本数, 0)}`],
              ["最小 / 最大 (Hz)", `${fmtVal(currentStats.最小值)} / ${fmtVal(currentStats.最大值)}`],
              ["均值 / 中位 (Hz)", `${fmtVal(currentStats.平均值)} / ${fmtVal(currentStats.中位数)}`],
              ["标准差 (Hz)", fmtVal(currentStats.标准差)],
            ].map(([label, val]) => (
              <Card key={label} className="p-4">
                <div className="text-[12px] text-[#536471]">{label}</div>
                <div className="mt-1 text-[15px] font-bold text-[#0F1419] tabular-nums" title={val}>
                  {val}
                </div>
              </Card>
            ))}
          </div>

          <Card className="p-3">
            <div className="relative h-[390px] border border-[#EFF3F4] rounded-[14px] bg-[#F7F9F9] flex items-center justify-center overflow-hidden p-3">
              {imgLoading ? (
                <Loader2 className="h-6 w-6 animate-spin text-[#1D9BF0]" />
              ) : imgError ? (
                <span className="text-[13px] text-[#C4006B]">{imgError}</span>
              ) : imageUrl ? (
                <>
                  <img
                    src={imageUrl}
                    alt={`${stream} 频偏分析图`}
                    onClick={() => onZoomImage(imageUrl, `PHY ${stream} 频偏分析图`)}
                    className="max-h-full max-w-full object-contain cursor-zoom-in select-none"
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => onZoomImage(imageUrl, `PHY ${stream} 频偏分析图`)}
                    className="absolute top-3 right-3 bg-white/95"
                  >
                    <Maximize2 className="h-3.5 w-3.5" />
                    放大预览
                  </Button>
                </>
              ) : (
                <span className="text-[13px] text-[#536471]">暂无图表</span>
              )}
            </div>
          </Card>
        </StaggerSection>
      ) : (
        !status.running && (
          <StaggerSection index={2}>
            <EmptyState
              icon={<Waves className="h-6 w-6" />}
              title="选择 PHY 频偏日志开始独立分析"
              description="自动识别单流/双流频偏日志，结果保存在独立临时目录，不影响主诊断数据。"
            />
          </StaggerSection>
        )
      )}

      <PastePathsModal
        open={pasteOpen}
        multiple={false}
        title="粘贴 PHY 频偏日志路径"
        placeholder="例如：D:\\logs\\phy1.log"
        onClose={() => setPasteOpen(false)}
        onConfirm={(paths) => {
          if (paths[0]) onChangeSelectedPath(paths[0]);
        }}
      />
    </div>
  );
}
