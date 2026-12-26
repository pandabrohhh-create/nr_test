import { useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  ClipboardPaste,
  Download,
  ExternalLink,
  FolderOpen,
  Gauge,
  Loader2,
  Maximize2,
  Play,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { PingStatus } from "../../api/types";
import { PastePathsModal } from "../ui/overlays";
import { Badge, Button, Card, EmptyState, StaggerSection } from "../ui/primitives";

function fmtMs(v: number | null | undefined): string {
  if (v === null || v === undefined || Number.isNaN(v)) return "—";
  return `${v.toFixed(2)} ms`;
}

export function PingView({
  status,
  selectedPath,
  onChangeSelectedPath,
  onUpdateStatus,
  onZoomImage,
  onNotify,
}: {
  status: PingStatus;
  selectedPath: string;
  onChangeSelectedPath: (path: string) => void;
  onUpdateStatus: (next: PingStatus) => void;
  onZoomImage: (src: string, title: string) => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error") => void;
}) {
  const [pasteOpen, setPasteOpen] = useState(false);
  const [running, setRunning] = useState(false);
  const [saving, setSaving] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [imgError, setImgError] = useState<string | null>(null);

  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [imgLoading, setImgLoading] = useState(false);
  const reqIdRef = useRef(0);
  const urlRef = useRef<string | null>(null);

  useEffect(() => {
    return () => {
      if (urlRef.current) URL.revokeObjectURL(urlRef.current);
    };
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const reqId = ++reqIdRef.current;
    if (urlRef.current) {
      URL.revokeObjectURL(urlRef.current);
      urlRef.current = null;
    }
    setImageUrl(null);
    setImgError(null);
    if (!status.has_result || !status.chart_id) {
      setImgLoading(false);
      return;
    }
    setImgLoading(true);
    api
      .fetchChartFile(status.chart_id, controller.signal)
      .then((blobUrl) => {
        if (reqId !== reqIdRef.current) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        urlRef.current = blobUrl;
        setImageUrl(blobUrl);
        setImgError(null);
        setImgLoading(false);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (reqId !== reqIdRef.current) return;
        setImgLoading(false);
        setImgError(err instanceof ApiError ? err.message : "Ping 图表加载失败");
      });
    return () => controller.abort();
  }, [status.has_result, status.chart_id]);

  const runAnalyze = async (logPath: string) => {
    if (!logPath || running) return;
    setRunning(true);
    setAnalyzeError(null);
    setImgError(null);
    try {
      const res = await api.runPing(logPath);
      onUpdateStatus({
        has_result: true,
        source_name: logPath.split(/[\\/]/).pop() || logPath,
        chart_id: res.chart_id,
        summary_metrics: res.summary_metrics,
        warnings: res.warnings,
      });
      onNotify("Ping 时延分布与 CDF 统计图已生成", "success");
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : "Ping 日志分析失败";
      setAnalyzeError(msg);
      onNotify(msg, "error");
    } finally {
      setRunning(false);
    }
  };

  const handlePick = async () => {
    try {
      const pick = await api.pickDialog({
        mode: "file",
        title: "选择 Ping 日志文件",
        filters: [
          ["Ping 日志", "*.log *.txt"],
          ["全部文件", "*.*"],
        ],
      });
      if (!pick.cancelled && pick.paths[0]) {
        onChangeSelectedPath(pick.paths[0]);
        await runAnalyze(pick.paths[0]);
      }
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "选择文件失败", "error");
    }
  };

  const handleSave = async () => {
    if (!status.has_result || saving) return;
    setSaving(true);
    try {
      const pick = await api.pickDialog({
        mode: "save_png",
        title: "保存 Ping 统计图",
        default_name: "ping_cdf.png",
        filters: [["PNG 图片", "*.png"]],
      });
      if (pick.cancelled || !pick.paths[0]) return;
      const res = await api.savePing(pick.paths[0]);
      onNotify(`已保存图片至 ${res.saved_path}`, "success");
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "保存 Ping 图片失败", "error");
    } finally {
      setSaving(false);
    }
  };

  const handleOpenExternal = async () => {
    if (!status.chart_id) return;
    try {
      await api.openLocal({ target: "chart", chart_id: status.chart_id });
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "无法外部打开图片", "error");
    }
  };

  const m = status.summary_metrics;

  return (
    <div className="space-y-4 min-w-0 pb-6">
      <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
        <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">Ping 画图</h1>
        {m && (
          <Badge tone={m.loss_pct > 5 ? "rose" : m.loss_pct > 0 ? "amber" : "green"} className="tabular-nums">
            丢包率 {m.loss_pct.toFixed(2)}%
          </Badge>
        )}
      </StaggerSection>

      <StaggerSection index={1}>
        <Card className="space-y-3">
          <div className="flex items-center justify-between gap-2 flex-wrap">
            <div className="flex items-center gap-2 flex-wrap">
              <Button variant="primary" size="md" disabled={running} onClick={handlePick}>
                <FolderOpen className="h-4 w-4" />
                选择 Ping 日志
              </Button>
              <Button variant="secondary" size="md" disabled={running} onClick={() => setPasteOpen(true)}>
                <ClipboardPaste className="h-4 w-4" />
                粘贴路径
              </Button>
            </div>

            <Button
              variant="secondary"
              size="md"
              disabled={running || !selectedPath}
              onClick={() => void runAnalyze(selectedPath)}
            >
              {running ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              生成统计图
            </Button>
          </div>

          <div className="flex items-center gap-2 px-3.5 py-2 rounded-[12px] bg-[#F7F9F9] border border-[#EFF3F4] text-[12.5px]">
            <span className="text-[#536471] shrink-0">目标日志：</span>
            <span
              className="font-mono-code text-[#0F1419] truncate"
              title={selectedPath || status.source_name || ""}
            >
              {selectedPath || status.source_name || "尚未选择 Ping 日志"}
            </span>
          </div>

          {analyzeError && (
            <div className="flex items-center gap-2 px-4 py-2.5 rounded-[14px] bg-[rgba(249,24,128,0.10)] border border-[rgba(249,24,128,0.22)] text-[13px] text-[#C4006B] font-medium">
              <AlertCircle className="h-4 w-4 text-[#F91880] shrink-0" />
              {analyzeError}
            </div>
          )}
        </Card>
      </StaggerSection>

      {status.has_result && m ? (
        <StaggerSection index={2} className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {[
              ["目标地址", m.target || "未知目标"],
              ["发送 / 接收", `${m.sent} / ${m.received}`],
              ["丢包率", `${m.loss_pct.toFixed(2)}%`],
              ["P95 / P90", `${fmtMs(m.p95)} / ${fmtMs(m.p90)}`],
              ["最小时延", fmtMs(m.min)],
              ["均值时延", fmtMs(m.mean)],
              ["中位时延 (P50)", fmtMs(m.median)],
              ["最大时延", fmtMs(m.max)],
            ].map(([label, val]) => (
              <Card key={label} className="p-3.5">
                <div className="text-[11.5px] text-[#536471]">{label}</div>
                <div className="mt-1 text-[14px] font-bold text-[#0F1419] tabular-nums truncate" title={val}>
                  {val}
                </div>
              </Card>
            ))}
          </div>

          {status.warnings && status.warnings.length > 0 && (
            <div className="px-4 py-2.5 rounded-[14px] bg-[rgba(245,166,35,0.14)] border border-[rgba(245,166,35,0.28)] text-[13px] text-[#9A6206]">
              提示：{status.warnings.join("；")}
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button size="sm" variant="secondary" disabled={saving} onClick={handleSave}>
              <Download className="h-3.5 w-3.5" />
              保存图片
            </Button>
            <Button size="sm" variant="secondary" disabled={!status.chart_id || imgLoading} onClick={handleOpenExternal}>
              <ExternalLink className="h-3.5 w-3.5" />
              外部看大图
            </Button>
          </div>

          <Card className="p-3">
            <div className="relative h-[380px] border border-[#EFF3F4] rounded-[14px] bg-[#F7F9F9] flex items-center justify-center overflow-hidden p-3">
              {running || imgLoading ? (
                <Loader2 className="h-6 w-6 animate-spin text-[#1D9BF0]" />
              ) : imgError ? (
                <div className="flex flex-col items-center gap-2 text-[#C4006B] text-center px-6">
                  <AlertCircle className="h-6 w-6 text-[#F91880]" />
                  <span className="text-[13px] font-medium">{imgError}</span>
                </div>
              ) : imageUrl ? (
                <>
                  <img
                    src={imageUrl}
                    alt="Ping 时延统计与 CDF 图"
                    onClick={() => onZoomImage(imageUrl, `Ping 统计图 · ${m.target || "未知目标"}`)}
                    className="max-h-full max-w-full object-contain cursor-zoom-in select-none"
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => onZoomImage(imageUrl, `Ping 统计图 · ${m.target || "未知目标"}`)}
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
        <StaggerSection index={2}>
          <EmptyState
            icon={<Gauge className="h-6 w-6" />}
            title="选择 Ping 日志生成时延与 CDF 图"
            description="支持 Windows 与 Linux 格式 Ping 输出日志，选定后立即解析绘制。"
          />
        </StaggerSection>
      )}

      <PastePathsModal
        open={pasteOpen}
        multiple={false}
        title="粘贴 Ping 日志路径"
        placeholder="例如：D:\\logs\\ping.log"
        onClose={() => setPasteOpen(false)}
        onConfirm={(paths) => {
          if (paths[0]) {
            onChangeSelectedPath(paths[0]);
            void runAnalyze(paths[0]);
          }
        }}
      />
    </div>
  );
}
