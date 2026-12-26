import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  Image as ImageIcon,
  Loader2,
  Maximize2,
  Search,
} from "lucide-react";
import { ApiError, api } from "../../api/client";
import type { ChartItem, DuCandidate } from "../../api/types";
import { hasOpenOverlay } from "../ui/overlays";
import {
  Badge,
  Button,
  Card,
  EmptyState,
  SegmentedControl,
  StaggerSection,
  cn,
} from "../ui/primitives";

type DuGroupKey = "all" | "dropped" | "normal";

export function ChartsTab({
  charts,
  diagSeq = 0,
  onZoom,
  onGoOverview,
  onNotify,
}: {
  charts: ChartItem[];
  diagSeq?: number;
  onZoom: (src: string, title: string) => void;
  onGoOverview: () => void;
  onNotify: (msg: string, tone?: "info" | "success" | "warn" | "error", durationMs?: number) => void;
}) {
  const [selectedIdx, setSelectedIdx] = useState(0);
  const [duGroup, setDuGroup] = useState<DuGroupKey>("all");
  const [duKey, setDuKey] = useState<string | null>(null);
  const [duSearch, setDuSearch] = useState("");
  const [dropdownOpen, setDropdownOpen] = useState(false);

  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reqIdRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const urlRef = useRef<string | null>(null);
  const comboRef = useRef<HTMLDivElement | null>(null);

  const revokeCurrent = () => {
    if (urlRef.current) {
      URL.revokeObjectURL(urlRef.current);
      urlRef.current = null;
    }
  };

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      revokeCurrent();
    };
  }, []);

  useEffect(() => {
    const onDocDown = (e: MouseEvent) => {
      if (comboRef.current && !comboRef.current.contains(e.target as Node)) {
        setDropdownOpen(false);
      }
    };
    document.addEventListener("mousedown", onDocDown);
    return () => document.removeEventListener("mousedown", onDocDown);
  }, []);

  useEffect(() => {
    setSelectedIdx(0);
    setDuGroup("all");
    setDuSearch("");
    const first = charts[0];
    setDuKey(first?.is_du_dynamic && first.du_meta ? first.du_meta.default_key : null);
  }, [charts]);

  const activeChart = charts[selectedIdx] ?? null;
  const duMeta = activeChart?.is_du_dynamic ? activeChart.du_meta : null;

  const groupCands = useMemo<DuCandidate[]>(() => {
    if (!duMeta) return [];
    if (duGroup === "dropped") return duMeta.candidates.filter((c) => c.group === "dropped");
    if (duGroup === "normal") return duMeta.candidates.filter((c) => c.group !== "dropped");
    return duMeta.candidates;
  }, [duMeta, duGroup]);

  const filteredCands = useMemo(() => {
    const kw = duSearch.trim().toLowerCase();
    if (!kw) return groupCands;
    return groupCands.filter(
      (c) =>
        c.label.toLowerCase().includes(kw) ||
        String(c.rnti ?? "").includes(kw) ||
        c.key.toLowerCase().includes(kw),
    );
  }, [groupCands, duSearch]);

  const activeDuIdx = useMemo(
    () => (duKey ? groupCands.findIndex((c) => c.key === duKey) : -1),
    [groupCands, duKey],
  );
  const activeDuCand = activeDuIdx >= 0 ? groupCands[activeDuIdx] : null;

  useEffect(() => {
    if (!duMeta || !groupCands.length) {
      setDuKey(null);
      return;
    }
    if (duKey && groupCands.some((c) => c.key === duKey)) return;
    const preferred =
      duGroup === "all" && groupCands.some((c) => c.key === duMeta.default_key)
        ? duMeta.default_key
        : groupCands[0].key;
    setDuKey(preferred);
  }, [duMeta, duGroup, groupCands, duKey]);

  // 请求代际竞态防护（严格对标 chart_panel.py:_render_gen）
  useEffect(() => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const reqId = ++reqIdRef.current;

    revokeCurrent();
    setImageUrl(null);
    setError(null);

    if (!activeChart) {
      setLoading(false);
      return;
    }
    if (duMeta && !activeDuCand) {
      setLoading(false);
      return;
    }

    setLoading(true);
    const loader =
      duMeta && activeDuCand
        ? api.fetchDuChart(activeDuCand.key, controller.signal, diagSeq)
        : api.fetchChartFile(activeChart.chart_id, controller.signal);

    loader
      .then((blobUrl) => {
        if (reqId !== reqIdRef.current) {
          URL.revokeObjectURL(blobUrl);
          return;
        }
        urlRef.current = blobUrl;
        setImageUrl(blobUrl);
        setLoading(false);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (reqId !== reqIdRef.current) return;
        revokeCurrent();
        setImageUrl(null);
        setLoading(false);
        setError(err instanceof ApiError ? err.message : "图表加载失败，请重试。");
      });

    return () => {
      controller.abort();
    };
  }, [activeChart, duMeta, activeDuCand, diagSeq]);

  // 非输入态且无活跃浮层（Lightbox / Modal）时支持键盘左/右方向键切图
  useEffect(() => {
    if (!duMeta || groupCands.length <= 1) return;
    const onKey = (e: KeyboardEvent) => {
      if (hasOpenOverlay() || document.querySelector('[role="dialog"]')) return;
      const tag = (document.activeElement?.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (e.key === "ArrowLeft" && activeDuIdx > 0) {
        e.preventDefault();
        setDuKey(groupCands[activeDuIdx - 1].key);
      } else if (e.key === "ArrowRight" && activeDuIdx >= 0 && activeDuIdx < groupCands.length - 1) {
        e.preventDefault();
        setDuKey(groupCands[activeDuIdx + 1].key);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [duMeta, groupCands, activeDuIdx]);

  const canOpenExternal = Boolean(activeChart && imageUrl && !loading && !error);

  const handleOpenExternal = async () => {
    if (!activeChart || !canOpenExternal) return;
    try {
      if (duMeta && activeDuCand) {
        await api.openLocal({ target: "du_chart", key: activeDuCand.key });
      } else {
        await api.openLocal({ target: "chart", chart_id: activeChart.chart_id });
      }
    } catch (err) {
      onNotify(err instanceof ApiError ? err.message : "无法打开外部大图", "error");
    }
  };

  const previewTitle =
    duMeta && activeDuCand ? `${activeChart.title} · ${activeDuCand.label}` : activeChart?.title || "图表预览";

  return (
    <div className="space-y-4 min-w-0 pb-6">
      <StaggerSection index={0} className="flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h1 className="text-[22px] font-extrabold text-[#0F1419] tracking-tight">图表快览</h1>
          <p className="text-[13px] text-[#536471] mt-0.5">
            支持 DU 全终端分类按需绘图（掉线 / 非掉线）与各模块图表无损缩放预览。
          </p>
        </div>
        {charts.length > 0 && (
          <Button size="sm" variant="secondary" disabled={!canOpenExternal} onClick={handleOpenExternal}>
            <ExternalLink className="h-3.5 w-3.5" />
            外部看大图
          </Button>
        )}
      </StaggerSection>

      {!charts.length ? (
        <StaggerSection index={1}>
          <EmptyState
            icon={<ImageIcon className="h-6 w-6" />}
            title="暂无可视化图表"
            description="在「诊断总览」导入 DU 调测或 PHY 频偏日志并完成诊断后，将在此生成分析图表。"
            action={
              <Button variant="primary" size="sm" onClick={onGoOverview}>
                前往诊断总览
              </Button>
            }
          />
        </StaggerSection>
      ) : (
        <StaggerSection index={1} className="space-y-4">
          {/* 图表模块胶囊切换栏 */}
          <div className="flex items-center gap-2 flex-wrap">
            {charts.map((item, idx) => {
              const active = idx === selectedIdx;
              return (
                <button
                  key={item.chart_id}
                  type="button"
                  onClick={() => {
                    setSelectedIdx(idx);
                    setDuGroup("all");
                    setDuSearch("");
                    setDuKey(item.is_du_dynamic && item.du_meta ? item.du_meta.default_key : null);
                  }}
                  className={cn(
                    "inline-flex items-center gap-2 h-9 px-4 rounded-full border text-[13px] font-semibold cursor-pointer spring-press active:scale-[0.96] whitespace-nowrap",
                    active
                      ? "bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] border-[rgba(29,155,240,0.32)]"
                      : "bg-white text-[#536471] border-[#E6EBEE] hover:bg-[#F7F9F9] hover:text-[#0F1419]",
                  )}
                >
                  <span>{item.title}</span>
                  {item.is_du_dynamic && item.du_meta && (
                    <Badge tone={active ? "blue" : "neutral"} className="tabular-nums">
                      {item.du_meta.counts.all} 终端
                    </Badge>
                  )}
                </button>
              );
            })}
          </div>

          <Card className="p-4 space-y-3.5">
            {duMeta && (
              <div className="space-y-3 pb-3 border-b border-[#EFF3F4]">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <SegmentedControl
                    layoutId="du-group-seg"
                    size="sm"
                    value={duGroup}
                    onChange={(g) => {
                      setDuGroup(g);
                      setDuSearch("");
                    }}
                    options={[
                      { value: "all", label: `全部 (${duMeta.counts.all})` },
                      { value: "dropped", label: `掉线 (${duMeta.counts.dropped})` },
                      { value: "normal", label: `非掉线 (${duMeta.counts.normal})` },
                    ]}
                  />
                  <span className="text-[12.5px] text-[#536471] font-medium tabular-nums">
                    {groupCands.length === 0
                      ? "0 / 0（无终端）"
                      : loading
                        ? `${activeDuIdx + 1} / ${groupCands.length} · 绘图中…`
                        : error
                          ? `${activeDuIdx + 1} / ${groupCands.length} · 绘图失败`
                          : `${activeDuIdx + 1} / ${groupCands.length}`}
                  </span>
                </div>

                <div className="flex items-center gap-2 flex-wrap">
                  <div ref={comboRef} className="relative flex-1 min-w-[220px]">
                    <Search className="h-4 w-4 text-[#64748B] absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                    <input
                      type="text"
                      value={dropdownOpen ? duSearch : activeDuCand?.label || ""}
                      onFocus={() => {
                        setDuSearch("");
                        setDropdownOpen(true);
                      }}
                      onChange={(e) => {
                        setDuSearch(e.target.value);
                        setDropdownOpen(true);
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && filteredCands.length > 0) {
                          setDuKey(filteredCands[0].key);
                          setDropdownOpen(false);
                        } else if (e.key === "Escape") {
                          setDropdownOpen(false);
                        }
                      }}
                      placeholder="搜索 RNTI 或终端标签..."
                      className="h-9 w-full rounded-full border border-[#E6EBEE] bg-[#F7F9F9] pl-10 pr-4 text-[13px] text-[#0F1419] tabular-nums focus:bg-white focus:border-[#1D9BF0] focus:outline-none focus:ring-2 focus:ring-[#1D9BF0]/20"
                    />
                    {dropdownOpen && (
                      <div className="absolute left-0 right-0 top-10 z-30 max-h-56 overflow-y-auto bg-white border border-[#E6EBEE] rounded-[16px] shadow-[0_10px_28px_rgba(15,20,25,0.10)] p-1.5">
                        {filteredCands.length === 0 ? (
                          <div className="px-3 py-2 text-[13px] text-[#536471]">无匹配终端</div>
                        ) : (
                          filteredCands.map((cand) => (
                            <button
                              key={cand.key}
                              type="button"
                              onMouseDown={(e) => {
                                e.preventDefault();
                                setDuKey(cand.key);
                                setDropdownOpen(false);
                              }}
                              className={cn(
                                "w-full text-left px-3 py-2 rounded-[10px] text-[13px] tabular-nums cursor-pointer truncate spring-press active:scale-[0.98]",
                                cand.key === duKey
                                  ? "bg-[rgba(29,155,240,0.10)] text-[#1A8CD8] font-semibold"
                                  : "text-[#0F1419] hover:bg-[#F7F9F9]",
                              )}
                            >
                              {cand.label}
                            </button>
                          ))
                        )}
                      </div>
                    )}
                  </div>

                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={activeDuIdx <= 0}
                    onClick={() => activeDuIdx > 0 && setDuKey(groupCands[activeDuIdx - 1].key)}
                  >
                    <ChevronLeft className="h-4 w-4" />
                    上一个
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={activeDuIdx < 0 || activeDuIdx >= groupCands.length - 1}
                    onClick={() =>
                      activeDuIdx >= 0 &&
                      activeDuIdx < groupCands.length - 1 &&
                      setDuKey(groupCands[activeDuIdx + 1].key)
                    }
                  >
                    下一个
                    <ChevronRight className="h-4 w-4" />
                  </Button>
                </div>
              </div>
            )}

            {/* 预览画布 */}
            <div className="relative h-[430px] border border-[#EFF3F4] rounded-[14px] bg-[#F7F9F9] flex items-center justify-center overflow-hidden p-3">
              {loading ? (
                <div className="flex flex-col items-center gap-2 text-[#536471]">
                  <Loader2 className="h-6 w-6 animate-spin text-[#1D9BF0]" />
                  <span className="text-[13px]">绘图中…</span>
                </div>
              ) : error ? (
                <div className="flex flex-col items-center gap-2 text-[#C4006B] text-center px-6">
                  <AlertCircle className="h-6 w-6 text-[#F91880]" />
                  <span className="text-[13px] font-medium">{error}</span>
                </div>
              ) : duMeta && !activeDuCand ? (
                <div className="text-[13px] text-[#536471]">当前分类下暂无可绘图的 DU 终端</div>
              ) : imageUrl ? (
                <>
                  <img
                    src={imageUrl}
                    alt={previewTitle}
                    onClick={() => onZoom(imageUrl, previewTitle)}
                    className="max-h-full max-w-full object-contain cursor-zoom-in select-none"
                  />
                  <Button
                    size="xs"
                    variant="secondary"
                    onClick={() => onZoom(imageUrl, previewTitle)}
                    className="absolute top-3 right-3 bg-white/95"
                  >
                    <Maximize2 className="h-3.5 w-3.5" />
                    放大预览
                  </Button>
                </>
              ) : (
                <div className="text-[13px] text-[#536471]">暂无图表可显示</div>
              )}
            </div>
          </Card>
        </StaggerSection>
      )}
    </div>
  );
}
