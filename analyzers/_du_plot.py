"""DU 空口指标绘图与按需渲染纯函数（无头禁 tkinter，支持已释放与在线未释放终端）。"""
import json
import threading
from pathlib import Path

from matplotlib import font_manager, rc_context
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from core.schemas import Severity
from core.time_align import parse_timestamp
from ._common import DEFAULTS, stats_box

_SEV_LABELS = {Severity.CRITICAL: "严重", Severity.WARN: "警告", Severity.NORMAL: "正常", Severity.INFO: "信息"}
_CN_FONTS: list[str] | None = None
_RENDER_LOCK = threading.Lock()
_SERIES_CACHE: tuple[str, int, dict] | None = None


def _draw(fig, record, samples, window, limits=DEFAULTS):
    axes = fig.subplots(3, 1, sharex=True)
    t = parse_timestamp(record["timestamp_utc"]) if samples and not isinstance(samples[0][0], (int, float)) else None
    series = [[(float(ts) if isinstance(ts, (int, float)) else (ts - t).total_seconds(), v[k])
               for ts, v in samples if k in v]
              for k in ("sinr", "imcs", "ucacknack")]
    first = min((x for points in series for x, _ in points), default=-window)
    left = min(-0.92, max(-window, first - 0.25))
    air = record["air"]
    is_online = record.get("kind") == "online"
    if is_online:
        fig.suptitle(f"RNTI {record['rnti']}（在线未释放）末段空口指标变化", fontsize=16, color="#142f50")
    else:
        cu = record["cu_ue_id"] if record.get("cu_ue_id") is not None else "未知"
        fig.suptitle(f"RNTI {record['rnti']}（CU UE {cu}）释放前空口指标变化", fontsize=16, color="#142f50")
    facts = []
    for key, name, unit in (("ul_bler_pct", "UL BLER 均值", "%"), ("min_sinr_db", "最低 SINR", " dB"),
                            ("imcs", "平均 MCS", "")):
        value = air.get(key)
        facts.append(name + (" 未记录" if value is None else f" {value:.2f}{unit}"))
    if not is_online:
        facts.append(f"释放收尾忽略 {record.get('guard_noise_count', 0)} 条报错")
    axes[0].set_title("   ·   ".join(facts), fontsize=10, color="#425777", pad=12)
    blue, orange, red = "#154c91", "#d88409", "#ce3649"
    end_marker = "日志末段" if is_online else "释放命令到达"
    for ax, points, label in zip(axes, series, ("上行 SINR (dB)", "上行 MCS", "滑动 BLER (%)")):
        ax.set_ylabel(label)
        ax.set_xlim(left, 0.08)
        ax.set_axisbelow(True)
        ax.grid(color="#e5ebf3", lw=0.65)
        ax.axvline(0, color=red, ls="--", lw=1.1)
        ax.text(0.99, 0.94, end_marker, transform=ax.transAxes, color=red, fontsize=9,
                ha="right", va="top", bbox=dict(fc="white", ec="none", alpha=0.88))
        if not points:
            stats_box(ax, "未记录")
            continue
        x, y = zip(*points)
        if ax is axes[1]:
            ax.step(x, y, where="post", color="#078467", lw=1.6, marker="." if len(x) == 1 else None)
            ax.margins(y=0.2)
            continue
        if ax is axes[0]:
            warn = limits["du_sinr_warn_db"]
            ax.axhline(warn, color=orange, ls="--", lw=1, label=f"警戒 {warn:g} dB")
            ax.plot(x, y, color=blue, lw=1.5)
            ax.fill_between(x, y, warn, where=[v < warn for v in y], interpolate=True, color=red, alpha=0.17)
            idx, unit, color = y.index(min(y)), " dB", blue
        else:
            # 保持原有最近 20 条 CRC 的滑动窗口。
            y = [100 * y[max(0, i-19):i+1].count(0) / min(20, i+1) for i in range(len(y))]
            ax.plot(x, y, lw=1.6, color="#e65727")
            ax.fill_between(x, 0, y, color="#f87d42", alpha=0.18)
            for key, title, c in (("warn", "警告", orange), ("critical", "严重", red)):
                limit = limits[f"du_ul_bler_{key}_pct"]
                ax.axhline(limit, color=c, ls="--", lw=1, label=f"{title} {limit:g}%")
            idx, unit, color = y.index(max(y)), "%", red
        ax.margins(y=0.42 if ax is axes[2] else 0.28)
        if ax is axes[2]:
            ax.set_ylim(bottom=0)
        ax.legend(loc="upper left", ncol=2, fontsize=9, frameon=False)
        ax.scatter(x[idx], y[idx], s=30, color=color, zorder=4)
        dx = 10 if x[idx] < left / 2 else -10
        dy = 7 if ax is axes[2] else -14
        ax.annotate(f"{y[idx]:.3g}{unit}", (x[idx], y[idx]), xytext=(dx, dy),
                    textcoords="offset points", ha="left" if dx > 0 else "right", color=color,
                    bbox=dict(fc="white", ec="none", alpha=0.9))
    axes[-1].set_xlabel("相对末段采样时间（秒）" if is_online else "相对释放时间（秒）")


def render_du_release_chart(series_file, key, target_path, thresholds=None) -> Path:
    """无头按需绘图纯函数：按 key 从 du_release_series.json 绘制指定终端空口图，已存在直接复用。"""
    global _CN_FONTS, _SERIES_CACHE
    target = Path(target_path)
    if target.is_file() and target.stat().st_size > 0:
        return target
    spath = Path(series_file)
    with _RENDER_LOCK:
        if target.is_file() and target.stat().st_size > 0:
            return target
        mtime = spath.stat().st_mtime_ns
        if _SERIES_CACHE and _SERIES_CACHE[0] == str(spath) and _SERIES_CACHE[1] == mtime:
            payload = _SERIES_CACHE[2]
        else:
            payload = json.loads(spath.read_text(encoding="utf-8"))
            _SERIES_CACHE = (str(spath), mtime, payload)
        item = (payload.get("items") or {}).get(key)
        if item is None:
            raise ValueError(f"未找到可绘图终端记录：{key}")
        limits = {**DEFAULTS, **(thresholds or {})}
        window = float(payload.get("window") or limits["du_pre_release_window_s"])
        if _CN_FONTS is None:
            available = {font.name for font in font_manager.fontManager.ttflist}
            _CN_FONTS = [f for f in ("Microsoft YaHei", "SimHei", "Noto Sans CJK SC", "SimSun", "PingFang SC")
                         if f in available][:1]
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f"{target.stem}.tmp{target.suffix}")
        try:
            with rc_context({"font.family": _CN_FONTS + ["DejaVu Sans"], "axes.unicode_minus": False,
                             "axes.spines.top": False, "axes.spines.right": False}):
                figure = Figure(figsize=(10, 7), dpi=140, constrained_layout=True)
                canvas = FigureCanvasAgg(figure)
                _draw(figure, item, item.get("samples") or [], window, limits)
                canvas.print_png(str(tmp))
            tmp.replace(target)
        finally:
            tmp.unlink(missing_ok=True)
    return target
