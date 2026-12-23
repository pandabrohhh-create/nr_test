"""PHY 与 Ping 共用的日志、统计和无头绘图工具。"""
import json
from pathlib import Path

import numpy as np
from matplotlib import font_manager, rc_context
from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from core.schemas import EvidenceItem
from core.time_align import to_local_str

DEFAULTS = json.loads(
    (Path(__file__).resolve().parents[1] / "config/settings.example.json").read_text(encoding="utf-8-sig")
)["thresholds"]


def read_log(path):
    # 按块试读到结尾，避免文件后段解码失败时重复累计样本。
    for encoding in ("utf-8", "utf-16", "gbk", "latin-1"):
        try:
            with open(path, encoding=encoding) as handle:
                while handle.read(1024 * 128):
                    pass
                handle.seek(0)
                for line in handle:
                    yield line.lstrip("\ufeff")
                return
        except UnicodeError:
            continue


def describe(values, ddof=0):
    if not len(values):
        return dict.fromkeys(("min", "max", "mean", "median", "std"))
    return dict(min=float(np.min(values)), max=float(np.max(values)),
                mean=float(np.mean(values)), median=float(np.median(values)),
                std=float(np.std(values, ddof=ddof)) if len(values) > ddof else None)


def add_evidence(result, category, severity, summary, refs, metrics):
    start = result.time_start_utc
    result.evidences.append(EvidenceItem(
        "", result.source, severity, category, start, to_local_str(start) if start else None,
        summary, {"file": Path(result.file_path).name, **refs}, metrics,
    ))


def save_plot(result, output_dir, suffix, size, draw):
    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{Path(result.file_path).stem}_{suffix}.png"
    available = {font.name for font in font_manager.fontManager.ttflist}
    candidates = ["Microsoft YaHei", "SimHei", "Noto Sans CJK SC", "SimSun", "PingFang SC"]
    fonts = [f for f in candidates if f in available]
    if not fonts:
        result.warnings.append("未检测到中文字体，图中文字可能缺失")
    with rc_context({"font.family": fonts[:1] + ["DejaVu Sans"], "axes.unicode_minus": False,
                     "axes.spines.top": False, "axes.spines.right": False}):
        figure = Figure(figsize=size, dpi=140, constrained_layout=True)
        canvas = FigureCanvasAgg(figure)
        draw(figure)
        canvas.print_png(str(path))
    result.chart_paths.append(str(path))


def stats_box(ax, text):
    ax.text(0.02, 0.95, text, transform=ax.transAxes, va="top", fontsize=9,
            color="#163752", bbox=dict(boxstyle="round,pad=0.5", fc="white",
                                      ec="#bdcedb", alpha=0.92))
