import re

import numpy as np

from core.schemas import ModuleResult, Severity, SourceType
from core.time_align import to_utc_iso
from ._common import DEFAULTS, add_evidence, describe, read_log, save_plot, stats_box

SAMPLE = re.compile(r"\bPUSCH_FREOFF_LOG(?!_TIME)[\s:=]+(\d+)(?:\s+(\d+))?")
STAMP = re.compile(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[^\]]*)\]")
PATTERNS = {"phy1": "1D1S3U", "phy2": "7D1S2U"}


def convert_freq_value(value):
    value = int(value)
    if value >= 0x80000000:
        return value - 2**32
    return value - 2**16 if value >= 0x8000 else value


def _longest(mask):
    """最长连续区间，原始采样序号从 1 开始，等长取最早。"""
    edges = np.flatnonzero(np.diff(mask.astype(np.int8), prepend=0, append=0))
    if not len(edges):
        return None
    starts, stops = edges[::2], edges[1::2]
    idx = np.argmax(stops - starts)
    return [int(starts[idx]) + 1, int(stops[idx])]


def _stats(raw, warn, critical):
    valid = raw[raw != 0]
    stats = describe(valid, ddof=1)
    stats.update(total_count=len(raw), valid_count=len(valid), zero_count=len(raw) - len(valid),
                 positive_max=int(valid.max(initial=0)), negative_min=int(valid.min(initial=0)))
    for label, limit in (("warn", warn), ("critical", critical)):
        mask = np.abs(raw) > limit
        count = int(mask.sum())
        stats[label + "_hz"] = limit
        stats[label + "_count"] = count
        stats[label + "_pct"] = 100 * count / len(valid) if len(valid) else None
        stats[label + "_interval"] = _longest(mask)
    return stats


def _draw(figure, streams, metrics, critical):
    figure.suptitle(f"上行频偏   /   {metrics['tdd_pattern']}   /   {metrics['stream_type']}", size=15)
    axes = figure.subplots(len(streams), 1, squeeze=False, sharex=True)[:, 0]
    for i, (ax, raw) in enumerate(zip(axes, streams), 1):
        s = metrics[f"stream{i}"]
        idx = np.flatnonzero(raw)
        ax.scatter(idx + 1, raw[idx], s=5, alpha=0.65, color=["#1264a3", "#00877b"][i-1])
        for level in (-critical, critical):
            ax.axhline(level, color="#cd3043", ls="--", lw=1.2)
        ax.set_ylabel(f"流 {i} 频偏 (Hz)")
        ax.grid(alpha=0.18)
        if len(idx):
            stats_box(ax, f"有效 {len(idx)}   均值 {s['mean']:.2f} Hz   "
                          f"范围 {s['min']:g} 至 {s['max']:g} Hz   "
                          f"超 ±{critical:g} Hz {s['critical_count']} 点，占 {s['critical_pct']:.4g}%")
        else:
            stats_box(ax, "无非零样本")
    axes[-1].set_xlabel("原始采样序号")


def analyze_phy_freqoffset(file_path, output_dir=None, tdd_pattern_override=None,
                           thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.PHY_FREQOFFSET, str(file_path), tz_assumed="UTC+8")
    limits = {**DEFAULTS, **(thresholds or {})}
    warn, critical = limits["phy_freqoffset_warn_hz"], limits["phy_freqoffset_critical_hz"]
    pattern = "UNKNOWN"
    first = last = None
    one, two = [], []
    try:
        for line_no, line in enumerate(read_log(file_path), 1):
            if line_no <= 5 and (header := re.search(r"\[(phy[12])\]", line.lower())):
                pattern = PATTERNS[header[1]]
            if stamp := STAMP.search(line):
                first = first or stamp[1]
                last = stamp[1]
            if match := SAMPLE.search(line):
                one.append(convert_freq_value(match[1]))
                two.append(convert_freq_value(match[2] or 0))
        if first:
            result.time_start_utc = to_utc_iso(first, "UTC+8")
            result.time_end_utc = to_utc_iso(last, "UTC+8")
        if not one:
            raise ValueError("未找到 PUSCH_FREOFF_LOG 频偏样本")
        second = np.array(two, dtype=np.int64)
        run = _longest(second == 0)
        single = bool(run and run[1] - run[0] + 1 >= 30)
        streams = [np.array(one, dtype=np.int64)]
        if not single:
            streams.append(second)
        pattern = tdd_pattern_override or pattern
        kind = "上行单流" if single else "双流"
        metrics = result.summary_metrics
        metrics.update(tdd_pattern=pattern, stream_type=kind, severity=Severity.NORMAL)
        for i, raw in enumerate(streams, 1):
            s = metrics[f"stream{i}"] = _stats(raw, warn, critical)
            if not s["valid_count"]:
                result.warnings.append(f"流{i}无非零频偏样本")
                continue
            level = Severity.NORMAL
            if s["critical_count"]:
                level = Severity.CRITICAL
            elif s["warn_count"]:
                level = Severity.WARN
            if level == Severity.CRITICAL or metrics["severity"] == Severity.NORMAL:
                metrics["severity"] = level
            refs = {"sample_range": [1, len(raw)], "peak_sample": int(np.abs(raw).argmax()) + 1,
                    "warn_interval": s["warn_interval"], "critical_interval": s["critical_interval"]}
            summary = (f"{pattern} {kind}流{i}，有效 {s['valid_count']} 点，频偏 {s['min']:g} 至 "
                       f"{s['max']:g} Hz，均值 {s['mean']:.2f} Hz，绝对值超过 {warn:g} Hz "
                       f"占 {s['warn_pct']:.4g}%，超过 {critical:g} Hz {s['critical_count']} 点，占 {s['critical_pct']:.4g}%。")
            add_evidence(result, "phy_freqoffset", level, summary, refs,
                         dict(s, tdd_pattern=pattern, stream_type=kind, stream=i))
        if not result.evidences:
            raise ValueError("未找到非零频偏样本")
        if output_dir is not None:
            save_plot(result, output_dir, "phy", (11, 3.6 * len(streams) + 0.6),
                      lambda fig: _draw(fig, streams, metrics, critical))
    except (OSError, ValueError, OverflowError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
    return result

