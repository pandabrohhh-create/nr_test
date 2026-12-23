import re

import numpy as np

from core.schemas import ModuleResult, Severity, SourceType
from core.time_align import to_utc_iso
from ._common import DEFAULTS, add_evidence, describe, read_log, save_plot, stats_box

RTT = re.compile(r"(?:\btime|时间)\s*([=<])\s*(\d+(?:\.\d+)?)\s*ms\b", re.I)
TIMEOUT = re.compile(r"请求超时|request timed out", re.I)
TOTAL = re.compile(r"(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets )?received,"
                   r"(?:\s*\+\d+ errors?,)?\s*([\d.]+)%\s+packet loss", re.I)
TARGET = re.compile(r"^\s*(?:正在\s*ping|pinging|ping)\s+([^\s(（]+)", re.I)
STAMP = re.compile(r"\[(BEGIN|END)\]\s*(\d{4}[/-]\d\d[/-]\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?)")


def _draw(figure, values, metrics):
    cdf, hist = figure.subplots(1, 2)
    figure.suptitle(f"Ping 往返时延   /   {metrics['target'] or '未知目标'}", size=15)
    if len(values):
        cdf.step(np.sort(values), 100 * np.arange(1, len(values)+1) / len(values),
                 where="post", marker=".", color="#125c9e")
        hist.hist(values, bins="sturges", color="#218c89", edgecolor="white")
        for ax in (cdf, hist):
            for key, label, color in (("median", "P50", "#315c9c"), ("p90", "P90", "#d98213"),
                                      ("p95", "P95", "#c92e48")):
                ax.axvline(metrics[key], color=color, ls="--", lw=1.3,
                           label=f"{label}  {metrics[key]:.2f} ms")
            ax.legend(loc="lower right", fontsize=8)
    else:
        for ax in (cdf, hist):
            ax.text(0.5, 0.5, "无时延样本", ha="center", transform=ax.transAxes)
    cdf.set(ylabel="累计比例 (%)", ylim=(0, 105), title="累计分布")
    hist.set(ylabel="回复次数", title="时延分布")
    for ax in (cdf, hist):
        ax.set_xlabel("往返时延 (ms)")
        ax.grid(axis="y", alpha=0.2)
    stats_box(cdf, f"发送 {metrics['sent']}    收到 {metrics['received']}\n"
                   f"丢包率 {metrics['loss_pct']:.2f}%")


def analyze_ping_log(file_path, output_dir=None, thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.PING, str(file_path), tz_assumed="UTC+8")
    limits = {**DEFAULTS, **(thresholds or {})}
    values = []
    timeouts = bounded = 0
    target = total = first = last = None
    try:
        for n, line in enumerate(read_log(file_path), 1):
            if stamp := STAMP.search(line):
                utc = to_utc_iso(stamp[2], "UTC+8")
                if stamp[1] == "BEGIN":
                    result.time_start_utc = utc
                else:
                    result.time_end_utc = utc
            if not target and (match := TARGET.search(line)):
                target = match[1]
            if match := TOTAL.search(line):
                total = (int(match[1]), int(match[2]), float(match[3]))
            elif TIMEOUT.search(line):
                timeouts += 1
            elif match := RTT.search(line):
                bounded += match[1] == "<"
                values.append(float(match[2]))
            else:
                continue
            first = first or n
            last = n

        if total:
            sent, received, loss = total
        else:
            received = len(values)
            sent = received + timeouts
            loss = 100 * timeouts / sent if sent else 0
        if not sent or received > sent or not 0 <= loss <= 100:
            raise ValueError("未找到有效 Ping 数据或丢包汇总无效")
        if bounded:
            result.warnings.append(f"{bounded} 条小于指定时延的回复按上界计入统计")
        if not values:
            result.warnings.append("无有效回复时延，仅依据丢包率定级")
        if received != len(values):
            result.warnings.append("汇总接收数与时延样本数不一致，丢包统计采用汇总行")
        stats = describe(values)
        p90, p95 = map(float, np.percentile(values, [90, 95])) if values else (None, None)
        level = Severity.NORMAL
        for grade in ("critical", "warn"):
            if (loss > limits[f"ping_loss_{grade}_pct"] or
                    (p95 is not None and p95 > limits[f"ping_p95_{grade}_ms"])):
                level = Severity[grade.upper()]
                break
        stats.update(target=target, sent=sent, received=received, lost=sent-received,
                     loss_pct=loss, p90=p90, p95=p95, severity=level, latency_count=len(values))
        result.summary_metrics = stats
        latency = f"P95 为 {p95:.2f} ms" if values else "无时延样本"
        summary = (f"Ping {target or '未知目标'}，发送 {sent}，收到 {received}，"
                   f"丢包率 {loss:.2f}%，{latency}。")
        add_evidence(result, "ping_latency", level, summary, {"lines": [first, last]}, stats)
        if output_dir is not None:
            save_plot(result, output_dir, "ping", (11, 4.8), lambda fig: _draw(fig, values, stats))
    except (OSError, ValueError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
    return result
