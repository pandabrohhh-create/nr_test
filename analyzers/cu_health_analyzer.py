"""CU 调测事件及周期统计，UTC 时间，按文件顺序单遍扫描。"""
import re
from collections import Counter
from pathlib import Path

from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType, compact_evidences_by_category
from core.time_align import to_local_str, to_utc_iso
from ._common import DEFAULTS, add_evidence
from .du_drop_analyzer import STAMP, UE, debug_lines, emit_errors, record_error

CLOSE = re.compile(r"hdlUeCloseEvt:ueId=(\d+),srvTime\(s\)=(\d+),closeType=([^,]+),"
                   r"closeReason=([^,]+),relReason=(\d+)")
INACTIVE = "SDAP_TX_UE_INACTIVITY_IND_PROCESSED"
PROCESS_TAGS = {"aabb", "TEST_CLEAR_TEID", "EGTPU_RX_TUNNEL_ADDED", "GNB_RB_LIST_IS_NOT_EMPTY"}


def analyze_cu_debug_logs(file_paths, thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.CU_DEBUG)
    limit = {**DEFAULTS, **(thresholds or {})}["max_evidence_detail_per_category"]
    errors, details, closes = {}, [], []
    inactivity = {"count": 0}
    try:
        for name, n, raw, line in debug_lines(file_paths, result):
            if INACTIVE in line:
                stamp = to_utc_iso(raw)
                if not inactivity["count"]:
                    inactivity.update(first_file=name, first_line=n, start_utc=stamp)
                inactivity.update(last_file=name, last_line=n, end_utc=stamp)
                inactivity["count"] += 1
            elif m := CLOSE.search(line):
                stamp = to_utc_iso(raw)
                refs = dict(file=name, lines=[n], ue_id=int(m[1]))
                metrics = dict(service_time_s=int(m[2]), close_type=m[3], close_reason=m[4],
                               rel_reason=int(m[5]))
                closes.append(dict(refs, **metrics, timestamp_utc=stamp))
                details.append(EvidenceItem(
                    "", result.source, Severity.INFO, "ue_close", stamp, to_local_str(stamp),
                    f"UE {m[1]} 关闭，服务 {m[2]} 秒，{m[3]} / {m[4]}，释放原因码 {m[5]}。",
                    refs, metrics, scope="single_ue"))
            elif "[ERR]" in line or "[WRN]" in line:
                ue = UE.search(line)
                record_error(errors, line, name, n, raw, int(ue[1]) if ue else None)
    except (OSError, ValueError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
        return result
    result.summary_metrics.update(close_count=len(closes), close_events=closes, inactivity=inactivity)
    result.evidences = compact_evidences_by_category(details, limit)
    if inactivity["count"]:
        stamp = inactivity["start_utc"]
        refs = dict(file=inactivity["first_file"], lines=[inactivity["first_line"]],
                    last_file=inactivity["last_file"], last_line=inactivity["last_line"])
        result.evidences.append(EvidenceItem(
            "", result.source, Severity.INFO, "sdap_inactivity", stamp, to_local_str(stamp),
            f"{INACTIVE} 共 {inactivity['count']} 次，UTC {stamp} 至 {inactivity['end_utc']}。",
            refs, inactivity, event_count=inactivity["count"]))
    for (site, tag), group in errors.items():
        if site.startswith("egtpu_cntrl_msg_hdlr.cpp:") and tag in ("EST", "EIF"):
            group["internal"] = True
    emit_errors(result, errors, PROCESS_TAGS)
    return result


REEST = "RRC_REEESTABLISHMENT_REQ"
COUNTERS = {
    "UE CONN MGR": ("RRC_SETUP_REQ", "RRC_SETUP_CMPL", REEST, "UE_CONTEXT_RELEASE_CMD",
                    "PDU_SESSION_RES_SETUP_REQ", "PDU_SESSION_RES_SETUP_RSP"),
    "PDCP TX": ("DROP-INSUF-DBS", "DROP-TXLST-FULL", "DROP-INPROC-FULL", "LOST-PDUS"),
    "SHARED MEMORY": ("OVERWRITE", "READERR", "POSTERR"),
    "NGP BUFFER": ("DlLoss", "UlLoss", "NO-TUN", "Leak"),
}
ALARM_KEYS = {REEST} | {k for block, keys in COUNTERS.items() if block != "UE CONN MGR" for k in keys}
HEADER = re.compile(r"(UE CONN MGR|PDCP TX|SHARED MEMORY|NGP BUFFER|EGTPU (?:UPPER|LOWER) (?:TX|RX))"
                    r"\s+STATISTICS\b", re.I)


def _blocks(stream, result, peers):
    """按标题切分。相同区块内多条承载、队列或隧道的同名列先求和。"""
    section, columns, values = "", [], Counter()
    start = 0
    for n, raw in enumerate(stream, 1):
        line = raw.strip().replace("RRC_REESTABLISHMENT_REQ", REEST)
        if "STATISTICS" in line.upper():
            if values:
                yield section, start, values
            header = HEADER.search(line)
            section = header[1].upper() if header else ""
            columns, values, start = [], Counter(), n
            if stamp := STAMP.search(line):
                utc = to_utc_iso(stamp[1])
                result.time_start_utc = result.time_start_utc or utc
                result.time_end_utc = utc
            continue
        if not section or not line or line.startswith(("#", "---")):
            continue
        keys = COUNTERS.get(section, ("TPUT(Mbps)",))
        cells = line.replace("|", " ").replace("=", " ").replace(":", " ").split()
        if not cells:
            continue
        if len(cells) == 2 and cells[0] in keys and cells[1].isdigit():
            values[cells[0]] += int(cells[1])
        elif any(k in cells for k in keys):
            columns = cells
        elif columns and len(cells) == len(columns):
            row = dict(zip(columns, cells))
            for key in keys:
                if key not in row:
                    continue
                if key == "TPUT(Mbps)":
                    values[section] += float(row[key])
                    for side in ("SRC", "DST"):
                        ip = row.get(side)
                        if ip and ip not in ("0.0.0.0", "127.0.0.1"):
                            peers.add(ip)
                else:
                    values[key] += int(row[key])
    if values:
        yield section, start, values


def analyze_cu_stats_log(file_path, thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.CU_STATS, str(file_path))
    counters, peers, counts = {}, set(), Counter()
    try:
        with Path(file_path).open(encoding="utf-8", errors="ignore") as stream:
            for section, n, snapshot in _blocks(stream, result, peers):
                counts[section] += 1
                for key, value in snapshot.items():
                    data = counters.setdefault(key, dict(first=value, last=value, peak=value,
                                                         positive_delta=0, decreases=0, first_line=n))
                    # 承载切换可能使末值归零。单独保留区间内上升量，避免首尾相减漏报。
                    if value > data["last"]:
                        data["positive_delta"] += value - data["last"]
                        data.setdefault("first_increase_line", n)
                    elif value < data["last"]:
                        data["decreases"] += 1
                    data.update(last=value, last_line=n, peak=max(data["peak"], value),
                                delta=value - data["first"])
        if not counters:
            raise ValueError("未找到可解析的 CU 统计区块")
    except (OSError, ValueError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
        return result

    peaks = {k: v["peak"] for k, v in counters.items() if k.startswith("EGTPU")}
    observed = {k: v for k, v in counters.items() if k in ALARM_KEYS}
    increases = {k: v["positive_delta"] for k, v in observed.items() if v["positive_delta"] > 0}
    refs = {}
    if increases:
        severity = Severity.WARN
        summary = "CU 异常计数相邻快照正增量合计，" + "，".join(f"{k} +{v}" for k, v in increases.items())
        refs["lines"] = sorted({observed[k]["first_increase_line"] for k in increases})
    elif not observed or any(v["first_line"] == v["last_line"] for v in observed.values()):
        severity = Severity.INFO
        summary = "CU 异常计数快照不足，无法判断增量。"
    else:
        severity = Severity.NORMAL
        summary = "CU 已记录的丢包、溢出、读写错误及重建异常计数未见新增。"
    if any(v["decreases"] for v in observed.values()):
        result.warnings.append("检测到计数回落，可能有承载切换或计数重置，正增量不等同于净丢包数")
    metrics = dict(severity=severity, increases=increases, throughput_peak_mbps=peaks, peer_ips=sorted(peers))
    result.summary_metrics = dict(metrics, counters=counters, snapshots=dict(counts))
    add_evidence(result, "cu_stats_health", severity, summary, refs, metrics)
    return result
