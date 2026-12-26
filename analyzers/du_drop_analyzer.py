"""单遍扫描 DU 轮转文件，按释放代次隔离空口采样及释放收尾报错。"""
import json
import re
from collections import Counter, defaultdict, deque
from datetime import timedelta
from pathlib import Path
from statistics import fmean

from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType, compact_evidences_by_category
from core.time_align import order_rotated_log_files, parse_timestamp, to_local_str, to_utc_iso
from ._common import DEFAULTS, save_plot
from ._du_plot import _SEV_LABELS, _draw, render_du_release_chart
from ._du_timeline import DuTimelineTracker, is_dl_sched_fail

STAMP = re.compile(r"\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?)\]")
UE = re.compile(r"\b(?:rnti|ue_?id|ue)\s*[\[=:]\s*(\d+)", re.I)
COMMAND = re.compile(r"handle_ue_ctx_rel_cmd\s+ueid\[(\d+)\]")
MAPPING = re.compile(r"send_f1ap_ue_rel_req\((\d+):(\d+)\)")
DELETE = re.compile(r"(?:rgSCHLvl1CfgRgrUeDel:UE\[|rel_app_ue\()(\d+)[\])]")
RACH = re.compile(r"ys_Fapi_UlmHdlRachInd.*PreambleID\[(\d+)\].*TA\[(\d+)\]")
GUARDED = re.compile(r"(?:dl|ul) harqFail|ul rex fail|PUCCH CB not found", re.I)
FAIL = re.compile(r"\bRLF\b|maxRetx\b|(?:dl |ul )?harqFail\b", re.I)
TIMEOUT = "RgSchLvl1InfStartInd handl timeout"
BSR = re.compile(r"\bBSR\[(\d+)\]")
RB = re.compile(r"\brbNum\[(\d+)\]")
ACK = re.compile(r"\bucAckNack\[(0|1|2)\]")
RADIO = ("rgSCHLvl1TomCrcInd", "rgSCHLvl1UtlDecUciHqInfo",
         "rgSCHLvl1TomDecCsiCriRiLiPmiCqi", "rgSCHSrsMgrHdlSrsInd")
FIELD = re.compile(r"\b(iMcs|sinr|rsrp|ucAckNack|ta|dlCurrentBler|filter cqi|ri|SNR1|SNR2|numLyr)"
                   r"\s*[\[=:]\s*(-?\d+(?:\.\d+)?)", re.I)


def debug_lines(file_paths, result):
    """DU/CU 共用文件头排序和流式读取，行号始终相对于原文件。"""
    paths = [file_paths] if isinstance(file_paths, (str, Path)) else file_paths
    files = order_rotated_log_files(paths)
    if not files:
        raise ValueError("未指定日志文件")
    result.source_files = [str(path) for path in files]
    result.file_path = result.source_files[0]
    first = last = None
    for path in files:
        with path.open(encoding="utf-8", errors="ignore") as stream:
            for n, line in enumerate(stream, 1):
                if stamp := STAMP.search(line):
                    last = stamp[1]
                    first = first or last
                    yield path.name, n, last, line
    if first is None:
        raise ValueError("没有带时间戳的调测日志")
    result.time_start_utc, result.time_end_utc = to_utc_iso(first), to_utc_iso(last)


def record_error(groups, line, name, n, stamp, ue=None, internal=False):
    site = re.search(r"\[([^\[\]]+:\d+)\]\[(?:ERR|WRN)\]", line)
    body = re.split(r"\[(?:ERR|WRN)\](?:\[CORE-\d+\])?", line)[-1].strip()
    app = re.search(r"\bAPP_UE_[A-Z0-9_]+", body)
    tag = app[0] if app else re.split(r"[\s,:=\[]", body, 1)[0]
    if TIMEOUT in body:
        tag = TIMEOUT
    key = (site[1] if site else "unknown", tag)
    group = groups.setdefault(key, dict(site=key[0], event_tag=tag, count=0, first_file=name,
                                        first_line=n, timestamp_utc=to_utc_iso(stamp), ues=set()))
    group["count"] += 1
    group.update(last_file=name, last_line=n)
    if internal:
        group["internal"] = True
    if ue is not None:
        group["ues"].add(ue)


def emit_errors(result, groups, process_tags=()):
    rows = sorted(groups.values(), key=lambda g: (g["event_tag"] != TIMEOUT, -g["count"]))
    for row in rows:
        row["affected_ue_count"] = len(row.pop("ues")) or None
    result.summary_metrics["error_groups"] = rows
    for row in rows[:8]:
        tag = row["event_tag"]
        stamp = row["timestamp_utc"]
        stall = tag == TIMEOUT
        cleanup = row.get("internal") or tag in process_tags or tag.startswith("free_egtpu_")
        level = Severity.CRITICAL if stall else Severity.INFO
        if result.source == SourceType.CU_DEBUG and not cleanup:
            level = Severity.WARN
        note = "（内部调试或释放期流程日志）" if cleanup else ""
        refs = {"file": row["first_file"], "lines": [row["first_line"]], "last_file": row["last_file"],
                "last_line": row["last_line"]}
        result.evidences.append(EvidenceItem(
            "", result.source, level, "scheduler_timeout" if stall else "log_error_group",
            stamp, to_local_str(stamp), f"{row['site']} {tag} 出现 {row['count']} 次{note}",
            refs, row, affected_ue_count=row["affected_ue_count"], event_count=row["count"]))


def _air(samples, limits, release):
    values = defaultdict(list)
    for _, fields in samples:
        for key, value in fields.items():
            values[key].append(value)
    ack = [v for v in values["ucacknack"] if v in (0, 1)]
    bler = 100 * ack.count(0) / len(ack) if ack else None
    dl = max(values["dlcurrentbler"], default=None)
    low = min(values["sinr"], default=None)
    air = {key: fmean(values[key]) if values[key] else None
           for key in ("imcs", "sinr", "rsrp", "ta", "filter cqi", "ri", "snr1", "snr2", "numlyr")}
    air.update(ul_samples=len(ack), ul_bler_pct=bler, dl_bler_pct=dl, min_sinr_db=low,
               outside_failures=len(values["failure"]), ul_dtx_count=values["ucacknack"].count(2))
    # 全窗统计供追溯；只用临近释放的采样判断恶化是否持续。
    cutoff = release - timedelta(seconds=1.5)
    tail = [(t, v) for t, v in samples if t >= cutoff]
    recent = [v for _, v in tail]
    crc = [v["ucacknack"] for v in recent if v.get("ucacknack") in (0, 1)]
    sinr = [v["sinr"] for v in recent if "sinr" in v]
    dl_values = [v["dlcurrentbler"] for v in recent if "dlcurrentbler" in v]
    ul = 100 * crc.count(0) / len(crc) if crc else None
    late = [v["failure"] for v in recent if "failure" in v]
    consecutive = longest = 0
    previous = None
    for ts, v in tail:
        if "dtx" in v:
            consecutive = consecutive + 1 if previous and (ts-previous).total_seconds() <= 0.1 else 1
            previous = ts
            longest = max(longest, consecutive)
        elif "dlcurrentbler" in v:
            previous = None
    critical = limits["du_ul_bler_critical_pct"]
    weak = limits["du_sinr_warn_db"]
    severe = (longest >= 2 or len(late) >= 2 or any(e["tag"].lower() in ("rlf", "maxretx") for e in late)
              or (crc.count(0) >= 2 and ul > critical)
              or any(min(a, b) > critical for a, b in zip(dl_values, dl_values[1:]))
              or any(max(a, b) < weak for a, b in zip(sinr, sinr[1:])))
    stable = (len(crc) >= 2 and ul <= 5 and len(sinr) >= 2 and min(sinr) >= 10
              and not late and not longest and max(dl_values, default=0) <= limits["du_ul_bler_warn_pct"])
    transient = bool(values["failure"] or values["dtx"] or (low is not None and low < weak)
                     or max(bler or 0, dl or 0) > limits["du_ul_bler_warn_pct"])
    recovered = stable and transient
    for event in values["failure"]:
        event["recovered"] = recovered
    air.update(recent_ul_bler_pct=ul, recent_min_sinr_db=min(sinr, default=None),
               recent_failures=len(late), dtx_dl_count=len(values["dtx"]), recent_dtx_run=longest,
               recovered=recovered, sustained=severe, recent_samples=len(crc))
    if severe:
        level = Severity.CRITICAL
    elif recovered:
        level = Severity.INFO
    elif transient or (ul or 0) > limits["du_ul_bler_warn_pct"]:
        level = Severity.WARN
    else:
        level = Severity.NORMAL if ack or low is not None or dl is not None else Severity.INFO
    return air, level


def _register_release(rnti, t, name, n, samples, summarize_tl, limits, generation,
                      pending, releases, plot_samples, best, rank, extra=None):
    generation[rnti] += 1
    seq = generation[rnti]
    air, level = _air(samples, limits, t)
    tl = summarize_tl(air["recovered"], air["recent_samples"])
    air.update(tl)
    if tl["severe_timeline"] and not air["recovered"]:
        air["sustained"] = True
        air["late_evidence_state"] = "sustained_abnormal"
        level = Severity.CRITICAL
    elif air["sustained"]:
        air["late_evidence_state"] = "sustained_abnormal"
    elif tl.get("historical_drop_no_late") and not air["recovered"]:
        if level in (Severity.INFO, Severity.NORMAL):
            level = Severity.WARN
    record = dict(file=name, line=n, timestamp_utc=to_utc_iso(t), rnti=rnti,
                  release_seq=seq, cu_ue_id=None, severity=level, air=air,
                  guard_noise_count=0, guard_noise_types={}, post_dtx_dl=0)
    if extra:
        record.update(extra)
    record.update(pending.pop(rnti, {}))
    releases[rnti, seq] = record
    if any("sinr" in v or "imcs" in v or "ucacknack" in v for _, v in samples):
        compact = [
            (round((ts - t).total_seconds(), 4),
             {k: v[k] for k in ("sinr", "imcs", "ucacknack") if k in v})
            for ts, v in samples if any(k in v for k in ("sinr", "imcs", "ucacknack"))
        ]
        is_dropped = level in (Severity.CRITICAL, Severity.WARN) or bool(air.get("sustained"))
        grp = "dropped" if is_dropped else "normal"
        kind = "dropped_release" if is_dropped else "normal_release"
        plot_samples[f"{rnti}#{seq}"] = (record, compact, len(plot_samples), grp, kind)
        if best is None or rank[level] > rank[best[0]["severity"]]:
            best = record, samples
    return best


def analyze_du_logs(file_paths, output_dir=None, thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.DU_DEBUG)
    limits = {**DEFAULTS, **(thresholds or {})}
    window = limits["du_pre_release_window_s"]
    before = timedelta(seconds=window)
    guard = timedelta(milliseconds=limits["du_guard_window_ms"])
    history = defaultdict(deque)
    generation = Counter()
    releases, pending, errors = {}, {}, {}
    rach, failures = [], []
    bsr_n = zeros = bsr_max = rb_n = rb_total = rb_max = crc_n = nack = 0
    first_sample = None
    best = None
    plot_samples: dict[str, tuple[dict, list, int, str, str]] = {}
    rank = {Severity.CRITICAL: 2, Severity.WARN: 1, Severity.NORMAL: 0, Severity.INFO: 0}
    tracker = DuTimelineTracker(window_s=20.0)
    try:
        for name, n, stamp, line in debug_lines(file_paths, result):
            if "[ys_fapi_task.c:301]" in line or "[ys_fapi_task.c:304]" in line:
                continue
            rls_sig = tracker.feed_line(stamp, line)
            if rls_sig < 0:
                continue
            if rls_sig > 0 and not releases:
                tracker.snapshot_rls_candidate(rls_sig, name, n, stamp, history.get(rls_sig, ()), before)
            if "rgSCHSlctrUpdBsr" in line and (m := BSR.search(line)):
                value = int(m[1])
                bsr_n += 1
                zeros += value == 0
                bsr_max = max(bsr_max, value)
                first_sample = first_sample or (name, n, stamp)
            elif "rgSCHLvl1TomCrcInd" in line:
                if m := RB.search(line):
                    value = int(m[1])
                    rb_n += 1
                    rb_total += value
                    rb_max = max(rb_max, value)
                    first_sample = first_sample or (name, n, stamp)
                if m := ACK.search(line):
                    if m[1] in ("0", "1"):
                        crc_n += 1
                        nack += m[1] == "0"
            if "ys_Fapi_UlmHdlRachInd" in line and (m := RACH.search(line)):
                rach.append(dict(file=name, line=n, timestamp_utc=to_utc_iso(stamp),
                                 preamble_id=int(m[1]), ta=int(m[2])))
            if "send_f1ap_ue_rel_req" in line and (m := MAPPING.search(line)):
                rnti, cu = map(int, m.groups())
                record = releases.get((rnti, generation[rnti]))
                link = dict(cu_ue_id=cu, mapping_file=name, mapping_line=n)
                if record and record["cu_ue_id"] is None:
                    record.update(link)
                else:
                    pending[rnti] = link
                continue
            if "handle_ue_ctx_rel_cmd" in line and (m := COMMAND.search(line)):
                rnti, t = int(m[1]), parse_timestamp(stamp)
                samples = [(ts, v) for ts, v in history.pop(rnti, ()) if t-before <= ts < t]
                best = _register_release(
                    rnti, t, name, n, samples,
                    lambda rec, rcnt, _r=rnti, _ts=t.timestamp(): tracker.summarize_for_release(
                        _r, _ts, recovered=rec, recent_samples=rcnt),
                    limits, generation, pending, releases, plot_samples, best, rank,
                )
                tracker.reset_ue(rnti)
                continue
            if "EVT_APP_UE_REL_GUARD_TIMER2" in line and (m := UE.search(line)):
                rnti = int(m[1])
                if record := releases.get((rnti, generation[rnti])):
                    record.update(timer_file=name, timer_line=n, timer_utc=to_utc_iso(stamp))
                continue
            if ("rel_app_ue(" in line or "rgSCHLvl1CfgRgrUeDel" in line) and (m := DELETE.search(line)):
                rnti = int(m[1])
                if record := releases.get((rnti, generation[rnti])):
                    record.update(delete_file=name, delete_line=n, delete_utc=to_utc_iso(stamp))
            dtx = "rgSCHLvl1UtlHandleHarqDtx:DTX DL" in line
            radio = any(tag in line for tag in RADIO)
            error = "[ERR]" in line or "[WRN]" in line
            if not (radio or dtx or error or "RLF" in line or "maxRetx" in line or "harqFail" in line
                    or "ul rex fail" in line or "PUCCH CB not found" in line or TIMEOUT in line):
                continue
            match = UE.search(line)
            rnti = int(match[1]) if match else None
            t = parse_timestamp(stamp)
            record = releases.get((rnti, generation[rnti]))
            in_guard = record and timedelta(0) <= t - parse_timestamp(record["timestamp_utc"]) <= guard
            if dtx and rnti is not None:
                if in_guard:
                    record["post_dtx_dl"] += 1
                    record.setdefault("first_noise", dict(file=name, line=n, timestamp_utc=to_utc_iso(t)))
                else:
                    history[rnti].append((t, {"dtx": 1}))
                continue
            if in_guard and (noise := GUARDED.search(line)):
                record["guard_noise_count"] += 1
                kinds = record["guard_noise_types"]
                kinds[noise[0]] = kinds.get(noise[0], 0) + 1
                record.setdefault("first_noise", dict(file=name, line=n, timestamp_utc=to_utc_iso(t)))
                continue
            if (failure := FAIL.search(line)) and not in_guard:
                failures.append(dict(file=name, line=n, timestamp_utc=to_utc_iso(t),
                                     rnti=rnti, tag=failure[0]))
                if rnti is not None:
                    history[rnti].append((t, {"failure": failures[-1]}))
                continue
            if radio and rnti is not None and not in_guard:
                values = {k.lower(): float(v) for k, v in FIELD.findall(line)}
                if values:
                    queue = history[rnti]
                    while queue and queue[0][0] < t - before:
                        queue.popleft()
                    queue.append((t, values))
            # UE 删除锚点已在上面记录，不再重复生成错误组。
            if TIMEOUT in line or (error and "rgSCHLvl1CfgRgrUeDel" not in line
                                   and "[gnb_du_nrup_ue.cpp:295]" not in line):
                record_error(errors, line, name, n, stamp, rnti, internal=is_dl_sched_fail(line))

        if not releases and tracker.rls_candidates:
            for cand in tracker.rls_candidates:
                rnti, t = cand["rnti"], parse_timestamp(cand["stamp"])
                best = _register_release(
                    rnti, t, cand["file"], cand["line"], cand["samples"],
                    lambda rec, rcnt, _c=cand: tracker.summarize_candidate(
                        _c, recovered=rec, recent_samples=rcnt),
                    limits, generation, pending, releases, plot_samples, best, rank,
                    extra={"fallback_trigger": "rgSCHLvl1CmnAddUeToRlsList"},
                )
                history.pop(rnti, None)

        rows = list(releases.values())
        noise_count = sum(r["guard_noise_count"] for r in rows)
        post_dtx = sum(r["post_dtx_dl"] for r in rows)
        result.summary_metrics.update(post_dtx_dl=post_dtx, release_count=len(rows), releases=rows, rach=rach,
                                      guard_noise_count=noise_count, outside_failures=failures,
                                      ul_dl_breakdown=tracker.global_breakdown())
        details = []
        for row in rows:
            stamp = row["timestamp_utc"]
            refs = {k: row[k] for k in ("file", "rnti", "release_seq", "cu_ue_id")}
            refs["lines"] = [row["line"]]
            air = row["air"]
            facts = [f"{label} {air[k]:.2f}{unit}" for label, k, unit in
                     (("UL BLER", "ul_bler_pct", "%"), ("DL BLER 峰值", "dl_bler_pct", "%"),
                      ("最低 SINR", "min_sinr_db", " dB")) if air[k] is not None]
            if air["outside_failures"]:
                facts.append(f"重传或链路失败 {air['outside_failures']} 次")
            if air["dtx_dl_count"]:
                facts.append(f"下行未收到反馈 {air['dtx_dl_count']} 次")
            if air["recovered"]:
                facts.append(f"早期存在瞬时上行抖动，释放前链路已恢复正常，最后 1.5 秒上行误块率 {air['recent_ul_bler_pct']:.2f}%，最低 SINR {air['recent_min_sinr_db']:g} dB")
            elif air["sustained"]:
                facts.append("释放前最后 1.5 秒无线链路持续异常")
            elif air.get("historical_drop_no_late"):
                if air.get("late_evidence_state") == "insufficient_late_samples":
                    facts.append(f"释放前 20 秒窗内曾发生同 RB 功率突降，临近释放末段仅 {air['recent_samples']} 条采样不足以确认恢复")
                else:
                    facts.append("释放前 20 秒窗内曾发生同 RB 功率突降，但临近释放末段无空口采样")
            if row["severity"] in (Severity.CRITICAL, Severity.WARN) and air.get("causal_summary"):
                facts.append(f"上下行因果：{air['causal_summary']}")
            summary = (f"RNTI {row['rnti']} 第 {row['release_seq']} 次释放，"
                       f"CU UE ID {row['cu_ue_id'] if row['cu_ue_id'] is not None else '未知'}，"
                       f"前 {window:g} 秒 " + ("，".join(facts) or "未记录空口采样"))
            details.append(EvidenceItem("", result.source, row["severity"], "ue_release", stamp,
                                        to_local_str(stamp), summary, refs, air, scope="single_ue"))
        result.evidences = compact_evidences_by_category(details, limits["max_evidence_detail_per_category"])
        if noise_count or post_dtx:
            sample = next(r for r in rows if "first_noise" in r)
            anchor = sample["first_noise"]
            stamp = anchor["timestamp_utc"]
            result.evidences.append(EvidenceItem(
                "", result.source, Severity.INFO, "post_release_guard_noise", stamp, to_local_str(stamp),
                f"本次自动忽略 {noise_count} 条释放收尾阶段的正常空口报错，避免误判为掉线。"
                + (f"另有 {post_dtx} 条下行未反馈（DTX）发生在释放后，已排除。" if post_dtx else ""),
                {"file": anchor["file"], "lines": [anchor["line"]], "rnti": sample["rnti"]},
                {"count": noise_count, "post_dtx_dl": post_dtx}, event_count=noise_count+post_dtx))
        unresolved = [f for f in failures if not f.get("recovered")]
        if unresolved:
            anchor = unresolved[0]
            stamp = anchor["timestamp_utc"]
            result.evidences.append(EvidenceItem(
                "", result.source, Severity.WARN, "air_interface_drop", stamp, to_local_str(stamp),
                f"检测到 {len(unresolved)} 次无线异常，首条为 {anchor['tag']}，需核查与释放的关系。",
                {"file": anchor["file"], "lines": [anchor["line"]], "rnti": anchor["rnti"]},
                event_count=len(unresolved)))
        emit_errors(result, errors)
        ratio = zeros / bsr_n if bsr_n else None
        avg = rb_total / rb_n if rb_n else None
        bler = 100 * nack / crc_n if crc_n else None
        scheduling = dict(bsr_samples=bsr_n, bsr_zero_count=zeros, bsr_zero_ratio=ratio,
                          bsr_max=bsr_max if bsr_n else None, ul_rb_samples=rb_n, ul_rb_avg=avg,
                          ul_rb_max=rb_max if rb_n else None, ul_bler_pct=bler)
        result.summary_metrics["scheduling"] = scheduling
        low = (bsr_n >= 20 and ratio >= 0.80) or (rb_n >= 20 and avg <= 8)
        # 全局均值可能掩盖单次释放前的高误块率。
        warn = limits["du_ul_bler_warn_pct"]
        high_bler = (bler or 0) > warn or any((r["air"]["ul_bler_pct"] or 0) > warn for r in rows)
        if low and not high_bler:
            name, n, stamp = first_sample
            share = f"{ratio:.1%}" if ratio is not None else "未记录"
            allocation = f"{avg:.2f}" if avg is not None else "未记录"
            other_fault = unresolved or any(r["severity"] in (Severity.WARN, Severity.CRITICAL) for r in rows)
            note = "另有无线异常，不能排除空口受限" if other_fault else "呈现上行业务供给/BSR 不足特征，非空口受限"
            if not crc_n and not other_fault:
                note += "（初判，未记录 CRC 应答，需核验 BLER）"
            result.evidences.append(EvidenceItem(
                "", result.source, Severity.INFO, "scheduling_traffic", to_utc_iso(stamp), to_local_str(stamp),
                f"BSR=0 占比 {share}，平均调度 RB 数 {allocation}，{note}。",
                {"file": name, "lines": [n]}, scheduling))
        # 补齐在线未释放终端：扫描结束后遍历 history 剩余 RNTI，截取末段 window 秒空口采样
        best_online = None
        for rnti in sorted(history):
            raw_q = history[rnti]
            if not any("sinr" in v or "imcs" in v or "ucacknack" in v for _, v in raw_q):
                continue
            t_last = raw_q[-1][0]
            samples = [(ts, v) for ts, v in raw_q if t_last - before <= ts <= t_last]
            air, level = _air(samples, limits, t_last)
            compact = [
                (round((ts - t_last).total_seconds(), 4),
                 {k: v[k] for k in ("sinr", "imcs", "ucacknack") if k in v})
                for ts, v in samples if any(k in v for k in ("sinr", "imcs", "ucacknack"))
            ]
            if not compact:
                continue
            online_rec = dict(rnti=rnti, release_seq=0, cu_ue_id=None, timestamp_utc=to_utc_iso(t_last),
                              severity=level, air=air, guard_noise_count=0, kind="online")
            plot_samples[f"{rnti}#online"] = (online_rec, compact, len(plot_samples), "normal", "online")
            if best_online is None or rank[level] > rank[best_online[0]["severity"]]:
                best_online = online_rec, samples
        if best is None and best_online is not None:
            best = best_online

        if best and output_dir is not None:
            ordered = sorted(
                plot_samples.items(),
                key=lambda kv: (
                    0 if kv[1][3] == "dropped" else 1,
                    -rank[kv[1][0]["severity"]] if kv[1][3] == "dropped" else (0 if kv[1][4] == "normal_release" else 1),
                    kv[1][2] if kv[1][3] == "dropped" else kv[1][0]["rnti"],
                    kv[1][0].get("release_seq", 0),
                ),
            )
            default_key = ordered[0][0]
            default_rec, default_compact = ordered[0][1][0], ordered[0][1][1]
            save_plot(result, output_dir, "du", (10, 7), lambda fig: _draw(fig, default_rec, default_compact, window, limits))
            candidates, series_items = [], {}
            for key, (rec, compact, _, grp, kind) in ordered:
                sev = rec["severity"]
                sev_val = sev.value if isinstance(sev, Severity) else str(sev)
                sev_txt = _SEV_LABELS.get(sev, sev_val)
                if kind == "online":
                    label = f"RNTI {rec['rnti']} · 在线未释放 [{sev_txt}]"
                else:
                    cu_txt = f"CU UE {rec['cu_ue_id']}" if rec["cu_ue_id"] is not None else "CU UE 未知"
                    label = f"RNTI {rec['rnti']} · 第{rec['release_seq']}次 · {cu_txt} [{sev_txt}]"
                candidates.append(dict(
                    key=key, rnti=rec["rnti"], release_seq=rec["release_seq"], cu_ue_id=rec["cu_ue_id"],
                    severity=sev_val, group=grp, kind=kind, label=label,
                ))
                series_items[key] = dict(
                    rnti=rec["rnti"], release_seq=rec["release_seq"], cu_ue_id=rec["cu_ue_id"],
                    timestamp_utc=rec["timestamp_utc"], guard_noise_count=rec["guard_noise_count"],
                    kind=kind, air={k: rec["air"].get(k) for k in ("ul_bler_pct", "min_sinr_db", "imcs")},
                    samples=compact,
                )
            series_path = Path(output_dir) / "du_release_series.json"
            series_path.write_text(json.dumps(dict(window=window, default_key=default_key, items=series_items),
                                              ensure_ascii=False), encoding="utf-8")
            result.summary_metrics.update(plot_candidates=candidates, series_file=str(series_path), default_key=default_key)
    except (OSError, ValueError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
    return result
