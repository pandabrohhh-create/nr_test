"""DU 上下行空口事件采集、同 RB 功率判定、因果时序提炼与兜底释放快照。"""
from collections import defaultdict, deque
from datetime import datetime, timezone

from core.time_align import LOCAL, parse_timestamp

_DATE_EPOCH: dict[str, float] = {}
_AUX_KEYS = ("sr_count", "bsr_count", "dl_bo_count", "dl_ta_count", "dl_sched_fail_count")
_GLOBAL_KEYS = (
    "ul_crc_err_count", "ul_crc_ok_count", "ul_dtx_count", "ul_init_tx_count", "ul_retx_count",
    "ul_harq_fail_count", "sr_count", "bsr_count", "dl_nack_count", "dl_ack_count",
    "dl_dtx_count", "dl_init_tx_count", "dl_retx_count", "dl_harq_fail_count",
    "dl_bo_count", "dl_ta_count", "dl_sched_fail_count",
)
_DL_ACK = ("dl_nack_count", "dl_ack_count", "dl_dtx_count")
_UL_ACK = ("ul_crc_err_count", "ul_crc_ok_count", "ul_dtx_count")


def fast_ts_epoch(stamp: str) -> float:
    """ISO UTC 时间戳快速转 epoch 秒（按日期缓存零点，适配 40 万+ 热路径行）。"""
    if len(stamp) >= 19 and stamp[10] == "T" and "+" not in stamp[19:] and "Z" not in stamp[19:]:
        day = stamp[:10]
        base = _DATE_EPOCH.get(day)
        if base is None:
            base = datetime(int(day[:4]), int(day[5:7]), int(day[8:10]), tzinfo=timezone.utc).timestamp()
            _DATE_EPOCH[day] = base
        return base + int(stamp[11:13]) * 3600 + int(stamp[14:16]) * 60 + float(stamp[17:])
    return parse_timestamp(stamp).timestamp()


def fmt_local_hms(epoch: float) -> str:
    dt = datetime.fromtimestamp(epoch, tz=LOCAL)
    return f"{dt:%H:%M:%S}.{dt.microsecond // 100000}"


def is_dl_sched_fail(line: str) -> bool:
    return "rgSCHSlctrDlSelectUEs" in line and ("dl new fail" in line or "dl rex fail" in line)


def _int_b(line: str, token: str, start: int = 0) -> int | None:
    i = line.find(token, start)
    if i < 0 or (j := line.find("]", i + len(token))) <= (i := i + len(token)):
        return None
    try:
        return int(line[i:j])
    except ValueError:
        return None


def _num_b(line: str, token: str, start: int = 0) -> float | int | None:
    i = line.find(token, start)
    if i < 0 or (j := line.find("]", i + len(token))) <= (i := i + len(token)):
        return None
    raw = line[i:j]
    try:
        return int(raw)
    except ValueError:
        try:
            return float(raw)
        except ValueError:
            return None


def _first_ue(line: str, start: int, *tokens: str) -> int | None:
    for tok in tokens:
        if (val := _int_b(line, tok, start)) is not None:
            return val
    return None


def detect_same_rb_power_drop(ul_events: list[tuple]) -> dict | None:
    """同 RB 基准 PUSCH 功率/SINR 突降判定（仅正 RB 参与基准），杜绝跨带宽功率谱密度摊薄误报。"""
    baseline: dict[int, tuple[float, float | int, float | int]] = {}
    drop, drop_idx = None, -1
    for idx, (ts, rb, _imcs, ack, _tx, sinr, rsrp) in enumerate(ul_events):
        if rb <= 0 or sinr is None or rsrp is None:
            continue
        if ack == 1 and sinr >= 10 and rsrp > -105:
            baseline[rb] = (ts, sinr, rsrp)
        elif ack == 0 and sinr <= 0 and rb in baseline:
            b_ts, b_sinr, b_rsrp = baseline[rb]
            if b_sinr - sinr >= 15 and b_rsrp - rsrp >= 20:
                drop_idx = idx
                drop = dict(rb_num=rb, before_ts=b_ts, after_ts=ts,
                            before_local=fmt_local_hms(b_ts), after_local=fmt_local_hms(ts),
                            sinr_before=b_sinr, sinr_after=sinr, sinr_delta=sinr - b_sinr,
                            rsrp_before=b_rsrp, rsrp_after=rsrp, rsrp_delta=rsrp - b_rsrp)
                del baseline[rb]
    if drop is None:
        return None
    post = ul_events[drop_idx:]
    post_ok = sum(1 for e in post if e[3] == 1)
    tail_ok = sum(1 for e in post[-3:] if e[3] == 1 and e[5] is not None and e[5] >= 10)
    drop.update(post_drop_ul_crc_err=sum(1 for e in post if e[3] == 0), post_drop_ul_crc_ok=post_ok,
                post_drop_ul_dtx=sum(1 for e in post if e[3] == 2),
                recovered_after=(post_ok >= 3 and tail_ok >= 2))
    return drop


def _find_dl_dtx_phase(dl_events: list[tuple]) -> dict | None:
    n = len(dl_events)
    if n < 10:
        return None
    for i, ev in enumerate(dl_events):
        if ev[3] != 2:
            continue
        pe = min(n, i + 20)
        if sum(1 for k in range(i, pe) if dl_events[k][3] == 2) * 2 < (pe - i):
            continue
        tail_total, tail_dtx = n - i, sum(1 for k in range(i, n) if dl_events[k][3] == 2)
        pct = 100.0 * tail_dtx / tail_total
        if tail_dtx >= 10 and pct >= 70.0:
            return dict(start_ts=ev[0], end_ts=dl_events[-1][0], start_local=fmt_local_hms(ev[0]),
                        dtx_count=tail_dtx, total_count=tail_total, dtx_pct=round(pct, 2))
    return None


def _find_dl_nack_phase(dl_events: list[tuple], ul_events: list[tuple], dtx_start_ts: float | None) -> dict | None:
    pre = [e for e in dl_events if dtx_start_ts is None or e[0] < dtx_start_ts]
    if len(pre) < 10:
        return None
    runs, rs = [], -1
    for i, e in enumerate(pre):
        if e[3] == 0:
            rs = i if rs < 0 else rs
        elif rs >= 0:
            if i - rs >= 15:
                runs.append((rs, i - 1))
            rs = -1
    if rs >= 0 and len(pre) - rs >= 15:
        runs.append((rs, len(pre) - 1))
    span = None
    if runs:
        s_i, e_i = max(runs, key=lambda r: (r[1] >= len(pre) - 20, r[1] - r[0]))
        span = (s_i, e_i, e_i - s_i + 1, True)
    elif len(pre) >= 20:
        win = 20
        nw = sum(1 for k in range(win) if pre[k][3] == 0)
        segs: list[list[int]] = []
        for i in range(len(pre) - win + 1):
            if i > 0:
                nw += (pre[i + win - 1][3] == 0) - (pre[i - 1][3] == 0)
            if nw >= 16:
                end_i = i + win - 1
                if segs and i <= segs[-1][1] + 1:
                    segs[-1][1] = max(segs[-1][1], end_i)
                else:
                    segs.append([i, end_i])
        valid_segs: list[tuple[int, int, int]] = []
        for seg_s, seg_e in segs:
            while seg_s <= seg_e and pre[seg_s][3] != 0:
                seg_s += 1
            while seg_e >= seg_s and pre[seg_e][3] != 0:
                seg_e -= 1
            if seg_s <= seg_e:
                cnt = sum(1 for k in range(seg_s, seg_e + 1) if pre[k][3] == 0)
                if cnt >= 20:
                    valid_segs.append((seg_s, seg_e, cnt))
        if valid_segs:
            s_i, e_i, cnt = max(valid_segs, key=lambda r: (r[1], r[2]))
            span = (s_i, e_i, cnt, False)
    if span is None:
        return None
    s_i, e_i, nack_cnt, continuous = span
    start_ts, end_ts = pre[s_i][0], pre[e_i][0]
    seg_total = max(1, e_i - s_i + 1)
    ul_in = [u for u in ul_events if start_ts <= u[0] <= end_ts]
    ul_ok = sum(1 for u in ul_in if u[3] == 1 and (u[5] is None or u[5] >= 10))
    ul_normal = (ul_ok >= 3 and ul_ok / len(ul_in) >= 0.7) or (0 < ul_ok == len(ul_in))
    return dict(start_ts=start_ts, end_ts=end_ts, start_local=fmt_local_hms(start_ts),
                nack_count=nack_cnt, nack_pct=round(100.0 * nack_cnt / seg_total, 2),
                continuous=continuous, ul_normal_during=ul_normal)


def _find_large_rb_ul_crc(ul_events: list[tuple], before_ts: float | None) -> dict | None:
    hits = [e for e in ul_events if (before_ts is None or e[0] < before_ts)
            and e[1] >= 100 and e[2] >= 18 and e[3] == 0]
    if len(hits) < 10:
        return None
    return dict(start_ts=hits[0][0], start_local=fmt_local_hms(hits[0][0]), count=len(hits),
                max_rb=max(e[1] for e in hits), max_imcs=max(e[2] for e in hits))


def _tally(events: list[tuple]) -> list[int]:
    c = [0, 0, 0, 0, 0]
    for e in events:
        c[e[3]] += 1
        if e[4] == 1:
            c[3] += 1
        elif e[4] >= 2:
            c[4] += 1
    return c


def _fn(v: float | int) -> str:
    return f"{int(v)}" if float(v).is_integer() else f"{v:g}"


def summarize_ue_timeline(
    rnti: int, release_epoch: float, ul_events: list[tuple], dl_events: list[tuple],
    ul_hf_events: list[tuple], dl_hf_events: list[tuple], aux_counts: dict[str, int],
    recovered: bool = False, recent_samples: int = 0,
) -> dict:
    """汇总 20 秒窗内上下行精细统计与按时间顺序排列的中文因果链（<= 170 字）。"""
    ul_c, dl_c = _tally(ul_events), _tally(dl_events)
    ul_hf, dl_hf = len(ul_hf_events), len(dl_hf_events)
    pdrop = detect_same_rb_power_drop(ul_events)
    dl_dtx_p = _find_dl_dtx_phase(dl_events)
    dl_nack_p = _find_dl_nack_phase(dl_events, ul_events, dl_dtx_p["start_ts"] if dl_dtx_p else None)
    large_rb = _find_large_rb_ul_crc(ul_events, pdrop["after_ts"] if pdrop else None)
    dl_dtx_pct = (dl_dtx_p["dtx_pct"] if dl_dtx_p is not None
                  else (round(100.0 * dl_c[2] / len(dl_events), 2) if dl_events else None))
    late_cut = release_epoch - 1.5
    active_drop = pdrop is not None and not pdrop["recovered_after"]
    active_dtx = dl_dtx_p is not None and (release_epoch - dl_dtx_p["end_ts"]) <= 2.0
    late_ul_err = any(e[0] >= late_cut and e[3] == 0 for e in ul_events)
    late_hf = any(e[0] >= late_cut for e in ul_hf_events) or any(e[0] >= late_cut for e in dl_hf_events)
    late_drop = active_drop and pdrop is not None and (release_epoch - pdrop["after_ts"]) <= 1.5
    late_active = active_dtx or late_ul_err or late_hf or late_drop
    severe = (not recovered) and late_active and (active_drop or active_dtx)
    historical_drop_no_late = (not recovered) and active_drop and not late_active
    if severe:
        late_state = "sustained_abnormal"
    elif recovered:
        late_state = "recovered"
    elif historical_drop_no_late:
        late_state = "insufficient_late_samples" if recent_samples > 0 else "no_late_samples"
    else:
        late_state = "normal" if recent_samples > 0 else "no_late_samples"

    causal_summary = ""
    if not recovered and (active_drop or active_dtx or (dl_nack_p and (ul_hf or dl_hf))):
        stages: list[tuple[float, str, int]] = []
        if dl_nack_p:
            before_drop = pdrop is not None and dl_nack_p["start_ts"] < pdrop["after_ts"]
            verb = ("下行先连续 NACK" if (before_drop and dl_nack_p["continuous"])
                    else ("下行连续 NACK" if dl_nack_p["continuous"] else "下行密集 NACK"))
            note = "（上行仍正常）" if dl_nack_p["ul_normal_during"] else ""
            stages.append((dl_nack_p["start_ts"], f"{dl_nack_p['start_local']} {verb} {dl_nack_p['nack_count']} 次{note}", 1))
        if active_drop and pdrop is not None:
            d = pdrop
            dn = "且无上行 DTX" if d["post_drop_ul_dtx"] == 0 else f"且上行 DTX {d['post_drop_ul_dtx']} 次"
            stages.append((d["after_ts"],
                           f"{d['after_local']} 同 {d['rb_num']}RB 上行突降（SINR {_fn(d['sinr_before'])}→"
                           f"{_fn(d['sinr_after'])}dB, RSRP {_fn(d['rsrp_before'])}→"
                           f"{_fn(d['rsrp_after'])}dBm）后 CRC 错 {d['post_drop_ul_crc_err']} 次{dn}", 2))
        if dl_dtx_p:
            stages.append((dl_dtx_p["start_ts"], f"{dl_dtx_p['start_local']} 下行转大量 DTX 占 {dl_dtx_p['dtx_pct']:.2f}%", 3))
        stages.sort(key=lambda x: (x[0], x[2]))
        core = [t for _, t, _ in stages]
        tail = f"，UL/DL HARQ 终败 {ul_hf}/{dl_hf} 次" if (ul_hf or dl_hf) else ""
        if large_rb:
            lrb = f"{large_rb['start_local']} 大 {large_rb['max_rb']}RB 上行 CRC 错 {large_rb['count']} 次"
            if len(" → ".join([lrb, *core]) + tail) <= 170:
                stages.append((large_rb["start_ts"], lrb, 0))
                stages.sort(key=lambda x: (x[0], x[2]))
                core = [t for _, t, _ in stages]
        if core:
            causal_summary = " → ".join(core) + tail
            if len(causal_summary) > 170:
                causal_summary = "→".join(core) + tail
            if len(causal_summary) > 170:
                causal_summary = causal_summary[:169] + "…"

    return dict(
        ul_crc_err_count=ul_c[0], ul_crc_ok_count=ul_c[1], ul_dtx_count=ul_c[2],
        ul_init_tx_count=ul_c[3], ul_retx_count=ul_c[4], ul_harq_fail_count=ul_hf,
        dl_nack_count=dl_c[0], dl_ack_count=dl_c[1], dl_dtx_count=dl_c[2], dl_dtx_pct=dl_dtx_pct,
        dl_init_tx_count=dl_c[3], dl_retx_count=dl_c[4], dl_harq_fail_count=dl_hf,
        dl_sched_fail_count=aux_counts.get("dl_sched_fail_count", 0),
        sr_count=aux_counts.get("sr_count", 0), bsr_count=aux_counts.get("bsr_count", 0),
        dl_bo_count=aux_counts.get("dl_bo_count", 0), dl_ta_count=aux_counts.get("dl_ta_count", 0),
        same_rb_power_drop=pdrop, dl_nack_phase=dl_nack_p, dl_dtx_phase=dl_dtx_p,
        large_rb_ul_crc=large_rb, severe_timeline=severe,
        historical_drop_no_late=historical_drop_no_late,
        late_evidence_state=late_state, causal_summary=causal_summary,
    )


class DuTimelineTracker:
    """单遍高速 DU 上下行事件跟踪器（20 秒滑动窗 + 兜底释放快照）。"""

    def __init__(self, window_s: float = 20.0):
        self.window_s = float(window_s)
        self.ul_q, self.dl_q = defaultdict(deque), defaultdict(deque)
        self.ul_hf_q, self.dl_hf_q = defaultdict(deque), defaultdict(deque)
        self.aux_q = defaultdict(lambda: {k: deque() for k in _AUX_KEYS})
        self.rls_candidates: list[dict] = []
        self._last_rls_ts: dict[int, float] = {}
        self._last_rls_dt: dict[int, datetime] = {}
        self._last_stamp, self._last_ts = "", 0.0
        self.g = {k: 0 for k in _GLOBAL_KEYS}

    def _ts(self, stamp: str) -> float:
        if stamp != self._last_stamp:
            self._last_stamp, self._last_ts = stamp, fast_ts_epoch(stamp)
        return self._last_ts

    def _push(self, dq: deque, item: tuple, ts: float) -> None:
        c = ts - self.window_s
        while dq and dq[0][0] < c:
            dq.popleft()
        dq.append(item)

    def _push_aux(self, rnti: int, key: str, stamp: str) -> None:
        ts = self._last_ts if stamp == self._last_stamp else self._ts(stamp)
        dq = self.aux_q[rnti][key]
        c = ts - self.window_s
        while dq and dq[0] < c:
            dq.popleft()
        dq.append(ts)

    def _bump(self, key: str, stamp: str, line: str, pos: int, tokens: tuple[str, ...]) -> None:
        self.g[key] += 1
        if (rnti := _first_ue(line, pos, *tokens)) is not None:
            self._push_aux(rnti, key, stamp)

    def _push_hf(self, qmap: dict[int, deque], g_key: str, stamp: str, line: str, pos: int) -> None:
        if (rnti := _first_ue(line, pos, "ue[", "rnti[", "ueId[")) is not None:
            ts = self._last_ts if stamp == self._last_stamp else self._ts(stamp)
            self._push(qmap[rnti], (ts, _int_b(line, "maxHqTx[", pos) or 0), ts)
            self.g[g_key] += 1

    def feed_line(self, stamp: str, line: str) -> int:
        """高频单遍采集：返回 >0 为 rlsList 候选 crnti；-1 表示纯 DBG 行已处理可跳过；0 表示继续主流程。"""
        if "rgSCH" not in line:
            return 0
        g, find = self.g, line.find
        if (pos := find("rgSCHSlctrDlDedBoUpd")) >= 0:
            g["dl_bo_count"] += 1
            if (i := find("ue:", pos)) >= 0:
                i += 3
                j = find(" ", i)
                raw = line[i:j] if j > i else line[i:]
                if raw.isdigit():
                    self._push_aux(int(raw), "dl_bo_count", stamp)
            elif (rnti := _int_b(line, "ue[", pos)) is not None:
                self._push_aux(rnti, "dl_bo_count", stamp)
            return -1 if "[DBG]" in line else 0
        if (pos := find("rgSCHDhmPrcFdbkForTb")) >= 0:
            rnti = _int_b(line, "rnti[", pos)
            ack = _int_b(line, "Ack/Nack[", pos)
            if rnti is not None and ack in (0, 1, 2):
                tx, rb = _int_b(line, "txCntr[", pos) or 0, _int_b(line, "rbNum[", pos)
                imcs = _int_b(line, "imcs[", pos)
                if imcs is None:
                    imcs = _int_b(line, "iMcs[", pos)
                ts = self._last_ts if stamp == self._last_stamp else self._ts(stamp)
                self._push(self.dl_q[rnti], (ts, -1 if rb is None else rb, -1 if imcs is None else imcs, ack, tx), ts)
                g[_DL_ACK[ack]] += 1
                if tx == 1:
                    g["dl_init_tx_count"] += 1
                elif tx >= 2:
                    g["dl_retx_count"] += 1
            return -1 if "[DBG]" in line else 0
        if (pos := find("rgSCHLvl1TomCrcInd")) >= 0:
            rnti, ack = _int_b(line, "rnti[", pos), _int_b(line, "ucAckNack[", pos)
            if rnti is not None and ack in (0, 1, 2):
                tx, rb = _int_b(line, "txCntr[", pos) or 0, _int_b(line, "rbNum[", pos)
                imcs = _int_b(line, "iMcs[", pos)
                if imcs is None:
                    imcs = _int_b(line, "imcs[", pos)
                ts = self._last_ts if stamp == self._last_stamp else self._ts(stamp)
                self._push(self.ul_q[rnti], (ts, -1 if rb is None else rb, -1 if imcs is None else imcs,
                                             ack, tx, _num_b(line, "sinr[", pos), _num_b(line, "rsrp[", pos)), ts)
                g[_UL_ACK[ack]] += 1
                if tx == 1:
                    g["ul_init_tx_count"] += 1
                elif tx >= 2:
                    g["ul_retx_count"] += 1
            return 0
        if (pos := find("rgSCHSlctrUpdBsr")) >= 0:
            self._bump("bsr_count", stamp, line, pos, ("UE[", "ue[", "rnti["))
        elif (pos := find("rgSCHSlctrDlSelectUEs")) >= 0:
            if "dl new fail" in line or "dl rex fail" in line:
                self._bump("dl_sched_fail_count", stamp, line, pos, ("ue[", "rnti[", "ueId["))
        elif (pos := find("rgSCHSlctrSrInd")) >= 0:
            self._bump("sr_count", stamp, line, pos, ("ueId[", "ue[", "rnti["))
            return -1 if "[DBG]" in line else 0
        elif (pos := find("rgSCHUhmProcHqNack")) >= 0:
            self._push_hf(self.ul_hf_q, "ul_harq_fail_count", stamp, line, pos)
        elif (pos := find("rgSCHDhmHqTbTrnsFail")) >= 0:
            self._push_hf(self.dl_hf_q, "dl_harq_fail_count", stamp, line, pos)
        elif (pos := find("rgSCHDhmSchdTa")) >= 0:
            self._bump("dl_ta_count", stamp, line, pos, ("ueId[", "ue[", "rnti["))
            return -1 if "[DBG]" in line else 0
        elif (pos := find("rgSCHLvl1CmnAddUeToRlsList")) >= 0:
            return _first_ue(line, pos, "crnti[", "rnti[", "ue[") or 0
        return 0

    def reset_ue(self, rnti: int) -> None:
        """命令释放消费完成后清空该 RNTI 的全部时间线队列，隔离跨代空口证据。"""
        self.ul_q.pop(rnti, None)
        self.dl_q.pop(rnti, None)
        self.ul_hf_q.pop(rnti, None)
        self.dl_hf_q.pop(rnti, None)
        self.aux_q.pop(rnti, None)

    def _slice(self, dq: deque, c: float, end_ts: float, after_ts: float | None = None) -> list[tuple]:
        if after_ts is None:
            return [e for e in dq if c <= e[0] <= end_ts]
        return [e for e in dq if c <= e[0] <= end_ts and e[0] > after_ts]

    def _slice_aux(self, rnti: int, c: float, end_ts: float, after_ts: float | None = None) -> dict[str, int]:
        buckets = self.aux_q.get(rnti)
        if not buckets:
            return {k: 0 for k in _AUX_KEYS}
        if after_ts is None:
            return {k: sum(1 for t in dq if c <= t <= end_ts) for k, dq in buckets.items()}
        return {k: sum(1 for t in dq if c <= t <= end_ts and t > after_ts) for k, dq in buckets.items()}

    def _window_pack(self, rnti: int, c: float, end_ts: float, after_ts: float | None = None) -> tuple:
        return (self._slice(self.ul_q.get(rnti, ()), c, end_ts, after_ts),
                self._slice(self.dl_q.get(rnti, ()), c, end_ts, after_ts),
                self._slice(self.ul_hf_q.get(rnti, ()), c, end_ts, after_ts),
                self._slice(self.dl_hf_q.get(rnti, ()), c, end_ts, after_ts),
                self._slice_aux(rnti, c, end_ts, after_ts))

    def summarize_for_release(
        self, rnti: int, release_epoch: float, recovered: bool = False, recent_samples: int = 0,
    ) -> dict:
        ul, dl, ul_hf, dl_hf, aux = self._window_pack(rnti, release_epoch - self.window_s, release_epoch)
        return summarize_ue_timeline(
            rnti, release_epoch, ul, dl, ul_hf, dl_hf, aux,
            recovered=recovered, recent_samples=recent_samples,
        )

    def snapshot_rls_candidate(self, rnti: int, file_name: str, line_no: int, stamp: str, raw_samples, before_td) -> None:
        t = parse_timestamp(stamp)
        rel_ts = t.timestamp()
        prev_ts, prev_dt = self._last_rls_ts.get(rnti), self._last_rls_dt.get(rnti)
        ul, dl, ul_hf, dl_hf, aux = self._window_pack(rnti, rel_ts - self.window_s, rel_ts, prev_ts)
        samples = [(ts, v) for ts, v in raw_samples
                   if t - before_td <= ts < t and (prev_dt is None or ts > prev_dt)]
        self.rls_candidates.append(dict(
            rnti=rnti, file=file_name, line=line_no, stamp=stamp, release_epoch=rel_ts,
            samples=samples, ul_events=ul, dl_events=dl, ul_hf_events=ul_hf, dl_hf_events=dl_hf, aux_counts=aux))
        self._last_rls_ts[rnti] = rel_ts
        self._last_rls_dt[rnti] = t

    def summarize_candidate(self, cand: dict, recovered: bool = False, recent_samples: int = 0) -> dict:
        return summarize_ue_timeline(
            cand["rnti"], cand["release_epoch"], cand["ul_events"], cand["dl_events"],
            cand["ul_hf_events"], cand["dl_hf_events"], cand["aux_counts"],
            recovered=recovered, recent_samples=recent_samples,
        )

    def global_breakdown(self) -> dict[str, int]:
        return dict(self.g)
