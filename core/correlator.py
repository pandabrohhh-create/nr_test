"""按模块编号，按时间隔离，按 UE 和事件时刻关联。"""
import re
from collections import Counter
from dataclasses import replace
from datetime import datetime, timezone

from .schemas import EvidencePack, ModuleResult, Severity, SourceType
from .time_align import cluster_modules_by_time, parse_timestamp, to_local_str, to_utc_iso

ISOLATION = "【独立时段专项分析，严禁与联合组建立因果关联】"
RANK = {level: i for i, level in enumerate(Severity)}
ALERT = (Severity.WARN, Severity.CRITICAL)


def _ue(e):
    for key in ("cu_ue_id", "ue_id"):
        value = e.refs.get(key, e.metrics.get(key))
        if value is not None:
            return str(value)
    return None


def _in_window(ts, t) -> bool:
    if not ts:
        return False
    try:
        return abs((parse_timestamp(ts) - t).total_seconds()) <= 2
    except ValueError:
        return False


def _lookup_module_reasons(du_ue, t, direct_items, group_modules, mod_of_eid):
    """同命名空间反查全量 releases/close_events，仅按同模块已桥接的 (mod_idx, attempt_id) 采纳 NGAP 原因。"""
    scoped = bool(group_modules)
    matched_attempts = set()
    for e in direct_items:
        if e.source == SourceType.SIGNALING and (aid := e.metrics.get("attempt_id")):
            mod_idx = mod_of_eid.get(e.evidence_id) if scoped else None
            if not scoped or mod_idx is not None:
                matched_attempts.add((mod_idx, aid))
    has_direct_full = False
    direct_reasons, ngap_candidates = [], []
    for idx, mod in enumerate(group_modules):
        if mod.source == SourceType.CU_DEBUG:
            for rec in mod.summary_metrics.get("close_events", ()):
                uid = rec.get("ue_id")
                if uid is None or str(uid) != du_ue or not _in_window(rec.get("timestamp_utc"), t):
                    continue
                has_direct_full = True
                if rec.get("close_reason"):
                    direct_reasons.append(str(rec["close_reason"]))
        elif mod.source == SourceType.SIGNALING:
            for rec in mod.summary_metrics.get("releases", ()):
                if not _in_window(rec.get("timestamp_utc"), t):
                    continue
                cu_id = rec.get("cu_ue_id")
                if cu_id is not None:
                    if str(cu_id) == du_ue:
                        has_direct_full = True
                        if aid := rec.get("attempt_id"):
                            matched_attempts.add((idx, aid))
                        if rec.get("cause"):
                            direct_reasons.append(str(rec["cause"]))
                else:
                    ngap_candidates.append((idx, rec.get("attempt_id"), rec.get("cause")))
    ngap_reasons = [
        str(cause) for idx, aid, cause in ngap_candidates
        if aid and (idx, aid) in matched_attempts and cause
    ]
    return has_direct_full, matched_attempts, direct_reasons + ngap_reasons


def _align(items, group_modules=()):
    rel_items = [e for e in items if e.category in ("ue_release", "ue_close")
                 and e.timestamp_utc and e.scope != "cohort_summary"]
    scoped = bool(group_modules)
    mod_of_eid = {e.evidence_id: idx for idx, m in enumerate(group_modules) for e in m.evidences if e.evidence_id}
    for du in rel_items:
        if du.source != SourceType.DU_DEBUG or du.refs.get("rnti") is None:
            continue
        du_ue = _ue(du)
        if du_ue is None:
            continue
        t = parse_timestamp(du.timestamp_utc)
        direct_items = [
            e for e in rel_items
            if _in_window(e.timestamp_utc, t) and (
                (e.source == SourceType.CU_DEBUG
                 and (uid := e.refs.get("ue_id", e.metrics.get("ue_id"))) is not None and str(uid) == du_ue)
                or (e.source == SourceType.SIGNALING
                    and (cid := e.refs.get("cu_ue_id", e.metrics.get("cu_ue_id"))) is not None and str(cid) == du_ue)
            )
        ]
        has_direct_full, matched_attempts, extra_reasons = _lookup_module_reasons(
            du_ue, t, direct_items, group_modules, mod_of_eid)
        ngap_items = [
            e for e in rel_items
            if e.source == SourceType.SIGNALING and e.category == "ue_release"
            and e.refs.get("cu_ue_id", e.metrics.get("cu_ue_id")) is None
            and _in_window(e.timestamp_utc, t)
            and (aid := e.metrics.get("attempt_id"))
            and (not scoped or e.evidence_id in mod_of_eid)
            and ((mod_of_eid.get(e.evidence_id) if scoped else None), aid) in matched_attempts
        ]
        near = direct_items + ngap_items
        if not near and not has_direct_full:
            continue
        refs = [du] + near
        has_concrete = any(e.metrics.get("close_reason") or e.metrics.get("cause") for e in near)
        reason_parts = [str(e.metrics.get("close_reason") or e.metrics.get("cause") or e.summary) for e in near]
        if not near or not has_concrete:
            reason_parts.extend(extra_reasons)
        reason = " ".join(reason_parts).lower()
        noise = du.metrics.get("guard_noise_count", 0)
        recovered = du.metrics.get("recovered")
        verified = du.severity == Severity.NORMAL or recovered
        if du.metrics.get("sustained"):
            verdict = "释放前无线链路持续恶化，优先排查基站调度和空口失步"
        elif verified and ("deregister" in reason or "user-inactivity" in reason):
            du.metrics["expected_release"] = True
            if "deregister" in reason:
                verdict = "主动发起注销（常见于开启飞行模式或关机），基站按预期正常释放"
            else:
                verdict = "因一段时间无业务交互（user-inactivity），基站按预期正常释放"
            if recovered:
                n = du.metrics["outside_failures"]
                early = f"{n} 次短时上行重传失败" if n else "短时无线波动"
                verdict += f"；接入初期曾有 {early}，释放前链路已恢复正常"
            if noise:
                verdict += f"；释放收尾阶段的 {noise} 条空口报错可以忽略"
            verdict += "，非空口掉线。"
        else:
            verdict = "释放时刻与终端标识吻合，现有数据不足以确定是否异常掉线。"
        ids = "".join(f"[{e.evidence_id}]" for e in refs)
        yield f"{ids} UE {_ue(du)}（RNTI {du.refs['rnti']}）{verdict}"


def _cohort_summary(group, items, group_modules):
    """大并发/折叠场景群体全量汇总（含明文 IMSI 去重计数、异常释放原因与失败阶段分布，严禁输出完整 IMSI）。"""
    has_folded = any(e.scope == "cohort_summary" and e.category == "ue_release" for e in items)
    if not group.is_joint and not has_folded:
        return None
    du_mods = [m for m in group_modules if m.source == SourceType.DU_DEBUG]
    sig_mods = [m for m in group_modules if m.source == SourceType.SIGNALING]
    du_rels = [r for m in du_mods for r in m.summary_metrics.get("releases", ())]
    sig_att = sum(int(m.summary_metrics.get("total_attempts", 0) or 0) for m in sig_mods)
    if len(du_rels) <= 5 and sig_att <= 5:
        return None

    parts, eids = [], []
    imsi_succ_uniq = sum(int((m.summary_metrics.get("imsi_stats") or {}).get("success_unique", 0) or 0) for m in sig_mods)
    crnti_to_imsis: dict[str, set[str]] = {}
    spans_by_crnti: dict[str, list[tuple[str | None, float, str]]] = {}
    has_any_spans = False
    for m in sig_mods:
        for cr, ims in (m.summary_metrics.get("attempt_identity_by_crnti") or {}).items():
            crnti_to_imsis.setdefault(str(cr), set()).update(ims)
        for cr, cu_v, st, im in (m.summary_metrics.get("attempt_identity_spans") or ()):
            has_any_spans = True
            spans_by_crnti.setdefault(str(cr), []).append((cu_v, float(st), im))

    if sig_mods:
        untrusted = [m for m in sig_mods if m.summary_metrics.get("concurrent_packing_detected")
                     or m.summary_metrics.get("reliability_status") == "untrusted"]
        trusted = [m for m in sig_mods if m not in untrusted]
        all_causes, fail_sub = Counter(), Counter()
        for m in sig_mods:
            all_causes.update({k: int(v or 0) for k, v in (m.summary_metrics.get("release_causes") or {}).items()})
        normal_causes = {"unknown", "Nas=deregister", "RadioNetwork=user-inactivity", "RadioNetwork=normal-release"}
        abn_causes = [(k, v) for k, v in all_causes.most_common() if k not in normal_causes and v > 0][:3]
        seg = ""
        if untrusted and not trusted:
            mc = lambda k: sum(int(m.summary_metrics.get(k, 0) or 0) for m in untrusted)
            seg = (f"信令明文 RRC Setup {mc('rrc_setup_req')}、Reg Accept {mc('reg_accept')}、"
                   f"PDU Accept {mc('pdu_accept')}、Deregister 请求 {mc('deregister_req')}、"
                   f"显式拒绝 {mc('explicit_reject_count')}（并发打包导致帧级失败数失真，已忽略）")
        else:
            t_att = sum(int(m.summary_metrics.get("total_attempts", 0) or 0) for m in trusted)
            t_succ = sum(int(m.summary_metrics.get("success_count", 0) or 0) for m in trusted)
            t_pdu = sum(int(m.summary_metrics.get("pdu_established", 0) or 0) for m in trusted)
            t_fail = imsi_fail_cnt = imsi_fail_uniq = audit_cnt = 0
            for m in trusted:
                sm = m.summary_metrics
                partial = sm.get("reliability_status") == "partial_degraded"
                ims = sm.get("imsi_stats") or {}
                t_fail += int(sm.get("reliable_failure_total", sm.get("failure_total", 0)) if partial else (sm.get("failure_total", 0) or 0))
                fsrc = (sm.get("reliable_failure_subtypes") if partial and "reliable_failure_subtypes" in sm
                        else sm.get("failure_subtypes")) or {}
                fail_sub.update({k: int(v or 0) for k, v in fsrc.items()})
                imsi_fail_cnt += int(ims.get("reliable_failed_retry_with_imsi", ims.get("failed_retry_with_imsi", 0)) if partial else (ims.get("failed_retry_with_imsi", 0) or 0))
                imsi_fail_uniq += int(ims.get("reliable_failed_retry_unique_imsi", ims.get("failed_retry_unique_imsi", 0)) if partial else (ims.get("failed_retry_unique_imsi", 0) or 0))
                if partial:
                    audit_cnt += len(sm.get("access_failure_audit") or ())
            seg = (f"信令共 {t_att} 次接入（成功 {t_succ}" + (f"，失败 {t_fail}" if t_fail else "")
                   + f"，PDU 建立 {t_pdu}）") if t_att else ""
            if imsi_succ_uniq > 0:
                seg += f"{'，' if seg else ''}依据明文 IMSI 识别至少 {imsi_succ_uniq} 个成功建链唯一终端"
            if audit_cnt:
                seg += f"（另有 {audit_cnt} 次受局部降级影响已转入审计）"
            if untrusted:
                seg += "；另含并发打包失真信令模块，其帧级失败数已忽略"
        if all_causes["Nas=deregister"]:
            seg += f"{'、' if seg else '信令共 '}{all_causes['Nas=deregister']} 次主动注销（Nas=deregister）"
        if all_causes["RadioNetwork=user-inactivity"]:
            seg += f"{'、' if seg else '信令共 '}{all_causes['RadioNetwork=user-inactivity']} 次无业务释放（user-inactivity）"
        if abn_causes:
            seg += ("；" if seg else "") + "异常释放原因：" + "、".join(f"{k} {v} 次" for k, v in abn_causes)
        if not (untrusted and not trusted) and t_fail > 0 and fail_sub:
            top_sub = "、".join(f"{k} {v} 次" for k, v in fail_sub.most_common(3))
            retry_note = f"（其中 {imsi_fail_cnt} 次重连经 5G-S-TMSI-Part1 关联到 {imsi_fail_uniq} 个已知终端）" if imsi_fail_cnt else ""
            seg += ("；" if seg else "") + f"主要失败阶段：{top_sub}{retry_note}"
        if seg:
            parts.append(seg)
            sig_ev = (next((e for e in items if e.source == SourceType.SIGNALING and e.category == "access_summary"), None)
                      or next((e for e in items if e.source == SourceType.SIGNALING and e.scope == "cohort_summary"), None))
            if sig_ev:
                eids.append(sig_ev.evidence_id)
    if du_rels:
        rntis = len({r["rnti"] for r in du_rels if r.get("rnti") is not None})
        ok_cnt = sum(1 for r in du_rels if r.get("severity") == Severity.NORMAL or (r.get("air") or {}).get("recovered"))
        hist_only = lambda r: bool((r.get("air") or {}).get("historical_drop_no_late") and not (r.get("air") or {}).get("sustained") and r.get("severity") != Severity.CRITICAL)
        hist_cnt = sum(1 for r in du_rels if hist_only(r))
        abn_rels = [r for r in du_rels if not hist_only(r) and ((r.get("air") or {}).get("sustained") or r.get("severity") in ALERT)]
        hist_txt = f"、{hist_cnt} 次仅历史突降待核实" if hist_cnt else ""
        du_seg = f"DU 日志时段覆盖 {len(du_rels)} 次释放（{rntis} 个 RNTI），其中 {ok_cnt} 次释放前空口正常、{len(abn_rels)} 次空口异常{hist_txt}"
        if abn_rels and (spans_by_crnti or crnti_to_imsis):
            abn_imsis, unmapped = set(), set()
            for r in abn_rels:
                if (rv := r.get("rnti")) is None:
                    continue
                rk, resolved = str(rv), None
                cu_k = str(r["cu_ue_id"]) if r.get("cu_ue_id") is not None else None
                rel_ts = parse_timestamp(r["timestamp_utc"]).timestamp() if r.get("timestamp_utc") else None
                if rk in spans_by_crnti:
                    cands = [sp for sp in spans_by_crnti[rk]
                             if (rel_ts is None or sp[1] <= 0 or sp[1] <= rel_ts + 2.0)
                             and not (cu_k is not None and sp[0] is not None and sp[0] != cu_k)]
                    cu_hits = [sp for sp in cands if cu_k is not None and sp[0] == cu_k]
                    pool = cu_hits or cands
                    if pool:
                        uniq_ims = {sp[2] for sp in pool}
                        resolved = next(iter(uniq_ims)) if len(uniq_ims) == 1 else (max(cu_hits, key=lambda s: s[1])[2] if cu_hits else None)
                elif not has_any_spans and cu_k is None and rel_ts is None:
                    ims = crnti_to_imsis.get(rk)
                    if ims and len(ims) == 1:
                        resolved = next(iter(ims))
                (abn_imsis.add(resolved) if resolved else unmapped.add(rv))
            if abn_imsis:
                rest = f"，其余 {imsi_succ_uniq - len(abn_imsis)} 个未发生异常释放" if not unmapped and imsi_succ_uniq > len(abn_imsis) else ""
                unm = f"，另有 {len(unmapped)} 个未映射 RNTI" if unmapped else ""
                du_seg += f"（按 IMSI 去重对应 {len(abn_imsis)} 个唯一终端异常释放{rest}{unm}）"
            elif unmapped:
                du_seg += f"（{len(unmapped)} 个异常释放 RNTI 未映射到明文 IMSI）"
        parts.append(du_seg)
        du_ev = (next((e for e in items if e.source == SourceType.DU_DEBUG and e.scope == "cohort_summary" and e.category == "ue_release"), None)
                 or next((e for e in items if e.source == SourceType.DU_DEBUG and e.category == "ue_release"), None))
        if du_ev:
            eids.append(du_ev.evidence_id)
    if not parts or not eids:
        return None
    ids = "".join(f"[{eid}]" for eid in dict.fromkeys(eids))
    return f"{ids} 群体汇总：{'；'.join(parts)}（明细仅展示前 5 条代表样本，非仅 5 个终端）。"


def _rules(group, items, group_modules=()):
    if cohort := _cohort_summary(group, items, group_modules):
        yield cohort
    if group.is_joint:
        yield from _align(items, group_modules)
    for e in items:
        if e.severity not in ALERT:
            continue
        if e.category == "scheduler_timeout" or "RgSchLvl1InfStartInd handl timeout" in e.summary:
            fact = "高危 MAC/DU 调度异常"
        elif e.source == SourceType.CU_STATS:
            keys = e.metrics.get("increases", {})
            fact = ("PDCP 丢包计数上升，核查 CU 业务面拥塞或承载切换"
                    if any(k.startswith(("DROP-", "LOST-")) for k in keys) else "CU 统计计数异常")
        elif e.source == SourceType.PHY_FREQOFFSET:
            m = e.metrics
            if "critical_pct" in m:
                peak = max(abs(m["min"]), abs(m["max"]))
                limit = "critical" if m["critical_count"] else "warn"
                fact = (f"{m['tdd_pattern']} 上行频偏存在超标点（绝对值最高 {peak:g} Hz，"
                        f"超 {m[limit+'_hz']:g} Hz 占 {m[limit+'_pct']:.2f}%），建议结合业务时段排查。"
                        "尚无证据表明频偏直接引发释放。")
            else:
                fact = "上行频偏超标，建议结合业务时段排查"
        elif e.source == SourceType.PING:
            fact = "Ping 丢包或 P95 超标，核查传输路径"
        elif e.category == "air_interface_drop":
            fact = "存在无线异常记录，需核实是否持续至释放前"
        elif e.category == "access_summary" and e.metrics.get("explicit_reject_count"):
            fact = "存在显式拒绝或失败，核查信令原因码"
        else:
            continue
        yield f"[{e.evidence_id}] {fact}"


def _fact(e):
    m = e.metrics
    if e.category == "phy_freqoffset" and "critical_pct" in m:
        return (f"{m['tdd_pattern']} {m['stream_type']} #{m['stream']} 频偏 {m['min']:g}~{m['max']:g} Hz，"
                f"|频偏|>{m['warn_hz']:g} Hz 占 {m['warn_pct']:.4g}%，"
                f">{m['critical_hz']:g} Hz {m['critical_count']} 点")
    if e.category == "ue_release" and "min_sinr_db" in m:
        if m.get("recovered"):
            return (f"RNTI {e.refs['rnti']} 早期短时抖动，重传失败 {m['outside_failures']} 次，"
                    f"最后 1.5 秒已恢复，上行误块率 {m['recent_ul_bler_pct']:.2f}%，最低 SINR {m['recent_min_sinr_db']:g} dB")
        parts = [f"RNTI {e.refs['rnti']} 释放前"]
        if cs := m.get("causal_summary"):
            parts.append(f"因果：{cs}；")
        for key, label, unit in (("ul_bler_pct", "UL BLER", "%"), ("dl_bler_pct", "DL BLER峰值", "%"),
                                 ("min_sinr_db", "最低SINR", "dB")):
            if m.get(key) is not None:
                parts.append(f"{label} {round(m[key], 2):g}{unit}")
        if m.get("outside_failures"):
            parts.append(f"重传或链路失败{m['outside_failures']}次")
        if m.get("guard_noise_count"):
            parts.append(f"释放收尾忽略{m['guard_noise_count']}条")
        if m.get("recent_dtx_run"):
            parts.append(f"临近释放连续下行未反馈 {m['recent_dtx_run']} 次")
        return " ".join(parts)
    if e.category == "log_error_group" and "event_tag" in m:
        return f"{m['event_tag']} {m['count']}次"
    if e.category == "sdap_inactivity" and "end_utc" in m:
        return f"SDAP 不活跃指示共 {e.event_count} 次，截至 {to_local_str(m['end_utc'])[:19]}"
    return e.summary


LOG_NAMES = {"SIGNALING": "信令 PCAP", "DU_DEBUG": "DU 调测日志", "CU_DEBUG": "CU 调测日志",
             "CU_STATS": "CU 统计日志", "PHY_FREQOFFSET": "PHY 频偏日志", "PING": "Ping/灌包侧日志"}


def infer_scenario_and_followups(pack_groups, by_id, modules) -> tuple[str, list[dict]]:
    """只在主时段判断缺口，历史专项不能抵消本次补证需求。"""
    if not pack_groups:
        return "general", []
    access_tags = {"ue_release", "access_failure", "air_interface_drop", "ue_close"}
    valid = {m.source.value for m in modules if m.status == "ok"}
    packed = {e.evidence_id for m in modules if m.summary_metrics.get("concurrent_packing_detected")
              for e in m.evidences if e.category == "access_failure"}
    rejects = {e.evidence_id for m in modules if m.summary_metrics.get("explicit_reject_count", 0) > 0
               for e in m.evidences if e.category == "access_summary"}

    def is_access(e):
        return e.category in access_tags or e.evidence_id in rejects or e.metrics.get("explicit_reject_count", 0) > 0

    def focus(group):
        events = [by_id[i] for i in group.evidence_ids if i not in packed]
        relevant = any(is_access(e) or e.category == "scheduling_traffic" for e in events)
        return relevant, group.is_joint, any(e.severity in ALERT for e in events), group.time_range_local

    group = max(pack_groups, key=focus)
    present = set(group.sources) & valid
    items = [by_id[i] for i in group.evidence_ids if i not in packed]
    access = [e for e in items if is_access(e)]
    air = [e for e in access if e.source == SourceType.DU_DEBUG and
           (e.category == "air_interface_drop" or (e.category == "ue_release" and e.severity in ALERT))]
    unexpected = [e for e in access if e.source == SourceType.SIGNALING and
                  (e.severity in ALERT or e.category == "access_failure" or e.evidence_id in rejects
                   or e.metrics.get("explicit_reject_count"))]
    traffic = [e for e in items if e.category == "scheduling_traffic" and e.source == SourceType.DU_DEBUG]
    suggestions = []

    def need(target, priority, reason, triggers):
        if target not in present:
            suggestions.append(dict(target_source=target, priority=priority, reason=reason,
                                    trigger_evidence_ids=[e.evidence_id for e in triggers[:3]]))

    if traffic and not air and not unexpected and not any(e.severity == Severity.CRITICAL or e.metrics.get("expected_release") for e in access):
        need("CU_STATS", "HIGH", "核对同时段 EGTPU 吞吐和 PDCP/NGP 缓存，区分终端灌包不足与基站侧瓶颈。", traffic)
        need("PING", "OPTIONAL", "辅助核验同时段回传质量与终端灌包状态。", traffic)
        return "scheduling_traffic", suggestions

    if access:
        need("DU_DEBUG", "HIGH", "核查释放前 5 秒的 SINR、BLER ，区分释放前异常与释放后报错。", access)
        if "DU_DEBUG" in present:
            need("SIGNALING", "HIGH", "核对 NAS/NGAP 释放原因码，区分正常注销与异常掉线。", air or access)
        if air:
            date = to_local_str(air[0].timestamp_utc)[:10] if air[0].timestamp_utc else "本次"
            note = "已有 PHY 与本次不同时段。" if "PHY_FREQOFFSET" in valid else ""
            need("PHY_FREQOFFSET", "HIGH", f"缺少 {date} 同时段 PHY 频偏日志，排查上行频偏跟踪失锁。{note}", air)
        normal = [e for e in access if e.source == SourceType.DU_DEBUG and e.category == "ue_release"
                  and e.severity == Severity.NORMAL]
        transactions = [e for e in items if e.source == SourceType.DU_DEBUG and e.category == "log_error_group"
                        and "TRANSACTION" in e.metrics.get("event_tag", "") and e.event_count >= 20]
        cu = unexpected + transactions + normal
        if cu:
            need("CU_DEBUG", "MEDIUM", "对照 CU 侧关闭事件与事务日志，核实释放原因。", cu)
            need("CU_STATS", "MEDIUM", "核查同时段 PDCP 丢包和缓存溢出，确认业务面是否受影响。", cu)
        return "access_drop", suggestions

    if len(present) == 1:
        alerts = [e for e in items if e.severity in ALERT]
        if alerts and "PHY_FREQOFFSET" in present:
            need("DU_DEBUG", "HIGH", "对照同时段 UL BLER，确认频偏超标是否伴随无线恶化。", alerts)
        if alerts and "PING" in present:
            need("CU_STATS", "HIGH", "核查同时段吞吐与缓存丢包，排查回传问题。", alerts)
            need("DU_DEBUG", "HIGH", "核查同时段 SINR 与 BLER，区分空口与回传异常。", alerts)
        return "standalone_check", suggestions
    return "general", suggestions


def _digest(groups, by_id, audit, suggestions):
    lines, candidates = {}, []
    aliases = {"DU_DEBUG": "DU", "CU_DEBUG": "CU", "PHY_FREQOFFSET": "PHY", "SIGNALING": "信令"}
    for g in groups:
        label = "联合组" if g.is_joint else ISOLATION
        stamps = {i: to_local_str(by_id[i].timestamp_utc).split("+")[0][:23]
                  for i in g.evidence_ids if by_id[i].timestamp_utc}
        dates = Counter(t[:10] for t in stamps.values())
        date = dates.most_common(1)[0][0] if dates else "日期未知"
        lines[g.group_id] = [f"{g.group_id} {label}（{date} UTC+8）"]
        for eid in g.evidence_ids:
            e = by_id[eid]
            if eid in audit or (e.category == "log_error_group" and e.severity == Severity.INFO):
                continue
            stamp = stamps.get(eid, "时间未知").removeprefix(date + " ")
            text = " ".join(_fact(e).split())
            if len(text) > 240:
                text = text[:239] + "…"
            source = aliases.get(e.source.value, e.source.value)
            line = f"[{eid}] [{source}/{e.severity.value}] {stamp} {text}"
            candidates.append((RANK[e.severity], g.group_id, eid, line))
    # 组标题随首条入选证据一起计费，避免大量空标题挤掉高危事实。
    hint = ""
    if suggestions:
        labels = {"HIGH": "优先", "MEDIUM": "建议", "OPTIONAL": "可选"}
        names = "、".join(labels[s["priority"]] + "补充" + LOG_NAMES[s["target_source"]] for s in suggestions)
        hint = f"\n缺口提示：仅补同时段日志，{names}。"
        if any("已有 PHY 与本次不同时段" in s["reason"] for s in suggestions):
            hint += "已有 PHY 与本次不同时段。"
    if any(e.metrics.get("expected_release") for e in by_id.values()):
        hint += "\n按核实的释放原因定界。已恢复的短时波动不算掉线；长时段频偏仅供参考，不能据此认定掉线。"
    priority_rules = [
        (g.group_id, rule, "初判 " + rule)
        for g in groups for rule in g.rule_preliminary_findings if "群体汇总：" in rule
    ]
    priority_eids = {eid for _, rule, _ in priority_rules for eid in re.findall(r"\[(E\d+)\]", rule)}
    reserved = sum(len(line) + 1 for _, _, line in priority_rules)
    remaining = 2400 - len(hint) - reserved
    kept = set()
    for _, gid, eid, line in sorted(candidates, key=lambda c: (c[2] not in priority_eids, -c[0])):
        cost = len(line) + 1
        if len(lines[gid]) == 1:
            cost += len(lines[gid][0]) + 1
        if cost <= remaining:
            lines[gid].append(line)
            remaining -= cost
            kept.add(eid)
    remaining += reserved
    for gid, rule, line in priority_rules:
        if set(re.findall(r"\[(E\d+)\]", rule)) <= kept and len(line) + 1 <= remaining:
            lines[gid].insert(1, line)
            remaining -= len(line) + 1
    for g in groups:
        for rule in g.rule_preliminary_findings:
            if "群体汇总：" in rule:
                continue
            line = "初判 " + rule
            if set(re.findall(r"\[(E\d+)\]", rule)) <= kept and len(line) + 1 <= remaining:
                lines[g.group_id].append(line)
                remaining -= len(line) + 1
    return "\n".join(line for block in lines.values() if len(block) > 1 for line in block) + hint


def build_evidence_pack(modules: list[ModuleResult], tolerance_minutes: int = 15) -> EvidencePack:
    numbered, by_id, audit = [], {}, set()
    for module in modules:
        copies = []
        # 收尾报错跨多个 UE，仅将同代次的计数补入对应 DU 释放。
        noise = {(r.get("rnti"), r.get("release_seq")): r.get("guard_noise_count", 0)
                 for r in module.summary_metrics.get("releases", []) if "rnti" in r}
        for original in module.evidences:
            eid = f"E{len(by_id)+1}"
            e = replace(original, evidence_id=eid, metrics=original.metrics.copy())
            if e.source == SourceType.DU_DEBUG and e.category == "ue_release":
                key = (e.refs.get("rnti"), e.refs.get("release_seq"))
                if key in noise:
                    e.metrics["guard_noise_count"] = noise[key]
                    if noise[key]:
                        e.summary += f"，释放收尾已忽略报错 {noise[key]} 条"
            if module.summary_metrics.get("concurrent_packing_detected") and e.category == "access_failure":
                audit.add(eid)
            by_id[eid] = e
            copies.append(e)
        numbered.append(replace(module, evidences=copies, warnings=module.warnings.copy()))
    groups = cluster_modules_by_time(numbered, tolerance_minutes)
    for group in groups:
        gids = set(group.evidence_ids)
        group_modules = [m for m in numbered if any(e.evidence_id in gids for e in m.evidences)]
        group.rule_preliminary_findings = list(_rules(group, [by_id[i] for i in group.evidence_ids], group_modules))
    scenario, suggestions = infer_scenario_and_followups(groups, by_id, numbered)
    return EvidencePack(to_utc_iso(datetime.now(timezone.utc)), numbered, list(by_id.values()),
                        groups, _digest(groups, by_id, audit, suggestions), scenario, suggestions)
