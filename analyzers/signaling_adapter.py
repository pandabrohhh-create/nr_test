"""使用内置 tools/cpcs_cdl 提供的 TShark 查询和接入状态机。"""
import re
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from core.schemas import EvidenceItem, ModuleResult, Severity, SourceType, compact_evidences_by_category
from core.time_align import to_local_str, to_utc_iso
from ._common import DEFAULTS, add_evidence

UPSTREAM = Path(__file__).resolve().parents[1] / "tools" / "cpcs_cdl"
NOISE = re.compile(r"Measurement\s*Report|\bPaging\b", re.I)
RELEASE = re.compile(r"UEContextRelease(?:Command|Request)", re.I)
CAUSE = re.compile(r"\[Cause:\s*([^\]]+)\]", re.I)
PLAINTEXT = re.compile(
    r"(?P<rrc_setup_req>\bRRC\s*Setup\s*Request\b)|(?P<reg_accept>\bRegistration\s*Accept\b)|"
    r"(?P<pdu_accept>\bPDU\s*Session\s*Establishment\s*Accept\b)|"
    r"(?P<deregister_req>\b(?:Deregistration|Deregister)\s*Request\b)|"
    r"(?P<explicit_reject_count>Reject\b|Failure\b)", re.I)


def _utc(epoch):
    return to_utc_iso(datetime.fromtimestamp(epoch, timezone.utc))


def _query(result):
    # 避免导入上游模块时生成或更新其 __pycache__。
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(UPSTREAM))
    try:
        from project_runtime import DecodeContext, find_tshark
        from access_analysis import backfill_cache, event_extractor
        from access_analysis.analyzer import analyze_access
        from access_analysis.models import AnalysisConfig, CaptureMetadata
    finally:
        sys.path.pop(0)
        sys.dont_write_bytecode = previous

    tshark = find_tshark()
    if not tshark:
        raise FileNotFoundError("未找到 TShark")
    caps = event_extractor.TSharkCapabilities(tshark)
    if not caps.is_ready:
        raise ValueError(f"TShark 缺少必需字段 {caps.missing_required_fields}")
    decode_ctx = DecodeContext.create(tshark, result.file_path)
    ext = event_extractor.extract_signaling_events_unified(
        tshark, result.file_path, decode_rules=list(decode_ctx.decode_rules), capabilities=caps)
    rc1 = ext.pass1_returncode
    if rc1:
        reason = "PCAP 尾包截断" if rc1 == 14 else "PCAP 可能截断或解码不完整"
        result.warnings.append(f"{reason}，TShark 退出码 {rc1}，仅分析已提取帧")
    diag = ext.diagnostics
    if diag is not None and diag.unpacked_failed_frames > 0:
        result.warnings.append(
            f"存在 {diag.unpacked_failed_frames} 个多 PDU 帧拆包失败并已隔离，相关失败转入审计")
    events = ext.events
    if not events:
        raise ValueError("未提取到有效的 NGAP/F1AP/XnAP 帧")
    first = min(e.epoch_time for e in events)
    last = max(e.epoch_time for e in events)
    result.time_start_utc, result.time_end_utc = _utc(first), _utc(last)
    physical_total = len({e.frame for e in events})
    capture = CaptureMetadata(result.file_path, physical_total, first, last, last - first)
    key_events = [
        e for e in events
        if (not NOISE.search(e.info) or RELEASE.search(e.info) or PLAINTEXT.search(e.info)
            or getattr(e, "unpack_state", "single_pdu") == "unpack_failed_mixed")
    ]
    report = analyze_access(key_events, capture, AnalysisConfig())
    report.extraction_diagnostics = diag
    result.warnings.extend(report.warnings)
    if diag is not None and not getattr(diag, "unpack_degraded", False) and report.total_attempts > 0:
        try:
            key = backfill_cache.make_backfill_cache_key(
                result.file_path, getattr(diag, "tshark_version", "") or "",
                getattr(diag, "tshark_profile_fingerprint", "") or "",
                getattr(diag, "unpacker_version", "") or "", decode_ctx.decode_rules)
            if key:
                backfill_cache.save_backfill_cache(key, backfill_cache.build_backfill_payload(report))
        except (OSError, ValueError):
            pass
    return report, key_events, physical_total


def _cause(event):
    if match := CAUSE.search(event.info):
        return match[1]
    if getattr(event, "protocol_causes", None):
        return ", ".join(c.cause_display for c in event.protocol_causes)
    if getattr(event, "nas_5gmm_cause", None) is not None:
        return f"5GMM={event.nas_5gmm_cause}"
    if getattr(event, "nas_5gsm_cause", None) is not None:
        return f"5GSM={event.nas_5gsm_cause}"
    return None


def _releases(events, name):
    """按物理帧累计 release_index（1, 2, 3...）并保留 sub_index，兼容展开子事件与未拆原行。"""
    per_frame_seq = Counter()
    for event in events:
        matches = list(RELEASE.finditer(event.info))
        if not matches:
            continue
        identifiers = {}
        for key, value in (("cu_ue_id", event.f1_cu_ue_id), ("du_ue_id", event.f1_du_ue_id),
                           ("ran_ue_ngap_id", event.ran_ue_ngap_id), ("amf_ue_ngap_id", event.amf_ue_ngap_id)):
            if value is not None:
                ids = list(dict.fromkeys(v.strip() for v in str(value).split(",") if v.strip()))
                if len(ids) == len(matches):
                    identifiers[key] = [int(v) if v.isdigit() else v for v in ids]
        has_sub = hasattr(event, "sub_index")
        sub_idx = getattr(event, "sub_index", 0)
        for i, match in enumerate(matches):
            per_frame_seq[event.frame] += 1
            refs = dict(file=name, frames=[event.frame], release_index=per_frame_seq[event.frame])
            if has_sub:
                refs["sub_index"] = sub_idx
            refs.update({key: ids[i] for key, ids in identifiers.items()})
            cause = CAUSE.match(event.info[match.end():].lstrip(" ,;"))
            reason = cause[1] if cause else None
            if not reason and len(matches) == 1 and (
                    getattr(event, "unpack_state", None) == "unpacked_ok" or not CAUSE.search(event.info)):
                reason = _cause(event)
            yield event, match[0], refs, reason


def _event_ns_ids(event) -> dict[str, set[str]]:
    out = {"cu": set(), "du": set(), "ran": set(), "amf": set()}
    for ns, attr in (("cu", "f1_cu_ue_id"), ("du", "f1_du_ue_id"),
                     ("ran", "ran_ue_ngap_id"), ("amf", "amf_ue_ngap_id")):
        val = getattr(event, attr, None)
        if val is not None:
            for part in str(val).split(","):
                if part.strip():
                    out[ns].add(part.strip())
    return out


def _attempt_ns_ids(attempt) -> dict[str, set[str]]:
    out = {"cu": set(), "du": set(), "ran": set(), "amf": set()}
    for ev in getattr(attempt, "associated_events", ()) or ():
        for ns, vals in _event_ns_ids(ev).items():
            out[ns].update(vals)
    ue_key = str(getattr(attempt, "ue_key", "") or "")
    for seg in re.split(r"[,;/\s]+", ue_key):
        if "=" in seg or ":" in seg:
            k, v = re.split(r"[=:]", seg, maxsplit=1)
            kl, vs = k.strip().lower(), v.strip()
            if not vs:
                continue
            if kl in ("cu", "f1_cu", "cu_ue_id"):
                out["cu"].add(vs)
            elif kl in ("du", "f1_du", "du_ue_id"):
                out["du"].add(vs)
            elif kl in ("ran", "ngap_ran", "ran_ue_ngap_id"):
                out["ran"].add(vs)
            elif kl in ("amf", "ngap_amf", "amf_ue_ngap_id"):
                out["amf"].add(vs)
    return out


def _is_attempt_contaminated(attempt, failed_events, failed_frames: set[int],
                             unowned_init_ues, bridge_issue: bool) -> bool:
    """单尝试维度可靠性核验：判断某次失败是否受局部拆包失败帧或未决桥接污染。"""
    fail_frame = getattr(attempt, "failure_frame", None) or getattr(attempt, "end_frame", None)
    if fail_frame in failed_frames:
        return True
    if getattr(attempt, "failure_category", "") == "reject":
        return False

    ev_frames = set(getattr(attempt, "evidence_frames", ()) or ())
    if ev_frames & failed_frames:
        return True

    start_f = getattr(attempt, "start_frame", 0) or 0
    end_f = getattr(attempt, "end_frame", 0) or fail_frame or 0
    ev_failed_frames = {fe.frame for fe in failed_events}
    opaque_failed = failed_frames - ev_failed_frames
    if any(start_f <= ff <= end_f for ff in opaque_failed):
        return True

    att_ns = _attempt_ns_ids(attempt)
    start_t = getattr(attempt, "start_time", 0.0) or 0.0
    end_t = getattr(attempt, "failure_time", None) or getattr(attempt, "end_time", 0.0) or start_t
    window_end = max(end_t, start_t + 15.0)
    ns_keys = ("cu", "du", "ran", "amf")
    for fe in failed_events:
        fe_ns = _event_ns_ids(fe)
        if any(fe_ns[ns] & att_ns[ns] for ns in ns_keys):
            return True
        shared_ns = [ns for ns in ns_keys if fe_ns[ns] and att_ns[ns]]
        if shared_ns:
            continue
        in_frame = start_f <= fe.frame <= end_f if end_f >= start_f > 0 else False
        in_time = start_t <= getattr(fe, "epoch_time", 0.0) <= window_end
        if in_frame or in_time:
            return True

    if bridge_issue and getattr(attempt, "failure_category", "") == "timeout":
        assoc = getattr(attempt, "associated_events", ()) or ()
        has_init_ue = any("InitialUEMessage" in (getattr(e, "message_types", ()) or ()) for e in assoc)
        if not has_init_ue:
            if not unowned_init_ues or any(start_t <= getattr(u, "epoch_time", 0.0) <= start_t + 3.0 for u in unowned_init_ues):
                return True
    return False


def _release_attempt_id(ev_ownership, event):
    """按 (frame, sub_index) 提取唯一接入/清理归属 attempt_id，多归属或无归属返回 None。"""
    owners = ev_ownership.get((event.frame, getattr(event, "sub_index", 0))) or ()
    if not isinstance(owners, (list, tuple)):
        owners = (owners,)
    aids = {
        getattr(o, "owner_id", None)
        for o in owners
        if getattr(o, "owner_kind", None) in ("access", "access_pdu", "release_cleanup")
        and getattr(o, "owner_id", None)
    }
    return next(iter(aids)) if len(aids) == 1 else None


def analyze_signaling_pcap(pcap_path, thresholds=None) -> ModuleResult:
    result = ModuleResult(SourceType.SIGNALING, str(pcap_path), tz_assumed="UTC+8")
    try:
        report, events, total = _query(result)
    except (ImportError, OSError, ValueError, subprocess.SubprocessError) as exc:
        result.status = "error"
        result.warnings.append(str(exc))
        return result

    limit = {**DEFAULTS, **(thresholds or {})}["max_evidence_detail_per_category"]
    details, anchors, audit_failures = [], [], []
    causes = Counter()
    name = Path(pcap_path).name
    ev_ownership = getattr(report, "event_ownership", None) or {}
    for e, message, refs, cause in _releases(events, name):
        stamp = _utc(e.epoch_time)
        causes[cause or "unknown"] += 1
        metrics = dict(message=message, cause=cause, attempt_id=_release_attempt_id(ev_ownership, e))
        anchors.append(dict(refs, **metrics, timestamp_utc=stamp))
        expected = (None, "Nas=deregister", "RadioNetwork=user-inactivity", "RadioNetwork=normal-release")
        level = Severity.INFO if cause in expected else Severity.WARN
        details.append(EvidenceItem(
            "", result.source, level, "ue_release", stamp, to_local_str(stamp),
            f"帧 {e.frame} {message}，原因 {cause or '未携带'}", refs, metrics, scope="single_ue"))

    diag = getattr(report, "extraction_diagnostics", None)
    failed_events = [e for e in events if getattr(e, "unpack_state", None) == "unpack_failed_mixed"]
    failed_frames = set(getattr(diag, "unpacked_failed_frame_numbers", None) or ()) | {e.frame for e in failed_events}
    unpacked_failed = max(len(failed_frames), int(getattr(diag, "unpacked_failed_frames", 0) or 0))
    unpacked_ok = int(getattr(diag, "unpacked_ok_frames", 0) or 0)
    if diag is None:
        unpacked_ok = len({e.frame for e in events if getattr(e, "unpack_state", None) == "unpacked_ok"})
    bridge_unresolved = int(getattr(report, "bridge_unresolved_count", 0) or 0)
    bridge_ambiguous = int(getattr(report, "bridge_ambiguous_count", 0) or 0)
    has_unpack_meta = (diag is not None) or any(hasattr(e, "unpack_state") for e in events)

    packed = any(a["release_index"] > 1 for a in anchors)
    messages = Counter(m.lastgroup for e in events for m in PLAINTEXT.finditer(e.info))
    counts = {key: messages[key] for key in PLAINTEXT.groupindex}

    # 全局降级 / 兼容旧未拆 3 元组夹具 vs 局部降级 vs 精确模式
    global_unpack_failed = bool(
        diag is not None and diag.candidate_multi_pdu_frames > 0
        and diag.unpacked_ok_frames == 0 and unpacked_failed >= diag.candidate_multi_pdu_frames
    )
    legacy_unpacked_distorted = (not has_unpack_meta) and packed and report.failure_total > counts["explicit_reject_count"]
    has_degradation = has_unpack_meta and (unpacked_failed > 0 or bridge_unresolved > 0 or bridge_ambiguous > 0)

    unowned_init_ues = [
        e for e in events
        if "InitialUEMessage" in (getattr(e, "message_types", ()) or ())
        and (e.frame, getattr(e, "sub_index", 0)) not in ev_ownership
    ]
    bridge_issue = (bridge_unresolved + bridge_ambiguous) > 0
    failed_attempts = [a for a in report.access_attempts if a.result == "failure"]
    contaminated_ids = {
        a.attempt_id for a in failed_attempts
        if has_degradation and _is_attempt_contaminated(
            a, failed_events, failed_frames, unowned_init_ues, bridge_issue)
    }
    has_reliable_failure = any(a.attempt_id not in contaminated_ids for a in failed_attempts)

    if legacy_unpacked_distorted or (
            global_unpack_failed and not has_reliable_failure
            and report.failure_total > counts["explicit_reject_count"]):
        reliability_status = "untrusted"
        distorted = True
    elif has_degradation:
        reliability_status = "partial_degraded"
        distorted = False
    else:
        reliability_status = "exact"
        distorted = False

    events_by_key = {(e.frame, getattr(e, "sub_index", 0)): e for e in events}
    events_by_frame = {}
    for e in events:
        events_by_frame.setdefault(e.frame, []).append(e)

    reliable_failures = 0
    for attempt in failed_attempts:
        frame = attempt.failure_frame or getattr(attempt, "end_frame", None) or attempt.start_frame
        term_key = getattr(attempt, "access_terminal_event_key", None)
        event = events_by_key.get(term_key) if term_key else None
        if event is None:
            event = next((e for e in attempt.associated_events if e.frame == frame), None)
        if event is None:
            frame_evs = events_by_frame.get(frame, ())
            event = next((e for e in frame_evs if _cause(e)), frame_evs[0] if frame_evs else None)
        cause = _cause(event) if event else None
        if not cause:
            primary = getattr(attempt, "primary_reason", None)
            if primary and getattr(primary, "category", None) == "protocol" and getattr(primary, "probable_causes", None):
                cause = primary.probable_causes[0]
        stamp = _utc(attempt.failure_time or getattr(attempt, "end_time", 0.0))
        subtype = getattr(attempt, "failure_subtype", "") or ""
        metrics = dict(flow_type=attempt.flow_type.value, failure_category=attempt.failure_category,
                       cause=cause, attempt_id=attempt.attempt_id)
        if reliability_status == "partial_degraded" and attempt.attempt_id in contaminated_ids:
            # Codex 第五节口径：局部降级受污染失败仅存 summary_metrics["access_failure_audit"]，不进入 evidences
            audit_failures.append(dict(
                metrics, frame=frame, start_frame=attempt.start_frame, ue_id=attempt.ue_key,
                timestamp_utc=stamp, reason=cause or subtype or "局部拆包失败/桥接未决受污染",
            ))
            continue
        if not distorted:
            reliable_failures += 1
        details.append(EvidenceItem(
            "", result.source, Severity.INFO if distorted else Severity.WARN, "access_failure", stamp, to_local_str(stamp),
            f"帧 {frame} {attempt.flow_type.value} 接入失败，{attempt.failure_category}，"
            f"原因 {cause or subtype or '未知'}",
            {"file": name, "frames": [attempt.start_frame, frame], "ue_id": attempt.ue_key},
            metrics, scope="single_ue"))

    key_frame_count = len({e.frame for e in events})
    sub_event_count = int(getattr(diag, "event_count", 0) or len(events))
    succ_imsis = {a.imsi for a in report.access_attempts if a.result == "success" and getattr(a, "imsi", "")}
    all_imsis = {a.imsi for a in report.access_attempts if getattr(a, "imsi", "")}
    fail_with_imsi = [a for a in failed_attempts if getattr(a, "imsi", "")]
    fail_imsis = {a.imsi for a in fail_with_imsi}
    reliable_failed = ([] if distorted else [
        a for a in failed_attempts
        if not (reliability_status == "partial_degraded" and a.attempt_id in contaminated_ids)
    ])
    rel_fail_with_imsi = [a for a in reliable_failed if getattr(a, "imsi", "")]
    rel_fail_imsis = {a.imsi for a in rel_fail_with_imsi}
    imsi_stats = dict(
        total_unique=len(all_imsis), success_unique=len(succ_imsis),
        failed_only_unique=len(fail_imsis - succ_imsis),
        failed_retry_with_imsi=len(fail_with_imsi), failed_retry_unique_imsi=len(fail_imsis),
        reliable_failed_retry_with_imsi=len(rel_fail_with_imsi),
        reliable_failed_retry_unique_imsi=len(rel_fail_imsis),
    )
    crnti_map: dict[str, set[str]] = {}
    identity_spans: list[tuple[str, str | None, float, str]] = []
    for a in report.access_attempts:
        cr, im = getattr(a, "c_rnti", "") or "", getattr(a, "imsi", "") or ""
        if cr and im:
            crnti_map.setdefault(str(cr), set()).add(im)
            cus = _attempt_ns_ids(a)["cu"]
            cu_val = next(iter(cus)) if len(cus) == 1 else None
            identity_spans.append((str(cr), cu_val, float(getattr(a, "start_time", 0.0) or 0.0), im))
    attempt_identity_by_crnti = {k: sorted(v) for k, v in crnti_map.items()}
    failure_subtypes = dict(Counter(
        (getattr(a, "failure_subtype", "") or getattr(a, "failure_category", "") or "unknown")
        for a in failed_attempts
    ))
    reliable_failure_total = counts["explicit_reject_count"] if distorted else len(reliable_failed)
    reliable_failure_subtypes = dict(Counter(
        (getattr(a, "failure_subtype", "") or getattr(a, "failure_category", "") or "unknown")
        for a in reliable_failed
    ))
    stats = dict(total_frames=total, key_frames=key_frame_count, sub_event_count=sub_event_count,
                 total_attempts=report.total_attempts, success_count=report.success_count,
                 failure_total=report.failure_total, unclassified_count=report.unclassified_count,
                 pdu_established=report.pdu_established_count, pdu_rejected=report.pdu_rejected_count,
                 release_count=len(anchors), release_causes=dict(causes),
                 unpacked_ok_frames=unpacked_ok, unpacked_failed_frames=unpacked_failed,
                 reliability_status=reliability_status, concurrent_packing_detected=distorted, **counts)
    result.summary_metrics = dict(
        stats, releases=anchors, access_failure_audit=audit_failures,
        imsi_stats=imsi_stats, attempt_identity_by_crnti=attempt_identity_by_crnti,
        attempt_identity_spans=identity_spans, failure_subtypes=failure_subtypes,
        reliable_failure_total=reliable_failure_total, reliable_failure_subtypes=reliable_failure_subtypes,
    )

    if packed and reliability_status != "exact":
        result.warnings.append("存在单帧多条释放消息，释放按消息计数；接入统计沿用上游帧级关联，需复核并发归属")

    summary = (f"信令 {total} 帧（展开子事件 {sub_event_count}），关键 {key_frame_count} 帧，"
               f"接入 {report.total_attempts} 次，成功 {report.success_count}，失败 {report.failure_total}，"
               f"未分类 {report.unclassified_count}，PDU 建立 {report.pdu_established_count}，"
               f"拒绝 {report.pdu_rejected_count}。")
    failures = reliable_failures if reliability_status == "partial_degraded" else report.failure_total
    if distorted:
        failures = counts["explicit_reject_count"]
        summary = (f"明文 RRC Setup {counts['rrc_setup_req']}，Reg Accept {counts['reg_accept']}，"
                   f"PDU Accept {counts['pdu_accept']}，Deregister 请求 {counts['deregister_req']}，"
                   f"显式拒绝 {failures}。存在单帧多消息并发，上游帧级状态机失败数失真，请勿作为真实失败率。")
    elif reliability_status == "partial_degraded":
        failures = max(reliable_failures, counts["explicit_reject_count"])
        if audit_failures:
            summary += f"（其中可信失败 {reliable_failures} 次；另有 {len(audit_failures)} 次受局部拆包降级影响已转入审计）"
    add_evidence(result, "access_summary", Severity.WARN if failures else Severity.INFO,
                 summary, {}, stats)
    result.evidences.extend(compact_evidences_by_category(details, limit))
    return result
