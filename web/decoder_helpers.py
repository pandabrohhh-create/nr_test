"""Web 信令解码器无头内核加载、过滤分页与接入报告序列化辅助函数。"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import sys
import threading
from types import SimpleNamespace
from typing import Any

from core.schemas import _plain

UPSTREAM_DIR = Path(__file__).resolve().parents[1] / "tools" / "cpcs_cdl"
DECODER_SCRIPT = UPSTREAM_DIR / "5G信令解码工具.py"
_MR_PAGING_RE = re.compile(r"Measurement\s*Report|\bPaging\b", re.I)
_KEEP_SIGNIFICANT_RE = re.compile(
    r"UEContextRelease|Registration|Service|Authentication|SecurityMode|InitialContext|"
    r"PDUSession|RRCSetup|RRCReestablishment|Reject|Failure|Deregister",
    re.I,
)

_KERNEL_LOCK = threading.Lock()
_KERNEL: SimpleNamespace | None = None

_FLOW_LABELS = {
    "initial_registration": "初始注册",
    "service_request": "Service Request",
    "unclassified_access": "未分类接入",
    "rrc_establishment": "RRC 建链",
}
_OUTCOME_LABELS = {
    "success": "成功",
    "explicit_failure": "失败",
    "timeout_failure": "超时",
    "incomplete_capture": "不完整",
    "unknown": "未知",
    "ue_terminated": "终端主动终止",
}
_RESULT_LABELS = {"success": "成功", "failure": "失败", "unclassified": "未分类"}
_FAIL_CAT_LABELS = {
    "reject": "拒绝",
    "timeout": "超时",
    "ue_terminated": "终端中止",
    "context_release": "上下文释放",
    "protocol": "协议失败",
    "capture_incomplete": "抓包不完整",
    "other": "其他",
}
_STAGE_STATUS_LABELS = {
    "complete": "已完成",
    "in_progress": "进行中",
    "not_reached": "未到达",
    "not_appeared": "未出现",
    "failed": "失败",
    "not_observable": "不可观测",
}
_STAGE_LABELS = {
    "rrc_setup": "RRC 建链",
    "registration_upload": "注册请求上送",
    "identity_identification": "身份识别",
    "authentication": "鉴权",
    "security_mode": "安全模式保护",
    "context_setup": "接入上下文建立",
    "registration_confirm": "注册确认",
    "service_request_upload": "Service Request 上送",
    "context_recovery": "上下文恢复",
    "radio_config_complete": "无线配置完成",
    "rrc_reestablishment": "RRC 重建",
}
_PDU_LABELS = {
    "not_observed": "未建立 PDU",
    "in_progress": "PDU 未完成",
    "established": "PDU 已建立",
    "rejected": "PDU 被拒绝",
    "ambiguous": "PDU 不确定",
}
_RECOVERY_LABELS = {
    "success": "重建立成功",
    "explicit_failure": "重建立失败",
    "incomplete": "重建立未完成",
}


def load_cpcs_kernel() -> SimpleNamespace:
    """受控加载 tools/cpcs_cdl 无头函数与类（临时禁止写字节码并恢复 sys.path）。"""
    global _KERNEL
    with _KERNEL_LOCK:
        if _KERNEL is not None:
            return _KERNEL
        prev_bc = sys.dont_write_bytecode
        sys.dont_write_bytecode = True
        upstream_str = str(UPSTREAM_DIR)
        inserted = upstream_str not in sys.path
        if inserted:
            sys.path.insert(0, upstream_str)
        try:
            from project_runtime import (
                DecodeContext,
                find_editcap,
                find_tshark,
                pcap_fingerprint,
                runtime_root,
            )
            from frame_detail_cache import FrameDetailCache
            from access_analysis.event_extractor import (
                TSharkCapabilities,
                extract_signaling_events_unified,
                get_tshark_profile_fingerprint,
            )
            from access_analysis.analyzer import analyze_access
            from access_analysis.models import (
                AnalysisConfig,
                CaptureMetadata,
                _attempt_to_dict,
                _recovery_to_dict,
            )
            from access_analysis.backfill_cache import (
                build_backfill_payload,
                load_backfill_cache,
                make_backfill_cache_key,
                save_backfill_cache,
            )
            from access_analysis.pdu_unpacker import UNPACKER_VERSION

            mod_name = "cpcs_cdl_decoder_pure_funcs"
            dec_mod = sys.modules.get(mod_name)
            if dec_mod is None:
                spec = importlib.util.spec_from_file_location(mod_name, str(DECODER_SCRIPT))
                if spec is None or spec.loader is None:
                    raise ImportError("无法加载内置 5G 信令解码模块")
                dec_mod = importlib.util.module_from_spec(spec)
                sys.modules[mod_name] = dec_mod
                spec.loader.exec_module(dec_mod)

            _KERNEL = SimpleNamespace(
                find_tshark=find_tshark,
                find_editcap=find_editcap,
                DecodeContext=DecodeContext,
                pcap_fingerprint=pcap_fingerprint,
                runtime_root=runtime_root,
                FrameDetailCache=FrameDetailCache,
                TSharkCapabilities=TSharkCapabilities,
                extract_signaling_events_unified=extract_signaling_events_unified,
                get_tshark_profile_fingerprint=get_tshark_profile_fingerprint,
                analyze_access=analyze_access,
                AnalysisConfig=AnalysisConfig,
                CaptureMetadata=CaptureMetadata,
                _attempt_to_dict=_attempt_to_dict,
                _recovery_to_dict=_recovery_to_dict,
                make_backfill_cache_key=make_backfill_cache_key,
                build_backfill_payload=build_backfill_payload,
                save_backfill_cache=save_backfill_cache,
                load_backfill_cache=load_backfill_cache,
                UNPACKER_VERSION=UNPACKER_VERSION,
                clean=dec_mod.clean,
                message_name=dec_mod.message_name,
                direction=dec_mod.direction,
                parse_tshark_pdml_to_tree=dec_mod.parse_tshark_pdml_to_tree,
                parse_tshark_json_to_tree=dec_mod.parse_tshark_json_to_tree,
                extract_key_fields=getattr(dec_mod, "extract_key_fields", None),
            )
            return _KERNEL
        finally:
            if inserted and upstream_str in sys.path:
                sys.path.remove(upstream_str)
            sys.dont_write_bytecode = prev_bc


def assign_tree_ids(nodes: list[dict[str, Any]], *, max_depth: int = 32) -> list[dict[str, Any]]:
    """为协议树节点补齐稳定唯一 id，防止深层循环。"""
    counter = [0]

    def _walk(items: list[dict[str, Any]], depth: int) -> list[dict[str, Any]]:
        if depth > max_depth or not items:
            return []
        out: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            counter[0] += 1
            nid = f"n{counter[0]}"
            raw_children = item.get("children") or []
            children = _walk(raw_children, depth + 1) if isinstance(raw_children, list) else []
            out.append({
                "id": nid,
                "label": str(item.get("label") or ""),
                "open": bool(item.get("open", True)),
                "children": children,
            })
        return out

    return _walk(nodes, 0)


def _direction_matches(row_dir: str, wanted: str) -> bool:
    if not wanted or wanted.upper() == "ALL":
        return True
    w = wanted.strip().upper()
    rd = (row_dir or "").strip()
    rd_up = rd.upper()
    if w == "UL":
        return any(tok in rd_up for tok in ("UE →", "UE ->", "GNB → 5GC", "DU → CU", "UL"))
    if w == "DL":
        return any(tok in rd_up for tok in ("→ UE", "-> UE", "5GC → GNB", "CU → DU", "DL"))
    return w in rd_up


def filter_row_indices(
    rows: list[dict[str, str]],
    row_attempts: list[set[str]],
    row_rntis: list[set[str]],
    row_imsis: list[set[str]],
    filters: dict[str, Any],
) -> list[int]:
    """按隐藏 MR/Paging、协议、方向、C-RNTI、IMSI、attempt_id 与关键字过滤行索引。"""
    hide_mr = bool(filters.get("hide_mr_paging", False))
    proto = str(filters.get("protocol") or "ALL").strip()
    proto_up = proto.upper()
    direction_f = str(filters.get("direction") or "ALL").strip()
    crnti = str(filters.get("crnti") or "").strip()
    imsi = str(filters.get("imsi") or "").strip()
    attempt_id = str(filters.get("attempt_id") or "").strip()
    kw = str(filters.get("q") or "").strip().lower()

    matched: list[int] = []
    for idx, row in enumerate(rows):
        if hide_mr:
            text_mr = f"{row.get('message', '')} {row.get('info', '')}"
            if _MR_PAGING_RE.search(text_mr) and not _KEEP_SIGNIFICANT_RE.search(text_mr):
                continue
        if proto_up and proto_up != "ALL":
            row_p = (row.get("protocol") or "").upper()
            row_all = f"{row_p} {row.get('info', '').upper()}"
            if proto_up != row_p and proto_up not in row_all:
                continue
        if not _direction_matches(row.get("direction", ""), direction_f):
            continue
        if crnti and crnti.upper() != "ALL":
            rset = row_rntis[idx] if idx < len(row_rntis) else set()
            if crnti not in rset and crnti != (row.get("c_rnti") or "").strip():
                continue
        if imsi and imsi.upper() != "ALL":
            iset = row_imsis[idx] if idx < len(row_imsis) else set()
            if imsi not in iset and imsi != (row.get("imsi") or "").strip():
                continue
        if attempt_id and attempt_id.upper() != "ALL":
            aset = row_attempts[idx] if idx < len(row_attempts) else set()
            if attempt_id not in aset and attempt_id != (row.get("attempt_id") or "").strip():
                continue
        if kw:
            hay = " ".join((
                row.get("frame", ""),
                row.get("protocol", ""),
                row.get("message", ""),
                row.get("info", ""),
                row.get("src", ""),
                row.get("dst", ""),
                row.get("src_port", ""),
                row.get("dst_port", ""),
                row.get("c_rnti", ""),
                row.get("imsi", ""),
                row.get("attempt_id", ""),
                row.get("analysis_text", ""),
            )).lower()
            if kw not in hay:
                continue
        matched.append(idx)
    return matched


def _diagnosis_dict(attempt) -> dict[str, Any] | None:
    primary = getattr(attempt, "primary_reason", None)
    if primary is None:
        return None
    alts = [
        {"title": a.title, "fact": a.fact, "probable_causes": list(a.probable_causes)}
        for a in (getattr(attempt, "alternative_reasons", None) or ())
    ]
    return {
        "rule_id": primary.rule_id,
        "category": primary.category,
        "title": primary.title,
        "fact": primary.fact,
        "probable_causes": list(primary.probable_causes),
        "confidence": primary.confidence.value,
        "evidence_frames": list(primary.evidence_frames),
        "alternatives": alts,
    }


def serialize_access_report(report, kernel: SimpleNamespace) -> dict[str, Any]:
    """将 AnalysisReport 完整序列化为 Web 接入流程深度分析契约 JSON。"""
    diag = getattr(report, "extraction_diagnostics", None)
    failed_frames = int(getattr(diag, "unpacked_failed_frames", 0) or 0) if diag else 0
    bridge_unres = int(getattr(report, "bridge_unresolved_count", 0) or 0)
    bridge_amb = int(getattr(report, "bridge_ambiguous_count", 0) or 0)
    if diag and getattr(diag, "candidate_multi_pdu_frames", 0) > 0 and getattr(diag, "unpacked_ok_frames", 0) == 0 and failed_frames > 0:
        reliability = "untrusted"
    elif failed_frames > 0 or bridge_unres > 0 or bridge_amb > 0:
        reliability = "partial_degraded"
    else:
        reliability = "exact"

    fail_cats = {
        "reject": int(getattr(report, "failure_reject_count", 0) or 0),
        "timeout": int(getattr(report, "failure_timeout_count", 0) or 0),
        "ue_terminated": int(getattr(report, "failure_terminated_count", 0) or 0),
        "context_release": int(getattr(report, "failure_context_release_count", 0) or 0),
        "protocol": int(getattr(report, "failure_protocol_count", 0) or 0),
        "capture_incomplete": int(getattr(report, "failure_capture_incomplete_count", 0) or 0),
        "other": int(getattr(report, "failure_other_count", 0) or 0),
    }

    attempts_out: list[dict[str, Any]] = []
    seen_fc, seen_st, seen_pdu = set(), set(), set()
    for a in report.access_attempts:
        base = kernel._attempt_to_dict(a)
        ft = base["flow_type"]
        oc = base["outcome"]
        res_v = base["result"]
        fc = base["failure_category"] or ""
        fs = base["current_or_failed_stage"] or ""
        pdu_st = a.pdu_session.status.value if a.pdu_session else "not_observed"
        if fc:
            seen_fc.add(fc)
        if fs:
            seen_st.add(fs)
        seen_pdu.add(pdu_st)
        ue_parts: list[str] = []
        if a.c_rnti:
            ue_parts.append(f"C-RNTI {a.c_rnti}")
        if a.imsi:
            ue_parts.append(f"IMSI {a.imsi}")
        ue_label = " · ".join(ue_parts) or a.ue_key or "未知 UE"
        dur_ms = round(max(0.0, float((a.end_time or 0.0) - (a.start_time or 0.0))) * 1000.0, 1)
        stages = []
        for s in a.stages:
            st_key = s.display_status or s.status
            stages.append({
                "stage_name": s.stage_name,
                "stage_label": _STAGE_LABELS.get(s.stage_name, s.stage_name),
                "status": s.status,
                "display_status": s.display_status,
                "status_label": _STAGE_STATUS_LABELS.get(st_key, st_key),
                "completed": bool(s.completed),
                "evidence_frames": list(s.evidence_frames),
                "missing_messages": list(s.missing_messages),
                "waiting_for": s.waiting_for,
                "notes": s.notes,
            })
        assoc = [
            {
                "frame": ev.frame,
                "sub_index": getattr(ev, "sub_index", 0),
                "display_time": ev.display_time,
                "epoch_time": ev.epoch_time,
                "protocols": list(ev.protocols),
                "message_types": list(ev.message_types),
                "direction": ev.direction,
                "info": ev.info[:240],
            }
            for ev in (a.associated_events or ())[:200]
        ]
        attempts_out.append({
            **base,
            "ue_label": ue_label,
            "flow_label": _FLOW_LABELS.get(ft, ft),
            "outcome_label": _OUTCOME_LABELS.get(oc, oc),
            "result_label": _RESULT_LABELS.get(res_v, res_v),
            "failure_category_label": _FAIL_CAT_LABELS.get(fc, fc) if fc else "",
            "failed_stage": fs,
            "failed_stage_label": _STAGE_LABELS.get(fs, fs) if fs else "",
            "pdu_status": pdu_st,
            "pdu_status_label": _PDU_LABELS.get(pdu_st, pdu_st),
            "duration_ms": dur_ms,
            "stages": stages,
            "diagnosis": _diagnosis_dict(a),
            "associated_events": assoc,
        })

    recoveries_out: list[dict[str, Any]] = []
    for r in getattr(report, "radio_recovery_events", ()):
        base = kernel._recovery_to_dict(r)
        oc = base["outcome"]
        recoveries_out.append({
            **base,
            "outcome_label": _RECOVERY_LABELS.get(oc, oc),
            "duration_ms": round(max(0.0, float((r.end_time or 0.0) - (r.start_time or 0.0))) * 1000.0, 1),
        })

    cap = report.capture
    capture_meta = (
        {
            "pcap_name": Path(cap.pcap_path).name if cap.pcap_path else "",
            "total_frames": int(cap.total_frames or 0),
            "first_frame_time": cap.first_frame_time,
            "last_frame_time": cap.last_frame_time,
            "capture_duration_s": round(float(cap.capture_duration_s), 3) if cap.capture_duration_s is not None else None,
            "pcap_fingerprint": cap.pcap_fingerprint,
        }
        if cap
        else None
    )

    return _plain({
        "has_report": True,
        "summary": {
            "total_attempts": int(report.total_attempts or 0),
            "success_count": int(report.success_count or 0),
            "explicit_failure_count": int(report.explicit_failure_count or 0),
            "timeout_failure_count": int(report.timeout_failure_count or 0),
            "incomplete_count": int(report.incomplete_count or 0),
            "unclassified_count": int(report.unclassified_count or 0),
            "ue_terminated_count": int(report.ue_terminated_count or 0),
            "failure_total": int(report.failure_total or 0),
            "success_rate": report.success_rate,
            "pdu_established_count": int(report.pdu_established_count or 0),
            "pdu_rejected_count": int(report.pdu_rejected_count or 0),
            "pdu_in_progress_count": int(report.pdu_in_progress_count or 0),
            "pdu_not_observed_count": int(report.pdu_not_observed_count or 0),
            "pdu_ambiguous_count": int(report.pdu_ambiguous_count or 0),
            "pdu_success_rate": report.pdu_success_rate,
            "recovery_total": int(report.radio_recovery_count or 0),
            "recovery_success": int(report.recovery_success_count or 0),
            "recovery_failed": int(report.recovery_failure_count or 0),
            "recovery_incomplete": int(report.recovery_incomplete_count or 0),
            "failure_categories": fail_cats,
            "reliability_status": reliability,
            "analysis_time_s": round(float(report.analysis_time_s or 0.0), 3),
            "warnings": list(report.warnings or ()),
            "capture": capture_meta,
        },
        "attempts": attempts_out,
        "recoveries": recoveries_out,
        "filter_options": {
            "failure_categories": [
                {"value": k, "label": _FAIL_CAT_LABELS.get(k, k)} for k in sorted(seen_fc)
            ],
            "stages": [
                {"value": k, "label": _STAGE_LABELS.get(k, k)} for k in sorted(seen_st)
            ],
            "pdu_statuses": [
                {"value": k, "label": _PDU_LABELS.get(k, k)} for k in sorted(seen_pdu)
            ],
        },
    })
