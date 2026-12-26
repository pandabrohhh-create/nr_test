"""诊断结果序列化、CU 日志嗅探分流与脱敏工具（纯无头，禁止导入 tkinter）。"""
from collections import Counter
from pathlib import Path
import re
from typing import Any, Callable

from core.correlator import LOG_NAMES
from core.schemas import DiagnosisResult, EvidencePack, GuardResult, _plain
from report.html_exporter import (
    CITATION,
    DOMAINS,
    LEVELS,
    SOURCES,
    action_text,
    anchors,
    finding_rows,
    shield,
    verdict_text,
)

SCENES = {
    "access_drop": "接入与掉线定界",
    "scheduling_traffic": "调度与业务供给 · 无需信令",
    "standalone_check": "单模块专项体检",
    "general": "综合巡检",
}

SLOT_BY_SOURCE = {
    "SIGNALING": "pcap",
    "DU_DEBUG": "du",
    "CU_DEBUG": "cu",
    "CU_STATS": "cu",
    "PHY_FREQOFFSET": "phy",
    "PING": "ping",
}

_MASKED_PATTERN = re.compile(r"^.{0,3}\*{4,}.{0,4}$")
_SIGNALING_INT_FIELDS = (
    "total_frames", "key_frames", "sub_event_count", "total_attempts",
    "success_count", "failure_total", "reliable_failure_total",
    "unclassified_count", "pdu_established", "pdu_rejected",
    "release_count", "explicit_reject_count", "rrc_setup_req",
    "reg_accept", "pdu_accept", "deregister_req",
    "unpacked_ok_frames", "unpacked_failed_frames",
)
_IMSI_STAT_FIELDS = (
    "total_unique", "success_unique", "failed_only_unique",
    "failed_retry_with_imsi", "failed_retry_unique_imsi",
    "reliable_failed_retry_with_imsi", "reliable_failed_retry_unique_imsi",
)


def cu_kind(path: str | Path) -> str:
    """与 ui.workbench_app._cu_kind 等价的 CU 文件名 + 前 40 行内容嗅探分流。"""
    p = Path(path)
    if "yzb" in p.name.lower():
        return "cu_debug"
    try:
        with p.open("r", encoding="utf-8", errors="ignore") as f:
            head = "".join(f.readline() for _ in range(40))
    except OSError:
        return "cu_stats"
    if "STATISTICS" in head.upper():
        return "cu_stats"
    if any(tag in head for tag in ("[DBG]", "[ERR]", "[WRN]", "hdlUeCloseEvt")):
        return "cu_debug"
    return "cu_stats"


def classify_cu_paths(paths: list[str]) -> dict[str, list[str]]:
    cu_debug: list[str] = []
    cu_stats: list[str] = []
    for raw in paths:
        if not isinstance(raw, str) or not raw.strip():
            continue
        item = raw.strip()
        if cu_kind(item) == "cu_debug":
            cu_debug.append(item)
        else:
            cu_stats.append(item)
    return {"cu_debug": cu_debug, "cu_stats": cu_stats}


def mask_api_key(key: str | None) -> str:
    """返回脱敏后的密钥表示，绝不返回完整明文。"""
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    stars = "*" * min(12, max(4, len(key) - 7))
    return f"{key[:3]}{stars}{key[-4:]}"


def is_masked_key(value: str, current_key: str | None) -> bool:
    """判断前端回传的密钥字符串是否为脱敏占位符。"""
    if not value:
        return True
    if set(value) == {"*"}:
        return True
    if current_key and value == mask_api_key(current_key):
        return True
    return bool(_MASKED_PATTERN.fullmatch(value))


def contains_secret(value: Any, *secrets_list: str | None) -> bool:
    """判断可见文本中是否意外包含任一非空密钥（无短凭据豁免）。"""
    text = str(value or "")
    if not text:
        return False
    for raw in secrets_list:
        sec = str(raw or "").strip()
        if sec and sec in text:
            return True
    return False


def scrub_secret(value: Any, secret: str | None) -> Any:
    """递归清洗字符串与嵌套结构中意外出现的任意非空密钥明文，避免经响应或 SSE 回显。"""
    sec = str(secret or "").strip()
    if not sec:
        return value
    if isinstance(value, str):
        return value.replace(sec, "[REDACTED]") if sec in value else value
    if isinstance(value, dict):
        return {k: scrub_secret(v, sec) for k, v in value.items()}
    if isinstance(value, list):
        return [scrub_secret(v, sec) for v in value]
    if isinstance(value, tuple):
        return tuple(scrub_secret(v, sec) for v in value)
    return value


def build_signaling_overview(modules: list[Any]) -> dict[str, Any] | None:
    """从 SIGNALING 模块 summary_metrics 提取只读群体概览（绝不透传原始 IMSI 映射）。"""
    sig_mods = [m for m in modules if m.source.value == "SIGNALING" and m.status == "ok"]
    if not sig_mods:
        return None
    totals = {k: 0 for k in _SIGNALING_INT_FIELDS}
    imsi_totals = {k: 0 for k in _IMSI_STAT_FIELDS}
    release_causes: Counter[str] = Counter()
    failure_subtypes: Counter[str] = Counter()
    reliable_subtypes: Counter[str] = Counter()
    statuses: list[str] = []
    packed = False
    audit_count = 0
    for m in sig_mods:
        sm = getattr(m, "summary_metrics", None) or {}
        for k in _SIGNALING_INT_FIELDS:
            totals[k] += int(sm.get(k, 0) or 0)
        ims = sm.get("imsi_stats") or {}
        for k in _IMSI_STAT_FIELDS:
            imsi_totals[k] += int(ims.get(k, 0) or 0)
        release_causes.update({str(k): int(v or 0) for k, v in (sm.get("release_causes") or {}).items()})
        failure_subtypes.update({str(k): int(v or 0) for k, v in (sm.get("failure_subtypes") or {}).items()})
        reliable_subtypes.update({str(k): int(v or 0) for k, v in (sm.get("reliable_failure_subtypes") or {}).items()})
        if sm.get("reliability_status"):
            statuses.append(str(sm["reliability_status"]))
        packed = packed or bool(sm.get("concurrent_packing_detected"))
        audit_count += len(sm.get("access_failure_audit") or ())
    if "untrusted" in statuses:
        reliability = "untrusted"
    elif "partial_degraded" in statuses:
        reliability = "partial_degraded"
    else:
        reliability = statuses[0] if statuses else "exact"
    return {
        **totals,
        "module_count": len(sig_mods),
        "reliability_status": reliability,
        "concurrent_packing_detected": packed,
        "release_causes": dict(release_causes),
        "failure_subtypes": dict(failure_subtypes),
        "reliable_failure_subtypes": dict(reliable_subtypes),
        "imsi_stats": imsi_totals,
        "audit_failure_count": audit_count,
    }


def _build_charts(
    modules: list[Any],
    output: Path,
    register_chart: Callable[[str | Path, str], str],
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    charts: list[dict[str, Any]] = []
    du_runtime: dict[str, Any] | None = None
    for m in modules:
        sm = getattr(m, "summary_metrics", None) or {}
        cands = sm.get("plot_candidates") or []
        sfile = sm.get("series_file")
        for idx, raw_path in enumerate(m.chart_paths):
            cid = register_chart(raw_path, "diag")
            tdd = sm.get("tdd_pattern", "")
            title = SOURCES.get(m.source.value, m.source.value) + (f"  {tdd}" if tdd else "")
            du_meta = None
            is_du = bool(m.source.value == "DU_DEBUG" and idx == 0 and cands and sfile)
            if is_du:
                default_key = sm.get("default_key") or cands[0]["key"]
                clean_cands = [
                    {
                        "key": str(c["key"]),
                        "rnti": c.get("rnti"),
                        "label": str(c.get("label", "")),
                        "group": str(c.get("group", "normal")),
                        "kind": str(c.get("kind", "normal_release")),
                        "release_seq": c.get("release_seq", 0),
                        "cu_ue_id": c.get("cu_ue_id"),
                        "severity": str(c.get("severity", "INFO")),
                    }
                    for c in cands
                ]
                n_drop = sum(1 for c in clean_cands if c["group"] == "dropped")
                du_meta = {
                    "candidates": clean_cands,
                    "default_key": str(default_key),
                    "counts": {"all": len(clean_cands), "dropped": n_drop, "normal": len(clean_cands) - n_drop},
                }
                du_runtime = {
                    "series_file": str(Path(sfile).resolve()),
                    "default_key": str(default_key),
                    "default_path": str(Path(raw_path).resolve()),
                    "output_dir": output.resolve(),
                    "candidates_by_key": {c["key"]: c for c in clean_cands},
                }
            charts.append({
                "chart_id": cid,
                "title": title,
                "source": m.source.value,
                "is_du_dynamic": is_du,
                "du_meta": du_meta,
            })
    return charts, du_runtime


def build_result_payload(
    pack: EvidencePack,
    diagnosis: DiagnosisResult,
    guard: GuardResult,
    output: Path,
    elapsed: float,
    register_chart: Callable[[str | Path, str], str],
    pipeline_steps: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """将完整诊断结果组装为 /api/result/latest 契约 JSON 与服务端 DU 运行态。"""
    state_code, state_msg = shield(pack, diagnosis, guard)
    lookup = {e.evidence_id: e for e in pack.evidences}
    anomalies, excluded, other = [], [], []
    for style, ids, text, detail in finding_rows(diagnosis, lookup):
        item = {"style": style, "text": text, "detail": detail, "cited_ids": list(ids)}
        if style in ("urgent", "warning"):
            anomalies.append(item)
        elif style == "excluded":
            excluded.append(item)
        else:
            other.append(item)

    evidences = [
        {
            "id": e.evidence_id,
            "source": e.source.value,
            "source_label": SOURCES.get(e.source.value, e.source.value),
            "severity": e.severity.value,
            "severity_label": LEVELS.get(e.severity.value, e.severity.value),
            "timestamp_local": e.timestamp_local or "",
            "summary": e.summary,
            "anchors_short": anchors(e.refs, full=False),
            "anchors_full": anchors(e.refs, full=True),
            "file": str(e.refs.get("file") or ""),
            "category": e.category,
            "scope": e.scope,
            "event_count": e.event_count,
        }
        for e in pack.evidences
    ]
    groups = [
        {
            "group_id": g.group_id,
            "is_joint": g.is_joint,
            "sources": list(g.sources),
            "source_labels": [SOURCES.get(s, s) for s in g.sources],
            "time_range_local": g.time_range_local,
            "evidence_ids": list(g.evidence_ids),
            "rule_preliminary_findings": list(g.rule_preliminary_findings),
        }
        for g in sorted(pack.groups, key=lambda x: not x.is_joint)
    ]
    followups = [
        {
            "target_source": rec["target_source"],
            "target_label": LOG_NAMES.get(rec["target_source"], rec["target_source"]),
            "slot_key": SLOT_BY_SOURCE.get(rec["target_source"], ""),
            "priority": rec["priority"],
            "reason": rec["reason"],
            "trigger_evidence_ids": list(rec.get("trigger_evidence_ids") or []),
        }
        for rec in pack.followup_recommendations
    ]
    failed_modules = [
        {
            "source": m.source.value,
            "source_label": SOURCES.get(m.source.value, m.source.value),
            "warnings": list(m.warnings),
        }
        for m in pack.modules
        if m.status != "ok"
    ]
    if diagnosis.mode == "api":
        meta = diagnosis.api_meta or {}
        ai_meta = {
            "request_id": meta.get("request_id"),
            "response_model": meta.get("response_model"),
            "usage": _plain(meta.get("usage") or {}),
            "raw_response": diagnosis.raw_response or "",
        }
    else:
        ai_meta = {"request_id": None, "response_model": None, "usage": {}, "raw_response": ""}

    charts, du_runtime = _build_charts(pack.modules, output, register_chart)
    out_path = Path(output).resolve()
    payload = {
        "has_result": True,
        "shield_state": state_code,
        "shield_message": state_msg,
        "elapsed": round(float(elapsed), 3),
        "mode": diagnosis.mode,
        "model": diagnosis.model,
        "confidence": float(diagnosis.confidence),
        "guard_passed": bool(guard.passed),
        "guard": guard.to_dict(),
        "inferred_scenario": pack.inferred_scenario,
        "scenario_label": SCENES.get(pack.inferred_scenario, "综合巡检"),
        "root_cause_domain": diagnosis.root_cause_domain,
        "root_cause_domain_label": DOMAINS.get(diagnosis.root_cause_domain, diagnosis.root_cause_domain),
        "overall_verdict": verdict_text(diagnosis),
        "verdict_citations": CITATION.findall(diagnosis.overall_verdict),
        "findings": {"anomalies": anomalies, "excluded": excluded, "other": other},
        "evidences": evidences,
        "groups": groups,
        "followup_recommendations": followups,
        "next_actions": [action_text(a) for a in diagnosis.next_actions],
        "failed_modules": failed_modules,
        "ai_meta": ai_meta,
        "charts": charts,
        "signaling_overview": build_signaling_overview(pack.modules),
        "pipeline_steps": _plain(pipeline_steps or []),
        "output_ready": out_path.is_dir() and (out_path / "report.html").is_file(),
    }
    return _plain(payload), du_runtime
