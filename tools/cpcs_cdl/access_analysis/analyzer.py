"""
access_analysis/analyzer.py —— 接入分析对外统一入口（v2）

对外接口：
    analyze_access(events, capture, config) -> AnalysisReport

关键修改（v2）：
- 禁止按帧号范围回放状态机，改用 attempt.associated_events
- 成功终点冻结，PDU 只进入 post_access_observation_frames
- 统计中新增 ue_terminated_count
- 支持 RRC_ESTABLISHMENT 流程类型
"""
from __future__ import annotations

import time
from typing import Sequence

from .models import (
    SignalEvent, AccessAttempt, RadioRecoveryEvent, FrameOwnership,
    FlowType, LifecycleState, AttemptOutcome, RecoveryOutcome,
    Confidence, Diagnosis, StageResult,
    PduSessionResult, PduSessionStatus,
    CaptureMetadata, AnalysisConfig, AnalysisReport,
)
from .correlator import AccessCorrelator, _has_message_type, _has_any_message
from .flow_rules import FlowRuleEngine, classify_flow


# ═══════════════════════════════════════════════════════════════════
# 阶段名称中英文映射
# ═══════════════════════════════════════════════════════════════════

_STAGE_CN: dict[str, str] = {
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


def _stage_cn(name: str) -> str:
    return _STAGE_CN.get(name, name)


def _project_attempt_result(attempt: AccessAttempt):
    """将内部 AttemptOutcome 投影为统一的 AttemptResult + FailureCategory。

    必须在报告组装时调用，UI/CSV 不得暴露旧 outcome 名称。
    """
    if attempt.outcome == AttemptOutcome.SUCCESS:
        attempt.result = AttemptOutcome.SUCCESS.value  # will be "success"
        attempt.failure_category = ""
        attempt.failure_subtype = ""
    elif attempt.outcome == AttemptOutcome.UE_TERMINATED:
        attempt.result = "failure"
        attempt.failure_category = "ue_terminated"
        if not attempt.failure_subtype:
            attempt.failure_subtype = "UE 主动注销"
    elif attempt.outcome == AttemptOutcome.TIMEOUT_FAILURE:
        attempt.result = "failure"
        attempt.failure_category = "timeout"
        if not attempt.failure_subtype:
            attempt.failure_subtype = "超时未完成"
    elif attempt.outcome == AttemptOutcome.EXPLICIT_FAILURE:
        attempt.result = "failure"
        # Determine failure_category based on diagnosis
        diag = attempt.primary_reason
        if diag:
            rule_id = diag.rule_id
            if "RRC_REJECT" in rule_id or "REG_REJECT" in rule_id or \
                    "SERVICE_REJECT" in rule_id or "AUTH_FAIL" in rule_id or \
                    "SEC_MODE_REJECT" in rule_id or "CTX_SETUP_FAIL" in rule_id or \
                    "UE_CTX_FAIL" in rule_id:
                attempt.failure_category = "reject"
                # Build specific subtype
                if not attempt.failure_subtype:
                    if "RRC_REJECT" in rule_id:
                        attempt.failure_subtype = "RRC 拒绝"
                    elif "REG_REJECT" in rule_id:
                        attempt.failure_subtype = "注册拒绝"
                    elif "SERVICE_REJECT" in rule_id:
                        attempt.failure_subtype = "Service 拒绝"
                    elif "AUTH_FAIL" in rule_id:
                        attempt.failure_subtype = "鉴权拒绝"
                    elif "SEC_MODE_REJECT" in rule_id:
                        attempt.failure_subtype = "安全模式拒绝"
                    elif "CTX_SETUP_FAIL" in rule_id:
                        attempt.failure_subtype = "上下文建立失败"
                    elif "UE_CTX_FAIL" in rule_id:
                        attempt.failure_subtype = "UE 上下文建立失败"
            elif "RELEASE" in rule_id:
                # v5: context_release 不再作为用户可见类别，归入"其他"
                attempt.failure_category = "other"
                if not attempt.failure_subtype:
                    attempt.failure_subtype = "上下文提前释放"
            else:
                attempt.failure_category = "protocol"
                if not attempt.failure_subtype:
                    attempt.failure_subtype = diag.title if diag else "协议失败"
        else:
            attempt.failure_category = "other"
            if not attempt.failure_subtype:
                attempt.failure_subtype = "协议失败"
    elif attempt.outcome == AttemptOutcome.INCOMPLETE_CAPTURE:
        attempt.result = "unclassified"
        attempt.failure_category = "capture_incomplete"
        if not attempt.failure_subtype:
            attempt.failure_subtype = "抓包不完整"
    else:
        attempt.result = "unclassified"
        attempt.failure_category = ""
        attempt.failure_subtype = ""


# ═══════════════════════════════════════════════════════════════════
# 主分析函数
# ═══════════════════════════════════════════════════════════════════

def analyze_access(
    events: Sequence[SignalEvent],
    capture: CaptureMetadata,
    config: AnalysisConfig,
) -> AnalysisReport:
    """执行接入流程分析，返回结构化报告。"""
    t0 = time.time()
    warnings: list[str] = []

    sorted_events = sorted(events, key=lambda e: (e.frame, e.sub_index))

    # ── 阶段 1：切分与关联（在线状态机 + 即时成功判定）──
    correlator = AccessCorrelator(config)

    for event in sorted_events:
        correlator.ingest(event)

    early_access = correlator.completed_access_attempts
    early_recovery = correlator.radio_recovery_events

    # 完结未完成的尝试
    correlator.finalize(capture)

    all_access_attempts = correlator.completed_access_attempts
    all_recovery_events = correlator.radio_recovery_events
    frame_ownership = correlator.frame_ownership
    event_ownership = correlator.event_ownership

    # v2.1: 预建 O(N) 索引，消除 O(A×N) 与 O(A×F) 嵌套全表扫描
    access_frames_by_attempt: dict[str, set[int]] = {}
    for (fn, _sub), fos in event_ownership.items():
        for fo in fos:
            if fo.owner_kind in ("access", "access_pdu") and fo.owner_id:
                access_frames_by_attempt.setdefault(fo.owner_id, set()).add(fn)
    events_by_frame: dict[int, list[SignalEvent]] = {}
    for ev in sorted_events:
        events_by_frame.setdefault(ev.frame, []).append(ev)

    # ── 去重断言 ──
    _assert_unique_ids(all_access_attempts, all_recovery_events, warnings)

    # ── 阶段 2：流程分类与状态机推进（使用 associated_events）──
    engine = FlowRuleEngine(config)

    for attempt in all_access_attempts:
        # 跳过已经明确失败或 UE_TERMINATED 的
        if attempt.outcome in (AttemptOutcome.EXPLICIT_FAILURE,
                                AttemptOutcome.UE_TERMINATED):
            attempt.analysis_scope = attempt.flow_type.value
            # 仍运行状态机以获取阶段结果
            for event in attempt.associated_events:
                engine.advance_stages(attempt, event)
            attempt.stages = engine.build_stage_results(attempt)
            continue

        already_succeeded = attempt.outcome == AttemptOutcome.SUCCESS

        # 使用 associated_events 进行流程分类
        flow_type = _classify_from_associated_events(attempt, config)
        if flow_type:
            attempt.flow_type = flow_type
            attempt.analysis_scope = flow_type.value
        elif already_succeeded:
            attempt.analysis_scope = attempt.flow_type.value
        elif attempt.flow_type == FlowType.RRC_ESTABLISHMENT:
            attempt.analysis_scope = FlowType.RRC_ESTABLISHMENT.value

        # 使用 associated_events 运行状态机（禁止帧号范围回放）
        seen_replay_keys: set[tuple[int, int]] = set()
        for event in attempt.associated_events:
            seen_replay_keys.add((event.frame, event.sub_index))
            engine.advance_stages(attempt, event)

        # 对成功尝试，使用有序 post_access_events 精确回放（禁止帧号首事件误取与 O(N) 重扫）
        if already_succeeded:
            if attempt.post_access_events:
                for event in sorted(attempt.post_access_events, key=lambda e: (e.frame, e.sub_index)):
                    ek = (event.frame, event.sub_index)
                    if ek in seen_replay_keys:
                        continue
                    seen_replay_keys.add(ek)
                    engine.advance_stages(attempt, event)
            elif attempt.post_access_observation_frames:
                for fn in attempt.post_access_observation_frames:
                    for event in events_by_frame.get(fn, ()):
                        ek = (event.frame, event.sub_index)
                        if ek not in seen_replay_keys:
                            seen_replay_keys.add(ek)
                            engine.advance_stages(attempt, event)
                        break

        if already_succeeded:
            attempt.stages = engine.build_stage_results(attempt)
            pdu = engine.get_pdu_session(attempt)
            # v5: 成功 attempt 必须始终写入 pdu_session，即 NOT_OBSERVED 也要赋值
            if pdu:
                attempt.pdu_session = pdu
            continue

        # 检查成功终点（correlator 未检测到的 NAS 可见路径）
        is_success, evidence_level = engine.check_success(attempt)
        if is_success and attempt.outcome not in (
                AttemptOutcome.EXPLICIT_FAILURE,
                AttemptOutcome.TIMEOUT_FAILURE,
                AttemptOutcome.UE_TERMINATED):
            attempt.outcome = AttemptOutcome.SUCCESS
            attempt.success_evidence_level = evidence_level
            attempt.lifecycle_state = LifecycleState.SUCCEEDED.value
            attempt.current_or_failed_stage = _determine_stage(attempt.flow_type)
            attempt.primary_reason = _make_success_diagnosis(attempt)

        # 填充阶段结果
        attempt.stages = engine.build_stage_results(attempt)

        # 填充 PDU Session 结果（v5: 始终写入，NOT_OBSERVED 也不例外）
        pdu = engine.get_pdu_session(attempt)
        if pdu:
            attempt.pdu_session = pdu

        # 填充证据帧 —— 使用 O(1) 预建精确事件归属索引
        evidence = set(attempt.evidence_frames)
        evidence.update(access_frames_by_attempt.get(attempt.attempt_id, ()))
        attempt.evidence_frames = sorted(evidence)

    # ── 投影结果模型 ──
    for attempt in all_access_attempts:
        _project_attempt_result(attempt)

    # ── 汇总统计 ──
    stats = _compute_stats(all_access_attempts)
    # v12: 孤儿 PDU 事件计数
    stats["orphan_pdu"] = correlator.orphan_pdu_event_count

    # ── 重建立统计 ──
    recovery_success = sum(1 for r in all_recovery_events
                           if r.outcome == RecoveryOutcome.SUCCESS)
    recovery_failure = sum(1 for r in all_recovery_events
                           if r.outcome == RecoveryOutcome.EXPLICIT_FAILURE)
    recovery_incomplete = sum(1 for r in all_recovery_events
                              if r.outcome == RecoveryOutcome.INCOMPLETE)

    elapsed = time.time() - t0

    return AnalysisReport(
        access_attempts=all_access_attempts,
        radio_recovery_events=all_recovery_events,
        frame_ownership=frame_ownership,
        capture=capture,
        config=config,
        total_attempts=stats["total"],
        success_count=stats["success"],
        explicit_failure_count=stats["explicit_failure"],
        timeout_failure_count=stats["timeout"],
        incomplete_count=stats["incomplete"],
        unknown_count=stats["unknown"],
        unclassified_count=stats["unclassified"],
        ue_terminated_count=stats["ue_terminated"],
        radio_recovery_count=len(all_recovery_events),
        recovery_success_count=recovery_success,
        recovery_failure_count=recovery_failure,
        recovery_incomplete_count=recovery_incomplete,
        analysis_time_s=elapsed,
        warnings=warnings,
        failure_reject_count=stats["failure_reject"],
        failure_timeout_count=stats["failure_timeout"],
        failure_terminated_count=stats["failure_ue_terminated"],
        failure_context_release_count=stats["failure_context_release"],
        failure_protocol_count=stats["failure_protocol"],
        failure_capture_incomplete_count=stats["failure_capture_incomplete"],
        failure_other_count=stats["failure_other"],
        failure_total=stats["failure_total"],
        pdu_established_count=stats.get("pdu_established", 0),
        pdu_not_observed_count=stats.get("pdu_not_observed", 0),
        pdu_in_progress_count=stats.get("pdu_in_progress", 0),
        pdu_rejected_count=stats.get("pdu_rejected", 0),
        pdu_ambiguous_count=stats.get("pdu_ambiguous", 0),
        orphan_pdu_event_count=stats.get("orphan_pdu", 0),
        event_ownership=event_ownership,
        bridge_ambiguous_count=correlator.bridge_ambiguous_count,
        bridge_unresolved_count=correlator.bridge_unresolved_count,
        bridge_stats=correlator.bridge_stats,
    )


# ═══════════════════════════════════════════════════════════════════
# 辅助函数
# ═══════════════════════════════════════════════════════════════════

def _assert_unique_ids(access_attempts: list[AccessAttempt],
                        recovery_events: list[RadioRecoveryEvent],
                        warnings: list[str]):
    access_ids: set[str] = set()
    recovery_ids: set[str] = set()
    object_ids: set[int] = set()

    for a in access_attempts:
        if a.attempt_id in access_ids:
            warnings.append(f"重复的接入 ID: {a.attempt_id}")
        access_ids.add(a.attempt_id)
        obj_id = id(a)
        if obj_id in object_ids:
            warnings.append(f"重复的 AccessAttempt 对象: {a.attempt_id}")
        object_ids.add(obj_id)

    for r in recovery_events:
        if r.event_id in recovery_ids:
            warnings.append(f"重复的无线恢复 ID: {r.event_id}")
        recovery_ids.add(r.event_id)
        obj_id = id(r)
        if obj_id in object_ids:
            warnings.append(f"重复的 RadioRecoveryEvent 对象: {r.event_id}")
        object_ids.add(obj_id)

    overlap = access_ids & recovery_ids
    if overlap:
        warnings.append(f"接入 ID 与无线恢复 ID 重叠: {overlap}")


def _classify_from_associated_events(attempt: AccessAttempt,
                                      config: AnalysisConfig) -> FlowType | None:
    """从 attempt 的关联事件中识别流程类型（不使用帧号范围）。"""
    for event in attempt.associated_events:
        ft = classify_flow(event, config)
        if ft:
            return ft
    return None


def _determine_stage(flow_type: FlowType) -> str:
    if flow_type == FlowType.INITIAL_REGISTRATION:
        return "registration_confirm"
    elif flow_type == FlowType.SERVICE_REQUEST:
        return "radio_config_complete"
    elif flow_type == FlowType.RRC_ESTABLISHMENT:
        return "rrc_setup"
    return "unknown"


def _make_success_diagnosis(attempt: AccessAttempt) -> Diagnosis:
    """为成功尝试生成诊断。"""
    level_display = "严格确认（NAS 可见）"
    if attempt.success_evidence_level == "CONTEXT_CONFIRMED_NAS_PROTECTED":
        level_display = "上下文确认（NAS 不可观测）"

    evidence_frames = tuple(sorted(attempt.evidence_frames or []))

    return Diagnosis(
        rule_id=f"SUCCESS_{attempt.flow_type.value.upper()}",
        category="success",
        title=f"{attempt.flow_type.value} 接入成功",
        fact=f"接入成功（{level_display}）。"
             f"起始帧: {attempt.start_frame}，结束帧: {attempt.access_terminal_frame or attempt.end_frame}",
        probable_causes=(),
        confidence=Confidence.HIGH,
        evidence_frames=evidence_frames,
    )


def _compute_stats(attempts: list[AccessAttempt]) -> dict:
    """汇总统计（仅基于 access_attempts，不包含无线恢复事件）。

    统计口径：
    - N = success + failure_total + unclassified
    - 成功率分母 = success + failure_total
    - 重建立失败不计入
    """
    stats = {
        "total": len(attempts),
        "success": 0,
        "explicit_failure": 0,
        "timeout": 0,
        "incomplete": 0,
        "unknown": 0,
        "unclassified": 0,
        "ue_terminated": 0,
        # 失败类别细分
        "failure_reject": 0,
        "failure_timeout": 0,
        "failure_ue_terminated": 0,
        "failure_context_release": 0,
        "failure_protocol": 0,
        "failure_capture_incomplete": 0,
        "failure_other": 0,
        "failure_total": 0,
        # v5: PDU 统计
        "pdu_established": 0,
        "pdu_not_observed": 0,
        "pdu_in_progress": 0,
        "pdu_rejected": 0,
        "pdu_ambiguous": 0,      # v12
        "orphan_pdu": 0,         # v12
    }
    for a in attempts:
        if a.result == "success":
            stats["success"] += 1
            if a.outcome == AttemptOutcome.SUCCESS:
                pass
        elif a.result == "failure":
            cat = a.failure_category
            if cat == "reject":
                stats["failure_reject"] += 1
                stats["explicit_failure"] += 1
            elif cat == "timeout":
                stats["failure_timeout"] += 1
                stats["timeout"] += 1
            elif cat == "ue_terminated":
                stats["failure_ue_terminated"] += 1
                stats["ue_terminated"] += 1
            elif cat == "context_release":
                # v5: 内部兼容，归入 other，不再对外暴露
                stats["failure_other"] += 1
                stats["unknown"] += 1
            elif cat == "protocol":
                stats["failure_protocol"] += 1
                stats["explicit_failure"] += 1
            elif cat == "capture_incomplete":
                stats["failure_capture_incomplete"] += 1
                stats["incomplete"] += 1
            elif cat == "other":
                stats["failure_other"] += 1
                stats["unknown"] += 1
            else:
                stats["failure_other"] += 1
                stats["unknown"] += 1
            stats["failure_total"] += 1
        else:  # unclassified
            stats["unclassified"] += 1

        # v5/v12: PDU 业务面建立成功率统计（仅统计 result=success 的 attempt）
        if a.result == "success":
            pdu = a.pdu_session
            if pdu is not None:
                pdu_status = pdu.status.value if hasattr(pdu.status, 'value') else str(pdu.status)
                if pdu_status == "established":
                    stats["pdu_established"] += 1
                elif pdu_status == "not_observed":
                    stats["pdu_not_observed"] += 1
                elif pdu_status == "in_progress":
                    stats["pdu_in_progress"] += 1
                elif pdu_status == "rejected":
                    stats["pdu_rejected"] += 1
                elif pdu_status == "ambiguous":
                    # V20: ambiguous 投影为 established，计入 PDU 已建立
                    stats["pdu_established"] += 1
            else:
                # pdu_session 为 None（v5 保护：成功 attempt 应始终有 pdu_session）
                stats["pdu_not_observed"] += 1

    return stats
