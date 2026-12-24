"""
access_analysis/flow_rules.py —— 流程状态机（v2）

实现初始注册、Service Request、RRC 建链的成功/失败判定。
增强 PDU 会话四态跟踪（NOT_OBSERVED / IN_PROGRESS / ESTABLISHED / REJECTED）。
支持 Deregistration、Release 等新的 failure 模式。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence, Callable

from .models import (
    SignalEvent, AccessAttempt, FlowType, LifecycleState, AttemptOutcome,
    Confidence, Diagnosis, StageResult,
    PduSessionResult, PduSessionStatus, PduSessionEvidenceGroup,
    SuccessEvidenceLevel, AnalysisConfig,
)


# ═══════════════════════════════════════════════════════════════════
# 消息类型匹配工具
# ═══════════════════════════════════════════════════════════════════

def _has_msg(event: SignalEvent, target: str) -> bool:
    target_n = target.lower().replace(" ", "")
    for mt in event.message_types:
        if mt.lower().replace(" ", "") == target_n:
            return True
    info_n = event.info.lower().replace(" ", "")
    return target_n in info_n


def _has_any(event: SignalEvent, targets: list[str]) -> bool:
    return any(_has_msg(event, t) for t in targets)


# ═══════════════════════════════════════════════════════════════════
# 流程类型识别
# ═══════════════════════════════════════════════════════════════════

def classify_flow(event: SignalEvent, config: AnalysisConfig) -> FlowType | None:
    """根据 NAS 消息识别流程类型。"""
    flows = config.flows

    ir_classifiers = flows.get("initial_registration", {}).get("classifier_any", [])
    if _has_any(event, ir_classifiers):
        return FlowType.INITIAL_REGISTRATION

    sr_classifiers = flows.get("service_request", {}).get("classifier_any", [])
    if _has_any(event, sr_classifiers):
        return FlowType.SERVICE_REQUEST

    return None


# ═══════════════════════════════════════════════════════════════════
# 阶段推进器
# ═══════════════════════════════════════════════════════════════════

@dataclass
class FlowState:
    """单个流程的状态跟踪器。"""
    flow_type: FlowType
    attempts: list[AccessAttempt] = field(default_factory=list)
    completed_stages: set[str] = field(default_factory=set)
    seen_messages: dict[str, list[int]] = field(default_factory=dict)
    stage_results: dict[str, StageResult] = field(default_factory=dict)
    # PDU 会话跟踪
    pdu_status: PduSessionStatus = PduSessionStatus.NOT_OBSERVED
    pdu_request_frame: int | None = None
    pdu_accept_frame: int | None = None
    pdu_reject_frame: int | None = None
    pdu_completion_frame: int | None = None
    pdu_cause: str | None = None

    # 成功判定
    nas_visible_accept: bool = False
    nas_visible_complete: bool = False
    context_confirmed: bool = False

    def record_message(self, msg: str, frame: int):
        if msg not in self.seen_messages:
            self.seen_messages[msg] = []
        self.seen_messages[msg].append(frame)

    def has_message(self, msg: str) -> bool:
        return msg in self.seen_messages


# ═══════════════════════════════════════════════════════════════════
# 阶段名称中英文映射（本地副本，避免循环导入）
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


# ═══════════════════════════════════════════════════════════════════
# 阶段定义
# ═══════════════════════════════════════════════════════════════════

_RRC_ESTABLISHMENT_STAGES = {
    "rrc_setup": ["RRC Setup", "RRC Setup Complete"],
}

_INITIAL_REG_STAGES = {
    "rrc_setup": ["RRC Setup", "RRC Setup Complete"],
    "registration_upload": ["InitialUEMessage"],
    "identity_identification": ["Identity Request", "Identity Response"],
    "authentication": ["Authentication Request", "Authentication Response"],
    "security_mode": ["Security Mode Command", "Security Mode Complete"],
    "context_setup": ["InitialContextSetupRequest", "RRC Reconfiguration Complete",
                      "InitialContextSetupResponse"],
    "registration_confirm": ["Registration accept", "Registration complete"],
}

_SERVICE_REQ_STAGES = {
    "rrc_setup": ["RRC Setup", "RRC Setup Complete"],
    "service_request_upload": ["InitialUEMessage"],
    "context_recovery": ["InitialContextSetupRequest"],
    "radio_config_complete": ["RRC Reconfiguration Complete", "InitialContextSetupResponse"],
}


# ═══════════════════════════════════════════════════════════════════
# 状态机引擎
# ═══════════════════════════════════════════════════════════════════

class FlowRuleEngine:
    """流程规则引擎：推进已完成阶段、检测成功终点、PDU 四态跟踪。"""

    def __init__(self, config: AnalysisConfig):
        self.config = config
        self._states: dict[str, FlowState] = {}

    def get_or_create_state(self, attempt: AccessAttempt) -> FlowState:
        if attempt.attempt_id not in self._states:
            self._states[attempt.attempt_id] = FlowState(
                flow_type=attempt.flow_type,
            )
        return self._states[attempt.attempt_id]

    def advance_stages(self, attempt: AccessAttempt, event: SignalEvent):
        """根据 event 推进 attempt 的已完成阶段。"""
        state = self.get_or_create_state(attempt)
        flow_type = attempt.flow_type

        # 记录所有消息
        for msg in event.message_types:
            state.record_message(msg, event.frame)

        # 根据流程类型推进阶段
        if flow_type == FlowType.INITIAL_REGISTRATION:
            self._advance_initial_reg(attempt, event, state)
        elif flow_type == FlowType.SERVICE_REQUEST:
            self._advance_service_req(attempt, event, state)
        elif flow_type == FlowType.RRC_ESTABLISHMENT:
            self._advance_rrc_est(attempt, event, state)

        # PDU Session 四态跟踪
        self._check_pdu_session(event, state)

    def _advance_rrc_est(self, attempt: AccessAttempt, event: SignalEvent,
                          state: FlowState):
        """推进 RRC 建链阶段。"""
        if _has_msg(event, "RRC Setup"):
            state.completed_stages.add("rrc_setup")
            state.stage_results["rrc_setup"] = StageResult(
                stage_name="rrc_setup", status="complete",
                evidence_frames=[event.frame],
            )

    def _advance_initial_reg(self, attempt: AccessAttempt, event: SignalEvent,
                              state: FlowState):
        """推进初始注册的阶段。"""
        if _has_msg(event, "RRC Setup Complete"):
            state.completed_stages.add("rrc_setup")
            state.stage_results["rrc_setup"] = StageResult(
                stage_name="rrc_setup", status="complete",
                evidence_frames=[event.frame],
            )

        if _has_msg(event, "InitialUEMessage") and _has_msg(event, "Registration request"):
            state.completed_stages.add("registration_upload")
            state.stage_results["registration_upload"] = StageResult(
                stage_name="registration_upload", status="complete",
                evidence_frames=[event.frame],
            )

        # 身份识别（拆分自 authentication_and_nas_security）
        if _has_msg(event, "Identity Request"):
            if "identity_identification" not in state.stage_results:
                state.stage_results["identity_identification"] = StageResult(
                    stage_name="identity_identification", status="in_progress",
                    evidence_frames=[event.frame],
                    waiting_for="Identity Response",
                )
        if _has_msg(event, "Identity Response"):
            state.completed_stages.add("identity_identification")
            state.stage_results["identity_identification"] = StageResult(
                stage_name="identity_identification", status="complete",
                evidence_frames=[event.frame],
            )

        # 鉴权（拆分自 authentication_and_nas_security）
        if _has_msg(event, "Authentication request"):
            if "authentication" not in state.stage_results:
                state.stage_results["authentication"] = StageResult(
                    stage_name="authentication", status="in_progress",
                    evidence_frames=[event.frame],
                    waiting_for="Authentication Response",
                )
        if _has_msg(event, "Authentication response"):
            state.completed_stages.add("authentication")
            state.stage_results["authentication"] = StageResult(
                stage_name="authentication", status="complete",
                evidence_frames=[event.frame],
            )

        # 安全模式保护（拆分自 authentication_and_nas_security，支持配对）
        if _has_msg(event, "Security mode command"):
            # 记录最后一次 Security Mode Command
            if "security_mode" not in state.stage_results:
                state.stage_results["security_mode"] = StageResult(
                    stage_name="security_mode", status="in_progress",
                    evidence_frames=[event.frame],
                    waiting_for="Security Mode Complete",
                )
            else:
                # 新的 Command 出现，重置状态为 in_progress（配对逻辑）
                sr = state.stage_results["security_mode"]
                if sr.status == "complete":
                    # 之前已完成，现在新的 Command 意味着需要重新配对
                    state.completed_stages.discard("security_mode")
                    state.stage_results["security_mode"] = StageResult(
                        stage_name="security_mode", status="in_progress",
                        evidence_frames=sr.evidence_frames + [event.frame],
                        waiting_for="Security Mode Complete",
                    )
                else:
                    sr.evidence_frames.append(event.frame)

        if _has_msg(event, "Security mode complete"):
            # 只在有对应 Command 时标记完成
            if "security_mode" in state.stage_results:
                sr = state.stage_results["security_mode"]
                if sr.status == "in_progress":
                    # 收到 Complete，与最后的 Command 配对
                    state.completed_stages.add("security_mode")
                    state.stage_results["security_mode"] = StageResult(
                        stage_name="security_mode", status="complete",
                        evidence_frames=sr.evidence_frames + [event.frame],
                    )
            else:
                # 没有前置 Command 但有 Complete，视为不可观测
                pass

        if _has_msg(event, "Registration accept"):
            state.nas_visible_accept = True

        if _has_msg(event, "Registration complete"):
            state.nas_visible_complete = True

        if (_has_msg(event, "InitialContextSetupResponse")
                and _has_msg(event, "RRC Reconfiguration Complete")):
            state.completed_stages.add("context_setup")
            state.stage_results["context_setup"] = StageResult(
                stage_name="context_setup", status="complete",
                evidence_frames=[event.frame],
            )
        elif _has_msg(event, "InitialContextSetupResponse"):
            if "context_setup" not in state.completed_stages:
                if state.has_message("RRC Reconfiguration Complete"):
                    state.completed_stages.add("context_setup")
                    state.stage_results["context_setup"] = StageResult(
                        stage_name="context_setup", status="complete",
                        evidence_frames=[event.frame],
                    )

        if state.nas_visible_accept and state.nas_visible_complete:
            state.completed_stages.add("registration_confirm")
            state.stage_results["registration_confirm"] = StageResult(
                stage_name="registration_confirm", status="complete",
                evidence_frames=[event.frame],
            )

    def _advance_service_req(self, attempt: AccessAttempt, event: SignalEvent,
                              state: FlowState):
        """推进 Service Request 的阶段。"""
        if _has_msg(event, "RRC Setup Complete"):
            state.completed_stages.add("rrc_setup")
            state.stage_results["rrc_setup"] = StageResult(
                stage_name="rrc_setup", status="complete",
                evidence_frames=[event.frame],
            )

        if _has_msg(event, "InitialUEMessage") and _has_msg(event, "Service request"):
            state.completed_stages.add("service_request_upload")
            state.stage_results["service_request_upload"] = StageResult(
                stage_name="service_request_upload", status="complete",
                evidence_frames=[event.frame],
            )

        if _has_msg(event, "Service accept"):
            state.nas_visible_accept = True

        if _has_msg(event, "InitialContextSetupRequest"):
            state.completed_stages.add("context_recovery")
            state.stage_results["context_recovery"] = StageResult(
                stage_name="context_recovery", status="complete",
                evidence_frames=[event.frame],
            )

        if _has_msg(event, "InitialContextSetupResponse"):
            if state.has_message("RRC Reconfiguration Complete"):
                state.completed_stages.add("radio_config_complete")
                state.stage_results["radio_config_complete"] = StageResult(
                    stage_name="radio_config_complete", status="complete",
                    evidence_frames=[event.frame],
                )

        if (_has_msg(event, "RRC Reconfiguration Complete")
                and state.has_message("InitialContextSetupResponse")):
            state.completed_stages.add("radio_config_complete")
            state.stage_results["radio_config_complete"] = StageResult(
                stage_name="radio_config_complete", status="complete",
                evidence_frames=[event.frame],
            )

    def _check_pdu_session(self, event: SignalEvent, state: FlowState):
        """PDU 会话原始事件记录（v13：降级为仅记录，不做状态判定）。

        PDU 最终结论只由 correlator 的聚合结果（_build_pdu_result）产生。
        本方法只记录观察到哪些 PDU 消息，供诊断展示使用。
        原先的单值 pdu_status 判定已被移除。
        """
        if _has_msg(event, "PDU session establishment request"):
            if state.pdu_request_frame is None:
                state.pdu_request_frame = event.frame
            # 记录所有 Request 帧
            if "PDU session establishment request" not in state.seen_messages:
                state.seen_messages["PDU session establishment request"] = []
            state.seen_messages["PDU session establishment request"].append(event.frame)
        elif _has_msg(event, "PDU session establishment accept"):
            if state.pdu_accept_frame is None:
                state.pdu_accept_frame = event.frame
            if "PDU session establishment accept" not in state.seen_messages:
                state.seen_messages["PDU session establishment accept"] = []
            state.seen_messages["PDU session establishment accept"].append(event.frame)
        elif _has_msg(event, "PDU session establishment reject"):
            if state.pdu_reject_frame is None:
                state.pdu_reject_frame = event.frame
            if "PDU session establishment reject" not in state.seen_messages:
                state.seen_messages["PDU session establishment reject"] = []
            state.seen_messages["PDU session establishment reject"].append(event.frame)

    # ---- 成功终点判定（事后检查） ----

    def check_initial_reg_success(self, attempt: AccessAttempt,
                                   state: FlowState) -> tuple[bool, str | None]:
        required_for_strict = {"RRC Setup Complete", "Registration accept",
                               "Registration complete", "RRC Reconfiguration Complete",
                               "InitialContextSetupResponse"}
        required_for_context = {"RRC Setup Complete", "InitialUEMessage",
                                "InitialContextSetupRequest",
                                "RRC Reconfiguration Complete",
                                "InitialContextSetupResponse"}

        if required_for_strict.issubset(state.seen_messages.keys()):
            return True, SuccessEvidenceLevel.STRICT_NAS_VISIBLE.value
        if required_for_context.issubset(state.seen_messages.keys()):
            return True, SuccessEvidenceLevel.CONTEXT_CONFIRMED_NAS_PROTECTED.value
        return False, None

    def check_service_req_success(self, attempt: AccessAttempt,
                                   state: FlowState) -> tuple[bool, str | None]:
        required_for_strict = {"RRC Setup Complete", "Service accept",
                               "RRC Reconfiguration Complete",
                               "InitialContextSetupResponse"}
        required_for_context = {"RRC Setup Complete", "InitialUEMessage",
                                "InitialContextSetupRequest",
                                "RRC Reconfiguration Complete",
                                "InitialContextSetupResponse"}

        if required_for_strict.issubset(state.seen_messages.keys()):
            return True, SuccessEvidenceLevel.STRICT_NAS_VISIBLE.value
        if required_for_context.issubset(state.seen_messages.keys()):
            return True, SuccessEvidenceLevel.CONTEXT_CONFIRMED_NAS_PROTECTED.value
        return False, None

    def check_success(self, attempt: AccessAttempt) -> tuple[bool, str | None]:
        """统一的成功终点检查。"""
        state = self._states.get(attempt.attempt_id)
        if not state:
            return False, None

        if attempt.lifecycle_state == LifecycleState.SUCCEEDED.value:
            if attempt.success_evidence_level:
                return True, attempt.success_evidence_level

        if attempt.flow_type == FlowType.INITIAL_REGISTRATION:
            return self.check_initial_reg_success(attempt, state)
        elif attempt.flow_type == FlowType.SERVICE_REQUEST:
            return self.check_service_req_success(attempt, state)

        return False, None

    # ---- 结果组装 ----

    def build_stage_results(self, attempt: AccessAttempt) -> list[StageResult]:
        """生成所有阶段的检查结果列表。

        关键修复：只有阶段所定义的全部必要条件已满足时才是 COMPLETE。
        NAS 加密后 Registration complete 不可见时显示 NOT_OBSERVABLE。
        """
        state = self._states.get(attempt.attempt_id)
        if not state:
            return []

        if attempt.flow_type == FlowType.INITIAL_REGISTRATION:
            stage_defs = _INITIAL_REG_STAGES
        elif attempt.flow_type == FlowType.SERVICE_REQUEST:
            stage_defs = _SERVICE_REQ_STAGES
        elif attempt.flow_type == FlowType.RRC_ESTABLISHMENT:
            stage_defs = _RRC_ESTABLISHMENT_STAGES
        else:
            return []

        is_failed = attempt.outcome not in (
            AttemptOutcome.SUCCESS, AttemptOutcome.UNKNOWN)

        results = []
        for stage_name, required_msgs in stage_defs.items():
            if stage_name in state.stage_results:
                sr = state.stage_results[stage_name]
                # 如果尝试失败且这是当前失败阶段，标记为 failed
                if is_failed and stage_name == attempt.current_or_failed_stage:
                    sr.status = "failed"
                results.append(sr)
            else:
                missing = [m for m in required_msgs if m not in state.seen_messages]
                all_present = len(missing) == 0

                if all_present:
                    status = "complete"
                elif len(missing) < len(required_msgs):
                    status = "in_progress"
                    # 确定等待消息
                    waiting = missing[0] if missing else ""
                else:
                    status = "not_reached"
                    waiting = ""

                # 注册确认特殊处理：NAS 加密后不可观测
                if stage_name == "registration_confirm":
                    if not all_present and not state.nas_visible_complete:
                        if state.nas_visible_accept or state.context_confirmed:
                            status = "not_observable"

                sr = StageResult(
                    stage_name=stage_name,
                    status=status,
                    completed=all_present,
                    missing_messages=missing,
                    waiting_for=(missing[0] if missing and status == "in_progress" else ""),
                )
                results.append(sr)

        # 标记失败阶段的最终状态
        if is_failed and attempt.current_or_failed_stage:
            failed_stage = attempt.current_or_failed_stage
            for sr in results:
                if sr.stage_name == failed_stage:
                    sr.status = "failed"
                    break

        # ── "未出现" 投影 ──
        # 规则：当某个阶段为 not_reached，但其逻辑后的至少一个阶段
        # 已出现 in_progress/complete/failed/not_observable，则显示为"未出现"
        active_statuses = {"in_progress", "complete", "failed", "not_observable"}
        stage_names_in_order = [s.stage_name for s in results]

        for i, sr in enumerate(results):
            if sr.status == "not_reached":
                # 检查后面的阶段是否有活跃的
                later_active = any(
                    results[j].status in active_statuses
                    for j in range(i + 1, len(results))
                )
                if later_active:
                    sr.display_status = "not_appeared"
                    # 生成说明
                    later_stages = [
                        _STAGE_CN.get(results[j].stage_name, results[j].stage_name)
                        for j in range(i + 1, len(results))
                        if results[j].status in active_statuses
                    ]
                    if later_stages:
                        sr.notes = f"后续已进入{'/'.join(later_stages)}，当前抓包未观察到{_STAGE_CN.get(sr.stage_name, sr.stage_name)}交互"

        return results

    def get_pdu_session(self, attempt: AccessAttempt) -> PduSessionResult | None:
        """获取 PDU 会话结果（v13：只返回 correlator 的结果）。

        correlator 已通过 _build_pdu_result() 产生完整的逻辑会话聚合结果。
        本方法不再独立产生单值 PDU 状态判定。
        """
        # 优先使用 correlator 构建的结果
        if attempt.pdu_session is not None:
            return attempt.pdu_session

        # 回退：从 flow state 获取原始帧号（仅用于兼容旧逻辑）
        state = self._states.get(attempt.attempt_id)
        if not state:
            return None

        # v13: 只返回原始观察帧，不做状态判定
        evidence_frames = [
            f for f in [state.pdu_request_frame,
                        state.pdu_accept_frame,
                        state.pdu_reject_frame]
            if f is not None
        ]

        if not evidence_frames:
            return PduSessionResult(
                status=PduSessionStatus.NOT_OBSERVED,
                outcome=AttemptOutcome.UNKNOWN,
                match_summary="未观察到 PDU 会话消息",
            )

        # 回退：只记录帧号，状态由 correlator 决定
        return PduSessionResult(
            status=PduSessionStatus.NOT_OBSERVED,
            outcome=AttemptOutcome.UNKNOWN,
            request_frame=state.pdu_request_frame,
            accept_frame=state.pdu_accept_frame,
            reject_frame=state.pdu_reject_frame,
            evidence_frames=evidence_frames,
            match_summary="PDU 会话结论由 correlator 聚合产生",
        )
