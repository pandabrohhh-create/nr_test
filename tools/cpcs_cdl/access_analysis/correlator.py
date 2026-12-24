"""
access_analysis/correlator.py —— UE 关联、跨 F1/NG 桥接、重传合并、尝试切分（v2）

核心职责：
1. 按 RRC Setup Request 创建候选尝试
2. MSG3 重传 vs 重试判定（MSG4 后同 UE MSG3 = 新 attempt）
3. 用 5 个优先级关联后续信令到尝试
4. F1AP -> NGAP 桥接
5. 阶段定时器：MSG3→MSG4、MSG4→MSG5、InitialUEMessage、鉴权、安全、重配
6. 即时成功判定 + 冻结 access terminal
7. 精确 UE 匹配用于所有显式失败（不再用纯时间窗口）
8. RRC 重建独立跟踪（RadioRecoveryEvent，不计入接入统计）
9. UE 主动注销 → UE_TERMINATED
10. Release before success → 上下文提前释放
11. cause_mapper 集成
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Sequence, Optional

from .models import (
    SignalEvent, AccessAttempt, FlowType, LifecycleState, Confidence,
    AttemptOutcome, RecoveryOutcome, RecoveryState, Diagnosis, StageResult,
    PduSessionResult, PduSessionStatus, PduMessageEvidence,
    PduSessionEvidenceGroup, AccessIdentity, AmbiguityReason,
    RadioRecoveryEvent, CaptureMetadata, AnalysisConfig, ProtocolCause,
    ReleaseTransaction, ReleaseState,
    LogicalPduSession, ResourceEvidence, PduResourceStatus,
)
from .cause_mapper import (
    map_5gmm_cause, map_5gsm_cause, map_ngap_cause, map_f1ap_cause,
)


# ═══════════════════════════════════════════════════════════════════
# UE 关联键
# ═══════════════════════════════════════════════════════════════════

@dataclass
class UeKey:
    """UE 关联键（可哈希，用于字典）。"""
    f1_cu_ue_id: str | None = None
    f1_du_ue_id: str | None = None
    ran_ue_ngap_id: str | None = None
    amf_ue_ngap_id: str | None = None
    rrc_initial_ue_id: str | None = None
    nas_5g_tmsi: str | None = None
    sctp_assoc_index: int | None = None
    sctp_stream_id: int | None = None
    f1_du_context: str | None = None

    def is_empty(self) -> bool:
        return not any([
            self.f1_cu_ue_id, self.f1_du_ue_id,
            self.ran_ue_ngap_id, self.amf_ue_ngap_id,
            self.rrc_initial_ue_id, self.nas_5g_tmsi,
        ])

    def has_sctp_pair(self) -> bool:
        return self.sctp_assoc_index is not None and self.sctp_stream_id is not None

    def priority(self) -> int:
        if self.f1_cu_ue_id or self.f1_du_ue_id:
            return 1
        if self.ran_ue_ngap_id or self.amf_ue_ngap_id:
            return 2
        if self.rrc_initial_ue_id or self.nas_5g_tmsi:
            return 3
        if self.has_sctp_pair():
            return 4
        return 5

    def matches_exact(self, other: "UeKey") -> bool:
        if self.f1_cu_ue_id and other.f1_cu_ue_id and self.f1_cu_ue_id == other.f1_cu_ue_id:
            if not _f1_du_context_conflicts(self.f1_du_context, other.f1_du_context):
                return True
        if self.f1_du_ue_id and other.f1_du_ue_id and self.f1_du_ue_id == other.f1_du_ue_id:
            if not _f1_du_context_conflicts(self.f1_du_context, other.f1_du_context):
                return True
        if self.ran_ue_ngap_id and other.ran_ue_ngap_id and self.ran_ue_ngap_id == other.ran_ue_ngap_id:
            return True
        if self.amf_ue_ngap_id and other.amf_ue_ngap_id and self.amf_ue_ngap_id == other.amf_ue_ngap_id:
            return True
        if self.rrc_initial_ue_id and other.rrc_initial_ue_id and self.rrc_initial_ue_id == other.rrc_initial_ue_id:
            return True
        if self.nas_5g_tmsi and other.nas_5g_tmsi and self.nas_5g_tmsi == other.nas_5g_tmsi:
            return True
        return False

    def matches_sctp(self, other: "UeKey") -> bool:
        if (self.sctp_assoc_index is not None and other.sctp_assoc_index is not None
                and self.sctp_assoc_index == other.sctp_assoc_index
                and self.sctp_stream_id is not None and other.sctp_stream_id is not None
                and self.sctp_stream_id == other.sctp_stream_id):
            return True
        return False


_UNSET = object()


def _f1_du_context_conflicts(ctx1: str | None, ctx2: str | None) -> bool:
    return bool(ctx1 and ctx2 and ctx1 != ctx2)


def _has_transport_meta(event: SignalEvent) -> bool:
    return (
        event.sctp_assoc_index is not None
        or event.sctp_data_stream_id is not None
        or event.sctp_src_port is not None
        or event.sctp_dst_port is not None
    )


def _extract_f1_du_context(event: SignalEvent) -> str | None:
    """为 F1 接口本地标识构造可验证的 DU 上下文键（优先有效 sctp_assoc_index，占位时回退无序端点对）。"""
    if not (event.f1_du_ue_id or event.f1_cu_ue_id):
        return None
    assoc = event.sctp_assoc_index
    if assoc is not None and assoc not in _UNKNOWN_SCTP_ASSOCS:
        return f"assoc:{assoc}"
    src_ip, dst_ip = event.src_ip, event.dst_ip
    if src_ip and dst_ip and src_ip != "—" and dst_ip != "—":
        sp, dp = event.sctp_src_port, event.sctp_dst_port
        if sp is not None and dp is not None:
            if (src_ip, sp) <= (dst_ip, dp):
                return f"ep:{src_ip}:{sp}<->{dst_ip}:{dp}"
            return f"ep:{dst_ip}:{dp}<->{src_ip}:{sp}"
        return f"ip:{src_ip}<->{dst_ip}" if src_ip <= dst_ip else f"ip:{dst_ip}<->{src_ip}"
    return None


def _extract_ue_key(event: SignalEvent) -> UeKey:
    return UeKey(
        f1_cu_ue_id=event.f1_cu_ue_id,
        f1_du_ue_id=event.f1_du_ue_id,
        ran_ue_ngap_id=event.ran_ue_ngap_id,
        amf_ue_ngap_id=event.amf_ue_ngap_id,
        rrc_initial_ue_id=event.rrc_initial_ue_id,
        nas_5g_tmsi=event.nas_5g_tmsi,
        sctp_assoc_index=event.sctp_assoc_index,
        sctp_stream_id=event.sctp_data_stream_id,
        f1_du_context=_extract_f1_du_context(event),
    )


def _max_confidence(a: Confidence, b: Confidence) -> Confidence:
    return a if a.order >= b.order else b


def _has_strong_ue_key(ue_key: UeKey) -> bool:
    """P0-2: 检查 UeKey 是否包含强身份标识（F1/NGAP UE ID）。

    强身份可跨软窗口进行 PDU 匹配；弱身份（仅 RRC/TMSI）只能在软窗口内匹配。
    """
    return bool(
        ue_key.f1_cu_ue_id
        or ue_key.f1_du_ue_id
        or ue_key.ran_ue_ngap_id
        or ue_key.amf_ue_ngap_id
    )


# ═══════════════════════════════════════════════════════════════════
# 消息匹配工具
# ═══════════════════════════════════════════════════════════════════

_UNKNOWN_SCTP_ASSOCS = frozenset({65535, -1})
_STRONG_KEY_ATTRS = ("f1_cu_ue_id", "f1_du_ue_id", "ran_ue_ngap_id", "amf_ue_ngap_id")


def _event_key(event: SignalEvent) -> tuple[int, int]:
    return (event.frame, event.sub_index)


def _ownership_role_priority(fo) -> int:
    if fo.role == "failure_terminal":
        return 6
    if fo.role == "success_terminal":
        return 5
    if fo.role == "start":
        return 4
    if fo.owner_kind == "release_cleanup" or fo.role == "release_cleanup":
        return 3
    if fo.role == "evidence":
        return 2
    return 1


def _nas_request_class(event: SignalEvent) -> str | None:
    if _has_message_type(event, "Registration request") or event.nas_mm_type == 0x41:
        return "registration"
    if _has_message_type(event, "Service request") or event.nas_mm_type == 0x4C:
        return "service"
    return None


_NORM_STR_CACHE: dict[str, str] = {}
_NORM_MT_CACHE: dict[tuple[str, ...], frozenset[str]] = {}


def _norm_msg_set(mts: tuple[str, ...]) -> frozenset[str]:
    cached = _NORM_MT_CACHE.get(mts)
    if cached is not None:
        return cached
    res = frozenset(m.lower().replace(" ", "") for m in mts)
    if len(_NORM_MT_CACHE) < 4096:
        _NORM_MT_CACHE[mts] = res
    return res


def _has_message_type(event: SignalEvent, target: str) -> bool:
    t = _NORM_STR_CACHE.get(target)
    if t is None:
        t = target.lower().replace(" ", "")
        if len(_NORM_STR_CACHE) < 1024:
            _NORM_STR_CACHE[target] = t
    return t in _norm_msg_set(event.message_types)


def _has_any_message(event: SignalEvent, targets: list[str]) -> bool:
    mt_set = _norm_msg_set(event.message_types)
    for target in targets:
        t = _NORM_STR_CACHE.get(target)
        if t is None:
            t = target.lower().replace(" ", "")
            if len(_NORM_STR_CACHE) < 1024:
                _NORM_STR_CACHE[target] = t
        if t in mt_set:
            return True
    return False


def _find_protocol_cause(event: SignalEvent, protocol: str) -> ProtocolCause | None:
    """从 event 中查找指定协议的 cause。"""
    for pc in event.protocol_causes:
        if pc.protocol.lower() == protocol.lower():
            return pc
    return None


def _map_cause_to_text(event: SignalEvent) -> str | None:
    """从 event 提取协议 cause 并映射为可读文本。"""
    # 优先 NGAP cause
    ngap_cause = _find_protocol_cause(event, "ngap")
    if ngap_cause and ngap_cause.cause_value is not None:
        return map_ngap_cause(ngap_cause.cause_group, ngap_cause.cause_value)
    # 其次 F1AP cause
    f1ap_cause = _find_protocol_cause(event, "f1ap")
    if f1ap_cause and f1ap_cause.cause_value is not None:
        return map_f1ap_cause(f1ap_cause.cause_group, f1ap_cause.cause_value)
    # NAS 5GMM cause
    if event.nas_5gmm_cause is not None:
        return map_5gmm_cause(event.nas_5gmm_cause)
    # NAS 5GSM cause
    if event.nas_5gsm_cause is not None:
        return map_5gsm_cause(event.nas_5gsm_cause)
    return None


def _is_deregistration_ue_originating(event: SignalEvent) -> bool:
    """判断是否为 UE 发起的 Deregistration request。"""
    if not _has_message_type(event, "Deregistration request"):
        return False
    info_lower = event.info.lower()
    # 检查 info 中是否有 "UE originating" 标记
    if "ue originating" in info_lower or "ue_originating" in info_lower:
        return True
    # 检查方向
    if "UE" in event.direction and "gNB" in event.direction:
        return True
    return False


# ═══════════════════════════════════════════════════════════════════
# 活跃尝试（内部状态）
# ═══════════════════════════════════════════════════════════════════

class _ActiveAttempt:
    """接入分析过程中的活跃尝试（非公开模型）。

    P0-2: generation 在创建时冻结，保证所有 PDU 证据和结果引用不可变编号。
    """

    def __init__(
        self,
        attempt_id: str,
        flow_type: FlowType,
        ue_key: str,
        correlation_confidence: Confidence,
        start_frame: int,
        start_time: float,
        end_frame: int,
        end_time: float,
        events: list[SignalEvent],
        ue_keys: list[UeKey],
        generation: int = 0,
    ):
        self.attempt_id = attempt_id
        self.generation = generation           # P0-2: 创建时冻结的不可变编号
        self.flow_type = flow_type
        self.ue_key = ue_key
        self.correlation_confidence = correlation_confidence
        self.start_frame = start_frame         # 接入起始帧
        self.start_time = start_time
        self.end_frame = end_frame
        self.end_time = end_time
        self.events = events
        self.ue_keys = ue_keys
        self.last_event_time = end_time
        self.current_stage = "rrc_setup"
        self.completed_stages: list[str] = []
        self.lifecycle = LifecycleState.PENDING_RRC
        # 成功证据跟踪
        self._seen_reconfig_complete = False
        self._seen_context_setup_response = False
        # MSG3/MSG4/MSG5 跟踪
        self._seen_msg4 = False          # 已见 RRC Setup (MSG4)
        self._seen_msg5 = False          # 已见 RRC Setup Complete (MSG5)
        self._msg4_frame: int | None = None
        self._msg5_frame: int | None = None
        # 接入终点（冻结）
        self._access_terminal_frame: int | None = None
        self._access_terminal_time: float | None = None
        # PDU 观察期事件（成功后的后续帧）
        self._post_access_events: list[SignalEvent] = []
        self._pdu_observation_end_frame: int | None = None
        # PendingExpectation 跟踪（Release 优先级判定）
        self._seen_identity_request = False
        self._seen_identity_response = False
        self._seen_auth_request = False
        self._seen_auth_response = False
        self._seen_security_mode_command = False
        self._seen_security_mode_complete = False
        self._last_security_mode_command_frame: int | None = None
        self._security_complete_after_last_cmd = False  # 最后一个 command 后有对应的 complete
        self._seen_rrc_reconfig = False
        self._seen_rrc_reconfig_complete = False
        self._seen_initial_context_setup_request = False
        # v7: Paging 跟踪
        self._seen_paging = False
        self._paging_frame: int | None = None
        # v2.1: 合并后的已知标识集合（O(1) 冲突校验、分桶索引与 DU 上下文隔离）
        self._known_f1_cu: set[str] = set()
        self._known_f1_du: set[str] = set()
        self._known_f1_du_ctx: set[str] = set()
        self._known_f1_du_scoped: set[tuple[str | None, str]] = set()
        self._known_ran: set[str] = set()
        self._known_amf: set[str] = set()
        self._known_rrc_init: set[str] = set()
        self._known_nas_tmsi: set[str] = set()
        for k in ue_keys:
            if k.f1_cu_ue_id:
                self._known_f1_cu.add(k.f1_cu_ue_id)
            if k.f1_du_ue_id:
                self._known_f1_du.add(k.f1_du_ue_id)
                self._known_f1_du_scoped.add((k.f1_du_context, k.f1_du_ue_id))
            if k.f1_du_context:
                self._known_f1_du_ctx.add(k.f1_du_context)
            if k.ran_ue_ngap_id:
                self._known_ran.add(k.ran_ue_ngap_id)
            if k.amf_ue_ngap_id:
                self._known_amf.add(k.amf_ue_ngap_id)
            if k.rrc_initial_ue_id:
                self._known_rrc_init.add(k.rrc_initial_ue_id)
            if k.nas_5g_tmsi:
                self._known_nas_tmsi.add(k.nas_5g_tmsi)
        # v2.1: MSG3/MSG5 桥接上下文与代际封存状态
        first_ev = events[0] if events else None
        self._msg3_est_cause: str | None = first_ev.rrc_establishment_cause if first_ev else None
        self._msg3_nr_cgi: str | None = first_ev.nr_cgi if first_ev else None
        self._msg5_time: float | None = None
        self._msg5_event_key: tuple[int, int] | None = None
        self._msg5_nas_digest: str | None = None
        self._msg5_nas_tmsi: str | None = None
        self._msg5_nas_class: str | None = None
        self._msg5_est_cause: str | None = None
        self._msg5_nr_cgi: str | None = None
        self._bridge_evidence: str = ""
        self._seen_nas_accept: bool = False
        self._access_terminal_event_key: tuple[int, int] | None = None
        self._terminal_event: SignalEvent | None = None
        self._sealed: bool = False
        self._generation_end_event_key: tuple[int, int] | None = None
        self._c_rnti: str = ""
        self._imsi: str = ""
        for ev in events:
            if ev.c_rnti and not self._c_rnti:
                self._c_rnti = ev.c_rnti
            if ev.imsi and not self._imsi:
                self._imsi = ev.imsi

    @property
    def seen_msg4(self) -> bool:
        return self._seen_msg4

    @property
    def seen_msg5(self) -> bool:
        return self._seen_msg5

    def is_retransmission(self, event: SignalEvent, window: float) -> bool:
        """判断 event 是否为此尝试的 MSG3 重传（非重试）。

        关键规则：
        - 仅限同一未完成代（PENDING_RRC、未见 MSG4、时间窗口内）
        - 必须 RRC Initial ID 相同且不与已有 DU/CU 上下文冲突
        - 严禁放宽为“或 F1 DU 相同”
        """
        if not _has_message_type(event, "RRC Setup Request"):
            return False
        if self._seen_msg4 or self.lifecycle != LifecycleState.PENDING_RRC:
            return False
        ue_key = _extract_ue_key(event)
        if not ue_key.rrc_initial_ue_id or ue_key.rrc_initial_ue_id not in self._known_rrc_init:
            return False
        if ue_key.f1_du_context and self._known_f1_du_ctx and ue_key.f1_du_context not in self._known_f1_du_ctx:
            return False
        if ue_key.f1_du_ue_id and self._known_f1_du and ue_key.f1_du_ue_id not in self._known_f1_du:
            return False
        if ue_key.f1_cu_ue_id and self._known_f1_cu and ue_key.f1_cu_ue_id not in self._known_f1_cu:
            return False
        return abs(event.epoch_time - self.start_time) <= window

    def contains_event_in_window(self, event: SignalEvent, window: float) -> bool:
        return abs(event.epoch_time - self.last_event_time) <= window

    def can_advance_to_in_progress(self) -> bool:
        return self.lifecycle == LifecycleState.PENDING_RRC

    def advance_to_in_progress(self):
        if self.lifecycle == LifecycleState.PENDING_RRC:
            self.lifecycle = LifecycleState.IN_PROGRESS

    def freeze_access_terminal(self, frame: int, epoch_time: float, sub_index: int = 0):
        """冻结接入终点（成功或失败时调用一次），同时冻结精确事件键 (frame, sub_index)。"""
        if self._access_terminal_frame is None:
            self._access_terminal_frame = frame
            self._access_terminal_time = epoch_time
            self._access_terminal_event_key = (frame, sub_index)

    def add_post_access_event(self, event: SignalEvent):
        """添加接入成功后的观察期事件（用于 PDU 分析）。"""
        self._post_access_events.append(event)

    def finalize(
        self,
        outcome: AttemptOutcome,
        failure_event: SignalEvent | None,
        diagnosis: Diagnosis,
        failed_stage: str,
    ) -> AccessAttempt:
        """创建最终的 AccessAttempt 结果。"""
        terminal_frame = (self._access_terminal_frame
                          or (failure_event.frame if failure_event else self.end_frame))
        terminal_time = (self._access_terminal_time
                         or (failure_event.epoch_time if failure_event else self.end_time))
        return AccessAttempt(
            attempt_id=self.attempt_id,
            flow_type=self.flow_type,
            ue_key=self._make_ue_key_str(),
            correlation_confidence=self.correlation_confidence,
            start_frame=self.start_frame,
            end_frame=terminal_frame,
            start_time=self.start_time,
            end_time=terminal_time,
            outcome=outcome,
            lifecycle_state=self.lifecycle.value,
            success_evidence_level=None,
            analysis_scope=self.flow_type.value,
            current_or_failed_stage=failed_stage,
            failure_frame=failure_event.frame if failure_event else None,
            failure_time=failure_event.epoch_time if failure_event else None,
            success_terminal_frame=None,
            access_terminal_frame=terminal_frame,
            access_terminal_time=terminal_time,
            primary_reason=diagnosis,
            evidence_frames=list(set(e.frame for e in self.events)),
            associated_events=list(self.events),
            access_terminal_event_key=(
                self._access_terminal_event_key
                or ((failure_event.frame, failure_event.sub_index) if failure_event else None)
            ),
            bridge_evidence=self._bridge_evidence,
            c_rnti=self._c_rnti,
            imsi=self._imsi,
        )

    def finalize_success(
        self,
        terminal_event: SignalEvent,
        evidence_level: str,
        completed_stage: str,
        diagnosis: Diagnosis,
    ) -> AccessAttempt:
        """创建成功完成的 AccessAttempt 结果（终端已冻结）。"""
        terminal_frame = self._access_terminal_frame or terminal_event.frame
        terminal_time = self._access_terminal_time or terminal_event.epoch_time
        terminal_key = self._access_terminal_event_key or (terminal_event.frame, terminal_event.sub_index)
        return AccessAttempt(
            attempt_id=self.attempt_id,
            flow_type=self.flow_type,
            ue_key=self._make_ue_key_str(),
            correlation_confidence=self.correlation_confidence,
            start_frame=self.start_frame,
            end_frame=terminal_frame,
            start_time=self.start_time,
            end_time=terminal_time,
            outcome=AttemptOutcome.SUCCESS,
            lifecycle_state=LifecycleState.SUCCEEDED.value,
            success_evidence_level=evidence_level,
            analysis_scope=self.flow_type.value,
            current_or_failed_stage=completed_stage,
            success_terminal_frame=terminal_frame,
            access_terminal_frame=terminal_frame,
            access_terminal_time=terminal_time,
            primary_reason=diagnosis,
            evidence_frames=list(set(e.frame for e in self.events)),
            associated_events=list(self.events),
            post_access_observation_frames=sorted(set(
                e.frame for e in self._post_access_events
            )),
            post_access_events=list(self._post_access_events),
            access_terminal_event_key=terminal_key,
            bridge_evidence=self._bridge_evidence,
            c_rnti=self._c_rnti,
            imsi=self._imsi,
        )

    def _make_ue_key_str(self) -> str:
        parts = []
        for k in self.ue_keys:
            if k.f1_cu_ue_id:
                parts.append(f"F1_CU={k.f1_cu_ue_id}")
            if k.f1_du_ue_id:
                parts.append(f"F1_DU={k.f1_du_ue_id}")
            if k.ran_ue_ngap_id:
                parts.append(f"RAN={k.ran_ue_ngap_id}")
            if k.amf_ue_ngap_id:
                parts.append(f"AMF={k.amf_ue_ngap_id}")
            if k.rrc_initial_ue_id:
                parts.append(f"RRC_ID={k.rrc_initial_ue_id}")
            if k.nas_5g_tmsi:
                parts.append(f"TMSI={k.nas_5g_tmsi}")
            if parts:
                break
        return ", ".join(parts) if parts else (
            f"SCTP={self.ue_keys[0].sctp_assoc_index}" if self.ue_keys else "unknown"
        )


def _build_request_signature(event: SignalEvent) -> tuple:
    """为 RRC Reestablishment Request 构建请求签名。

    签名包含可用的 UE key 信息和 RRC transaction identifier，
    用于区分同一 UE 的重传和新事务。
    当签名相同、时间窗口内且旧 tracker 未收到响应时，视为重传。
    """
    ue_key = _extract_ue_key(event)
    return (
        ue_key.f1_cu_ue_id,
        ue_key.f1_du_ue_id,
        ue_key.ran_ue_ngap_id,
        ue_key.amf_ue_ngap_id,
        ue_key.rrc_initial_ue_id,
        ue_key.nas_5g_tmsi,
        ue_key.sctp_assoc_index,
        ue_key.sctp_stream_id,
        event.rrc_transaction_id,
    )


# ═══════════════════════════════════════════════════════════════════
# 无线恢复跟踪器
# ═══════════════════════════════════════════════════════════════════

class _RecoveryTracker:
    """RRC 重建的独立跟踪器。永远不进入普通接入 active 列表。

    V15: 增加 generation、request_signature、next_request_boundary，
    确保一次 Request 对应一个恢复事务，不允许跨代吸收。
    """

    def __init__(self, event_id: str, event: SignalEvent, generation: int = 0):
        self.event_id = event_id
        self.generation = generation
        self.start_frame = event.frame
        self.start_time = event.epoch_time
        self.end_frame = event.frame
        self.end_time = event.epoch_time
        self.events: list[SignalEvent] = [event]
        self.ue_keys: list[UeKey] = [_extract_ue_key(event)]
        self.closed = False
        self.state = RecoveryState.REQUESTED
        self._reestab_frame: int | None = None
        self._complete_frame: int | None = None
        self._rrc_cause: str | None = None
        # V15: 请求签名（用于重传检测和事务隔离）
        self.request_signature = _build_request_signature(event)
        # V15: 下一个 Request 边界帧（旧 tracker 的接收边界）
        self.next_request_boundary: int | None = None

    def add_event(self, event: SignalEvent):
        self.events.append(event)
        self.end_frame = max(self.end_frame, event.frame)
        self.end_time = max(self.end_time, event.epoch_time)
        # 合并 UE key
        ue_key = _extract_ue_key(event)
        if ue_key and not any(
                ue_key.matches_exact(k) or ue_key.matches_sctp(k)
                for k in self.ue_keys):
            self.ue_keys.append(ue_key)

    def advance_state(self, event: SignalEvent):
        """根据事件推进恢复状态机（V15：明确终点优先）。

        必须按以下顺序检查：
        1. RRC Reestablishment Complete → 成功终点
        2. RRC Reject → 失败终点
        3. 普通 RRC Reestablishment → 中间态

        如果同一事件同时包含 Complete 和普通 Reestablishment，
        以 Complete 为准（先检查 Complete，后续 elif 不会执行）。
        UEContextModification* 不改变状态，只作为证据收集。
        """
        # 1) RRC Reestablishment Complete → 成功终点（优先级最高）
        if _has_message_type(event, "RRC Reestablishment Complete"):
            if self.state in (RecoveryState.REQUESTED,
                              RecoveryState.REESTABLISHMENT_RECEIVED):
                self._complete_frame = event.frame
                self.state = RecoveryState.SUCCEEDED
                self.closed = True
        # 2) RRC Reject → 失败终点
        elif _has_message_type(event, "RRC Reject"):
            self.state = RecoveryState.REJECTED
            self.closed = True
            # 提取 RRC cause
            for pc in event.protocol_causes:
                if pc.cause_value is not None:
                    self._rrc_cause = f"{pc.protocol} cause #{pc.cause_value}"
                    break
        # 3) 普通 RRC Reestablishment（非 Request）→ 中间态
        elif _has_message_type(event, "RRC Reestablishment") and not \
                _has_message_type(event, "RRC Reestablishment Request"):
            if self.state == RecoveryState.REQUESTED:
                self.state = RecoveryState.REESTABLISHMENT_RECEIVED
                self._reestab_frame = event.frame

    def finalize(self, outcome: RecoveryOutcome,
                 diagnosis: Diagnosis | None = None) -> RadioRecoveryEvent:
        return RadioRecoveryEvent(
            event_id=self.event_id,
            start_frame=self.start_frame,
            end_frame=self.end_frame,
            start_time=self.start_time,
            end_time=self.end_time,
            outcome=outcome,
            ue_key=self._make_ue_key_str(),
            correlation_confidence=Confidence.HIGH,
            primary_reason=diagnosis,
            evidence_frames=list(set(e.frame for e in self.events)),
            description=self._make_description(outcome),
            success_terminal_frame=(self._complete_frame
                                    if outcome == RecoveryOutcome.SUCCESS
                                    else None),
        )

    def _make_ue_key_str(self) -> str:
        parts = []
        for k in self.ue_keys:
            if k.f1_du_ue_id:
                parts.append(f"F1_DU={k.f1_du_ue_id}")
            if k.f1_cu_ue_id:
                parts.append(f"F1_CU={k.f1_cu_ue_id}")
            if parts:
                break
        return ", ".join(parts) if parts else "unknown"

    def _make_description(self, outcome: RecoveryOutcome) -> str:
        if outcome == RecoveryOutcome.EXPLICIT_FAILURE:
            cause_info = f"（{self._rrc_cause}）" if self._rrc_cause else ""
            return (f"帧 {self.start_frame} RRC Reestablishment Request "
                    f"→ 帧 {self.end_frame} RRC Reject{cause_info}"
                    f"（重建立失败，不计入接入统计）")
        elif outcome == RecoveryOutcome.SUCCESS:
            parts = [f"帧 {self.start_frame} RRC Reestablishment Request"]
            if self._reestab_frame is not None:
                parts.append(f"→ 帧 {self._reestab_frame} RRC Reestablishment")
            if self._complete_frame is not None:
                parts.append(f"→ 帧 {self._complete_frame} RRC Reestablishment Complete")
            parts.append("（重建立成功，不计入接入统计）")
            return " ".join(parts)
        elif outcome == RecoveryOutcome.INCOMPLETE:
            # V15: 区分"抓包截断"和"新 Request 边界"两种未完成原因
            boundary_info = ""
            if self.next_request_boundary is not None:
                boundary_info = (
                    f"（下一重建立 Request 始于帧 {self.next_request_boundary}）"
                )
            if self.state == RecoveryState.REESTABLISHMENT_RECEIVED:
                return (f"帧 {self.start_frame} RRC Reestablishment Request"
                        f" → 帧 {self._reestab_frame} RRC Reestablishment"
                        f"（重建立未完成：在下一次重建立 Request 前未见 Complete{boundary_info}）")
            return (f"帧 {self.start_frame} RRC Reestablishment Request"
                    f"（重建立未完成：抓包结束前未获得明确结论{boundary_info}）")
        return f"帧 {self.start_frame} RRC Reestablishment Request → 成功"


# ═══════════════════════════════════════════════════════════════════
# 接入关联器
# ═══════════════════════════════════════════════════════════════════

def _tmsi_from_rrc_part1(part1: str | None) -> str | None:
    """从 3GPP TS 38.331 ng-5G-S-TMSI-Part1（5 字节 / 39-bit + 1-bit LSB 填充）提取低 32 位 5G-TMSI 十进制串。"""
    if not part1:
        return None
    hx = str(part1).replace(":", "").replace(" ", "").strip()
    if len(hx) != 10 or any(c not in "0123456789abcdefABCDEF" for c in hx):
        return None
    return str((int(hx, 16) >> 1) & 0xFFFFFFFF)


class AccessCorrelator:
    """接入尝试切分与 UE 关联引擎（v2）。"""

    def __init__(self, config: AnalysisConfig):
        self.config = config
        self._open_attempts: list[_ActiveAttempt] = []
        self._succeeded_attempts: list[_ActiveAttempt] = []
        self._sealed_succeeded_attempts: list[_ActiveAttempt] = []
        self._completed_access: list[AccessAttempt] = []
        self._recovery_trackers: list[_RecoveryTracker] = []
        self._completed_recovery: list[RadioRecoveryEvent] = []
        self._access_counter = 0
        self._recovery_counter = 0
        self._frame_ownership: dict[int, object] = {}
        self._event_ownership: dict[tuple[int, int], list] = {}
        self._frame_sub_keys: dict[int, set[tuple[int, int]]] = {}

        # v12: PDU 孤儿事件收集
        self._orphan_pdu_events: list[SignalEvent] = []
        self._access_identities: dict[str, AccessIdentity] = {}

        self._id_registry: set[str] = set()

        t = config.timeouts
        self.attempt_timeout = t.get("attempt_timeout_seconds", 15.0)
        self.rrc_setup_response_timeout = t.get("rrc_setup_response_timeout_seconds", 5.0)
        self.rrc_setup_complete_timeout = t.get("rrc_setup_complete_timeout_seconds", 5.0)
        self.initial_ue_message_timeout = t.get("initial_ue_message_timeout_seconds", 3.0)
        self.authentication_timeout = t.get("authentication_timeout_seconds", 5.0)
        self.security_mode_timeout = t.get("security_mode_timeout_seconds", 5.0)
        self.reconfiguration_timeout = t.get("reconfiguration_timeout_seconds", 5.0)
        self.step_timeout = t.get("step_timeout_seconds", 5.0)
        self.f1_ngap_bridge_window = t.get("f1_ngap_bridge_window_seconds", 2.0)
        self.bridge_window = min(self.f1_ngap_bridge_window, 0.5)
        self.retransmission_window = t.get("retransmission_window_seconds", 2.0)
        self.pdu_observation_window = t.get("pdu_observation_window_seconds", 10.0)
        self.recovery_match_window = 3.0
        # V15: 重建立重传窗口（同一 Request 在窗口内视为重传）
        self.recovery_retransmission_window = t.get("recovery_retransmission_window_seconds", 1.0)
        # V15: 成功尾部窗口（Complete 后允许收集尾部证据的时间）
        self.recovery_tail_window = t.get("recovery_tail_window_seconds", 5.0)
        # v7: Identity Response 超时（用于区分超时 vs 抓包不完整）
        self.identity_response_timeout = t.get("identity_response_timeout_seconds", 5.0)

        self._f1_key_map: dict[str, "_ActiveAttempt"] = {}
        # v2.1: 按接口与 ID 类型分桶的活跃尝试哈希索引（open + 未封存 succeeded；F1 DU 按 DU 上下文隔离）
        self._idx_f1_cu: dict[str, set["_ActiveAttempt"]] = {}
        self._idx_f1_du: dict[tuple[str | None, str], set["_ActiveAttempt"]] = {}
        self._idx_f1_du_raw: dict[str, set["_ActiveAttempt"]] = {}
        self._idx_ran: dict[str, set["_ActiveAttempt"]] = {}
        self._idx_amf: dict[str, set["_ActiveAttempt"]] = {}
        self._idx_rrc_init: dict[str, set["_ActiveAttempt"]] = {}
        self._idx_nas_tmsi: dict[str, set["_ActiveAttempt"]] = {}
        # v2.1: MSG5 待桥接候选池、共享 SCTP 流保护、传输元数据观测与桥接指标
        self._msg5_bridge_pool: list["_ActiveAttempt"] = []
        self._sctp_strong_ids: dict[tuple[int, int], dict[str, set[str]]] = {}
        self._shared_sctp_pairs: set[tuple[int, int]] = set()
        self._seen_any_transport_meta: bool = False
        self._seen_any_nas_digest: bool = False
        self._bridge_ambiguous_count = 0
        self._bridge_unresolved_count = 0
        self._bridge_nas_digest_matched = 0
        self._bridge_tmsi_matched = 0
        self._bridge_compat_matched = 0
        self._candidate_bucket_peak = 0
        self._unpack_failed_frames: list[int] = []
        self._tmsi_to_imsi: dict[str, str] = {}

        # v7: 释放事务跟踪 + v2.1 释放事务分桶索引
        self._release_transactions: list[ReleaseTransaction] = []
        self._rel_idx_f1_cu: dict[str, list[ReleaseTransaction]] = {}
        self._rel_idx_f1_du: dict[tuple[str | None, str], list[ReleaseTransaction]] = {}
        self._rel_idx_f1_du_raw: dict[str, list[ReleaseTransaction]] = {}
        self._rel_idx_ran: dict[str, list[ReleaseTransaction]] = {}
        self._rel_idx_amf: dict[str, list[ReleaseTransaction]] = {}
        self._rel_idx_rrc_init: dict[str, list[ReleaseTransaction]] = {}
        self._rel_idx_nas_tmsi: dict[str, list[ReleaseTransaction]] = {}
        self._release_counter = 0
        self.release_match_window = 5.0  # 释放窗口秒数

    @property
    def completed_access_attempts(self) -> list[AccessAttempt]:
        return list(self._completed_access)

    @property
    def radio_recovery_events(self) -> list[RadioRecoveryEvent]:
        return list(self._completed_recovery)

    @property
    def frame_ownership(self) -> dict[int, object]:
        return dict(self._frame_ownership)

    @property
    def event_ownership(self) -> dict[tuple[int, int], list]:
        return {k: list(v) for k, v in self._event_ownership.items()}

    @property
    def bridge_ambiguous_count(self) -> int:
        return self._bridge_ambiguous_count

    @property
    def bridge_unresolved_count(self) -> int:
        return self._bridge_unresolved_count

    @property
    def bridge_stats(self) -> dict[str, Any]:
        return {
            "nas_digest_matched": self._bridge_nas_digest_matched,
            "tmsi_matched": self._bridge_tmsi_matched,
            "compat_matched": self._bridge_compat_matched,
            "ambiguous": self._bridge_ambiguous_count,
            "unresolved": self._bridge_unresolved_count,
            "candidate_bucket_peak": self._candidate_bucket_peak,
            "unpack_failed_frames": list(self._unpack_failed_frames),
        }

    @property
    def orphan_pdu_event_count(self) -> int:
        """v12: 孤儿 PDU 事件数量。"""
        return len(self._orphan_pdu_events)

    def _next_access_id(self) -> str:
        self._access_counter += 1
        aid = f"A{self._access_counter:03d}"
        self._id_registry.add(aid)
        return aid

    def _next_recovery_id(self) -> str:
        self._recovery_counter += 1
        rid = f"R{self._recovery_counter:03d}"
        self._id_registry.add(rid)
        return rid

    def _next_release_id(self) -> str:
        self._release_counter += 1
        rid = f"REL{self._release_counter:03d}"
        return rid

    # ---- v2.1: 共享 SCTP 保护、强键冲突与分桶索引 ----

    def _observe_sctp(self, ue_key: UeKey) -> None:
        if not ue_key.has_sctp_pair():
            return
        pair = (ue_key.sctp_assoc_index, ue_key.sctp_stream_id)
        if ue_key.sctp_assoc_index in _UNKNOWN_SCTP_ASSOCS:
            self._shared_sctp_pairs.add(pair)
            return
        ns_map = self._sctp_strong_ids.setdefault(pair, {})
        for attr in _STRONG_KEY_ATTRS:
            val = getattr(ue_key, attr, None)
            if val:
                vals = ns_map.setdefault(attr, set())
                vals.add(val)
                if len(vals) > 1:
                    self._shared_sctp_pairs.add(pair)

    def _is_usable_sctp(self, ue_key: UeKey) -> bool:
        if not ue_key.has_sctp_pair():
            return False
        if ue_key.sctp_assoc_index in _UNKNOWN_SCTP_ASSOCS:
            return False
        return (ue_key.sctp_assoc_index, ue_key.sctp_stream_id) not in self._shared_sctp_pairs

    @staticmethod
    def _attempt_conflicts(attempt: _ActiveAttempt, ue_key: UeKey) -> bool:
        if ue_key.f1_du_context and attempt._known_f1_du_ctx and ue_key.f1_du_context not in attempt._known_f1_du_ctx:
            return True
        if ue_key.f1_cu_ue_id and attempt._known_f1_cu and ue_key.f1_cu_ue_id not in attempt._known_f1_cu:
            return True
        if ue_key.f1_du_ue_id and attempt._known_f1_du and ue_key.f1_du_ue_id not in attempt._known_f1_du:
            return True
        if ue_key.ran_ue_ngap_id and attempt._known_ran and ue_key.ran_ue_ngap_id not in attempt._known_ran:
            return True
        if ue_key.amf_ue_ngap_id and attempt._known_amf and ue_key.amf_ue_ngap_id not in attempt._known_amf:
            return True
        if ue_key.rrc_initial_ue_id and attempt._known_rrc_init and ue_key.rrc_initial_ue_id not in attempt._known_rrc_init:
            return True
        return False

    @staticmethod
    def _release_tx_conflicts(tx: ReleaseTransaction, ue_key: UeKey) -> bool:
        for t_ue in tx.ue_keys:
            if _f1_du_context_conflicts(ue_key.f1_du_context, getattr(t_ue, "f1_du_context", None)):
                return True
            for attr in (*_STRONG_KEY_ATTRS, "rrc_initial_ue_id"):
                v1, v2 = getattr(ue_key, attr, None), getattr(t_ue, attr, None)
                if v1 and v2 and v1 != v2:
                    return True
        return False

    def _lookup_f1_du_attempts(self, ue_key: UeKey) -> set["_ActiveAttempt"] | None:
        """按 DU 上下文限定 F1 DU 本地 ID 检索：明确不同 DU 绝不互通，缺失上下文时返回全部候选以防盲选。"""
        val = ue_key.f1_du_ue_id
        if not val:
            return None
        ctx = ue_key.f1_du_context
        if ctx is not None:
            exact = self._idx_f1_du.get((ctx, val))
            unscoped = self._idx_f1_du.get((None, val))
            if exact and unscoped:
                return exact | unscoped
            return exact or unscoped
        return self._idx_f1_du_raw.get(val)

    def _lookup_bucket_candidates(self, ue_key: UeKey) -> list[tuple[int, _ActiveAttempt]]:
        """O(1) 分桶查询所有非关闭、未封存且无强键/DU 上下文冲突的活跃尝试（按最高匹配优先级去重）。"""
        tiers = (
            (50, self._idx_f1_cu.get(ue_key.f1_cu_ue_id) if ue_key.f1_cu_ue_id else None),
            (50, self._lookup_f1_du_attempts(ue_key) if ue_key.f1_du_ue_id else None),
            (40, self._idx_ran.get(ue_key.ran_ue_ngap_id) if ue_key.ran_ue_ngap_id else None),
            (40, self._idx_amf.get(ue_key.amf_ue_ngap_id) if ue_key.amf_ue_ngap_id else None),
            (30, self._idx_rrc_init.get(ue_key.rrc_initial_ue_id) if ue_key.rrc_initial_ue_id else None),
            (30, self._idx_nas_tmsi.get(ue_key.nas_5g_tmsi) if ue_key.nas_5g_tmsi else None),
        )
        best_scores: dict[_ActiveAttempt, int] = {}
        for score, hits in tiers:
            if not hits:
                continue
            if len(hits) > self._candidate_bucket_peak:
                self._candidate_bucket_peak = len(hits)
            for attempt in hits:
                if attempt.lifecycle == LifecycleState.CLOSED or attempt._sealed:
                    continue
                if self._attempt_conflicts(attempt, ue_key):
                    continue
                prev = best_scores.get(attempt, 0)
                if score > prev:
                    best_scores[attempt] = score
        return [(sc, att) for att, sc in best_scores.items()]

    def _seal_succeeded_attempt(self, old: _ActiveAttempt, boundary_event: SignalEvent) -> None:
        if old._sealed or old.lifecycle != LifecycleState.SUCCEEDED:
            return
        old._sealed = True
        old._generation_end_event_key = _event_key(boundary_event)
        self._unregister_keys(old)
        if old in self._succeeded_attempts:
            self._succeeded_attempts.remove(old)
        if old not in self._sealed_succeeded_attempts:
            self._sealed_succeeded_attempts.append(old)

    def _seal_conflicting_succeeded(self, ue_key: UeKey, boundary_event: SignalEvent,
                                    exclude: _ActiveAttempt | None = None) -> None:
        to_seal: list[_ActiveAttempt] = []
        # F1 DU 本地 ID 仅封存同 DU 上下文的旧成功尝试，绝不跨 DU 封存
        f1_du_cands = (
            self._idx_f1_du.get((ue_key.f1_du_context, ue_key.f1_du_ue_id), ())
            if ue_key.f1_du_ue_id else ()
        )
        for cands in (
            f1_du_cands,
            self._idx_f1_cu.get(ue_key.f1_cu_ue_id, ()) if ue_key.f1_cu_ue_id else (),
            self._idx_ran.get(ue_key.ran_ue_ngap_id, ()) if ue_key.ran_ue_ngap_id else (),
            self._idx_amf.get(ue_key.amf_ue_ngap_id, ()) if ue_key.amf_ue_ngap_id else (),
        ):
            for cand in cands:
                if cand is not exclude and cand.lifecycle == LifecycleState.SUCCEEDED and not cand._sealed:
                    if ue_key.f1_du_context and cand._known_f1_du_ctx and ue_key.f1_du_context not in cand._known_f1_du_ctx:
                        continue
                    to_seal.append(cand)
        for old in to_seal:
            self._seal_succeeded_attempt(old, boundary_event)

    # ---- v7: ReleaseTransaction 管理 ----

    def _index_release_tx(self, tx: ReleaseTransaction) -> None:
        for k in tx.ue_keys:
            if k.f1_du_ue_id:
                for bkt, bkey in ((self._rel_idx_f1_du, (k.f1_du_context, k.f1_du_ue_id)),
                                  (self._rel_idx_f1_du_raw, k.f1_du_ue_id)):
                    lst = bkt.setdefault(bkey, [])
                    if tx not in lst:
                        lst.append(tx)
            for bucket, val in (
                (self._rel_idx_f1_cu, k.f1_cu_ue_id),
                (self._rel_idx_ran, k.ran_ue_ngap_id),
                (self._rel_idx_amf, k.amf_ue_ngap_id),
                (self._rel_idx_rrc_init, k.rrc_initial_ue_id),
                (self._rel_idx_nas_tmsi, k.nas_5g_tmsi),
            ):
                if val:
                    lst = bucket.setdefault(val, [])
                    if tx not in lst:
                        lst.append(tx)

    def _create_release_transaction(self, source_attempt: _ActiveAttempt,
                                     trigger_event: SignalEvent,
                                     post_success_normal: bool = False) -> ReleaseTransaction:
        """为已关闭或已成功释放的 attempt 创建释放事务 tombstone。"""
        trigger_key = _extract_ue_key(trigger_event)
        tx_keys = list(source_attempt.ue_keys)
        if not trigger_key.is_empty():
            tx_keys.append(trigger_key)
        tx = ReleaseTransaction(
            release_id=self._next_release_id(),
            source_attempt_id=source_attempt.attempt_id,
            ue_keys=tx_keys,
            start_frame=trigger_event.frame,
            start_time=trigger_event.epoch_time,
            evidence_frames=[trigger_event.frame],
            state=ReleaseState.REQUESTED.value,
            end_frame=trigger_event.frame,
            end_time=trigger_event.epoch_time,
            release_window_end=trigger_event.epoch_time + self.release_match_window,
            post_success_normal=post_success_normal,
        )
        self._release_transactions.append(tx)
        self._index_release_tx(tx)
        return tx

    def _match_release_transaction(self, event: SignalEvent) -> ReleaseTransaction | None:
        """Release 类消息首先调用此方法匹配已有的释放事务（v2.1：分桶 O(1) + 共享流保护 + 强键冲突否决）。"""
        ue_key = _extract_ue_key(event)
        usable_sctp = self._is_usable_sctp(ue_key)
        candidates: list[tuple[int, ReleaseTransaction]] = []

        # 优先 O(1) 哈希桶查找强/弱标识命中的未完成释放事务（F1 DU 按 DU 上下文限定）
        tx_scores: dict[int, tuple[int, ReleaseTransaction]] = {}
        rel_f1_du_hits: list[ReleaseTransaction] = []
        if ue_key.f1_du_ue_id:
            if ue_key.f1_du_context is not None:
                rel_f1_du_hits.extend(self._rel_idx_f1_du.get((ue_key.f1_du_context, ue_key.f1_du_ue_id), ()))
                rel_f1_du_hits.extend(self._rel_idx_f1_du.get((None, ue_key.f1_du_ue_id), ()))
            else:
                rel_f1_du_hits.extend(self._rel_idx_f1_du_raw.get(ue_key.f1_du_ue_id, ()))
        for sc, hits in (
            (50, self._rel_idx_f1_cu.get(ue_key.f1_cu_ue_id, ()) if ue_key.f1_cu_ue_id else ()),
            (50, rel_f1_du_hits),
            (40, self._rel_idx_ran.get(ue_key.ran_ue_ngap_id, ()) if ue_key.ran_ue_ngap_id else ()),
            (40, self._rel_idx_amf.get(ue_key.amf_ue_ngap_id, ()) if ue_key.amf_ue_ngap_id else ()),
            (30, self._rel_idx_rrc_init.get(ue_key.rrc_initial_ue_id, ()) if ue_key.rrc_initial_ue_id else ()),
            (30, self._rel_idx_nas_tmsi.get(ue_key.nas_5g_tmsi, ()) if ue_key.nas_5g_tmsi else ()),
        ):
            for tx in hits:
                if tx.state == ReleaseState.COMPLETED.value or event.epoch_time > tx.release_window_end:
                    continue
                if self._release_tx_conflicts(tx, ue_key):
                    continue
                prev = tx_scores.get(id(tx))
                if prev is None or sc > prev[0]:
                    tx_scores[id(tx)] = (sc, tx)

        if tx_scores:
            candidates = list(tx_scores.values())
        else:
            # 无强/弱 ID 命中时，仅在未过期释放事务中检查可用非共享 SCTP 或唯一时间邻近
            has_strong = _has_strong_ue_key(ue_key)
            for tx in self._release_transactions:
                if tx.state == ReleaseState.COMPLETED.value or event.epoch_time > tx.release_window_end:
                    continue
                if self._release_tx_conflicts(tx, ue_key):
                    continue
                score = 0
                if usable_sctp:
                    for t_ue in tx.ue_keys:
                        if t_ue.has_sctp_pair() and ue_key.matches_sctp(t_ue):
                            score = max(score, 20)
                if not has_strong and abs(event.epoch_time - tx.start_time) <= self.f1_ngap_bridge_window:
                    score = max(score, 5)
                if score > 0:
                    candidates.append((score, tx))

        if not candidates:
            return None

        candidates.sort(key=lambda x: (x[0], x[1].start_time), reverse=True)
        if len(candidates) == 1:
            return candidates[0][1]
        if candidates[0][0] > candidates[1][0]:
            return candidates[0][1]
        return None

    def _absorb_to_release_transaction(self, tx: ReleaseTransaction,
                                        event: SignalEvent):
        """将 Release 帧吸收到已有的释放事务。"""
        tx.evidence_frames.append(event.frame)
        tx.end_frame = max(tx.end_frame, event.frame)
        tx.end_time = max(tx.end_time, event.epoch_time)

        if _has_message_type(event, "RRC Release"):
            tx.state = ReleaseState.RRC_RELEASE.value
        elif _has_any_message(event, ["UEContextReleaseCommand",
                                        "UEContextReleaseRequest"]):
            tx.state = ReleaseState.COMMANDED.value

        self._mark_event_ownership(event, "release_cleanup",
                                   tx.source_attempt_id, "evidence",
                                   Confidence.HIGH)

    def _complete_release_transaction(self, tx: ReleaseTransaction,
                                       event: SignalEvent):
        """完成释放事务：收到 UEContextReleaseComplete（成功后正常释放绝不误投 failure_terminal）。"""
        tx.evidence_frames.append(event.frame)
        tx.end_frame = max(tx.end_frame, event.frame)
        tx.end_time = max(tx.end_time, event.epoch_time)
        tx.state = ReleaseState.COMPLETED.value

        role = "evidence" if tx.post_success_normal else "failure_terminal"
        self._mark_event_ownership(event, "release_cleanup",
                                   tx.source_attempt_id, role,
                                   Confidence.HIGH)

    def _has_generation_conflict(self, release_event: SignalEvent,
                                  target_attempt: _ActiveAttempt) -> bool:
        """检查是否存在代际冲突（v2.1：使用分桶释放事务且禁用共享 SCTP）。"""
        if target_attempt.start_frame < release_event.frame:
            ue_key = _extract_ue_key(release_event)
            usable_sctp = self._is_usable_sctp(ue_key)
            for tx in self._release_transactions:
                if tx.state == ReleaseState.COMPLETED.value or release_event.epoch_time > tx.release_window_end:
                    continue
                if self._release_tx_conflicts(tx, ue_key):
                    continue
                for t_ue in tx.ue_keys:
                    if ue_key.matches_exact(t_ue) or (usable_sctp and t_ue.has_sctp_pair() and ue_key.matches_sctp(t_ue)):
                        return True
        return False

    # ---- v2.1: 证据驱动的 F1AP ↔ NGAP 专用桥接入口 ----

    def _handle_initial_ue_message(self, event: SignalEvent) -> None:
        """所有 InitialUEMessage 必须先进入本专判入口，禁止通过通用 TMSI 路径绕过摘要冲突否决。"""
        ue_key = _extract_ue_key(event)

        # 步骤 1：仅当 NGAP 身份（RAN/AMF ID）已绑定到同一上下文中的既有活跃尝试，按重复/重传处理
        bound_hits: list[_ActiveAttempt] = []
        for bucket, val in ((self._idx_ran, ue_key.ran_ue_ngap_id), (self._idx_amf, ue_key.amf_ue_ngap_id)):
            if not val:
                continue
            for a in bucket.get(val, ()):
                if a.lifecycle == LifecycleState.CLOSED or a._sealed:
                    continue
                if self._attempt_conflicts(a, ue_key):
                    continue
                if event.nas_payload_digest and a._msg5_nas_digest and event.nas_payload_digest != a._msg5_nas_digest:
                    continue
                if a not in bound_hits:
                    bound_hits.append(a)
        if len(bound_hits) == 1:
            target = bound_hits[0]
            self._merge_ue_key(target, ue_key, boundary_event=event)
            target.events.append(event)
            target.last_event_time = event.epoch_time
            if event.frame > target.end_frame:
                target.end_frame = event.frame
            self._track_msg_state(target, event)
            self._advance_lifecycle(target, event)
            self._mark_event_ownership(event, "access", target.attempt_id, "evidence", target.correlation_confidence)
            if _is_deregistration_ue_originating(event):
                self._handle_ue_terminated(event, matched=target)
            return

        # 步骤 2：清理并构建待桥接候选池（IN_PROGRESS、未绑定 RAN ID、已见 MSG5、0 <= dt <= bridge_window）
        self._msg5_bridge_pool = [
            a for a in self._msg5_bridge_pool
            if (a.lifecycle == LifecycleState.IN_PROGRESS
                and not a._sealed
                and not a._known_ran
                and a._msg5_time is not None
                and (event.epoch_time - a._msg5_time) <= self.bridge_window)
        ]
        if len(self._msg5_bridge_pool) > self._candidate_bucket_peak:
            self._candidate_bucket_peak = len(self._msg5_bridge_pool)

        ev_cls = _nas_request_class(event)
        pool: list[_ActiveAttempt] = []
        for cand in self._msg5_bridge_pool:
            dt = event.epoch_time - cand._msg5_time  # type: ignore[operator]
            if dt < 0.0 or dt > self.bridge_window:
                continue
            if ev_cls and cand._msg5_nas_class and ev_cls != cand._msg5_nas_class:
                continue
            if self._attempt_conflicts(cand, ue_key):
                continue
            # 硬剔除优先于一切匹配：双方摘要非空且不等 → 立即剔除，哪怕 TMSI 相同也不得绕过
            if event.nas_payload_digest and cand._msg5_nas_digest and event.nas_payload_digest != cand._msg5_nas_digest:
                continue
            if event.rrc_establishment_cause and cand._msg5_est_cause and event.rrc_establishment_cause != cand._msg5_est_cause:
                continue
            if event.nr_cgi and cand._msg5_nr_cgi and event.nr_cgi != cand._msg5_nr_cgi:
                continue
            pool.append(cand)

        chosen: _ActiveAttempt | None = None
        evidence = ""
        # 一级：唯一 NAS 载荷摘要等值匹配
        if event.nas_payload_digest:
            digest_hits = [a for a in pool if a._msg5_nas_digest == event.nas_payload_digest]
            if len(digest_hits) == 1:
                chosen, evidence = digest_hits[0], "nas_digest"
                self._bridge_nas_digest_matched += 1
            elif len(digest_hits) > 1:
                pool = digest_hits
        # 二级：完整 nas_5g_tmsi（非 Part1）唯一命中
        if chosen is None and event.nas_5g_tmsi:
            tmsi_hits = [a for a in pool if a._msg5_nas_tmsi and a._msg5_nas_tmsi == event.nas_5g_tmsi]
            if len(tmsi_hits) == 1:
                chosen, evidence = tmsi_hits[0], "nas_tmsi"
                self._bridge_tmsi_matched += 1
            elif len(tmsi_hits) > 1:
                self._bridge_ambiguous_count += 1
                return
        # 三级：严格隔离的旧无传输元数据合成单测兼容（生产流、含 SCTP/端口元数据、共享流、
        # 任意出现过 NAS 摘要或拆包事件时一律禁止时间盲绑，留未决并短路）
        if chosen is None and len(pool) == 1:
            only = pool[0]
            if (not self._seen_any_transport_meta
                    and not self._seen_any_nas_digest
                    and not self._shared_sctp_pairs
                    and getattr(event, "unpack_state", "single_pdu") == "single_pdu"
                    and not event.nas_payload_digest and not only._msg5_nas_digest
                    and not event.nas_5g_tmsi and not only._msg5_nas_tmsi):
                chosen, evidence = only, "compat_unique"
                self._bridge_compat_matched += 1

        if chosen is None:
            if len(pool) > 1:
                self._bridge_ambiguous_count += 1
            else:
                self._bridge_unresolved_count += 1
            return

        chosen._bridge_evidence = evidence
        chosen.correlation_confidence = _max_confidence(
            chosen.correlation_confidence,
            Confidence.HIGH if evidence in ("nas_digest", "nas_tmsi") else Confidence.MEDIUM,
        )
        self._merge_ue_key(chosen, ue_key, boundary_event=event)
        if chosen in self._msg5_bridge_pool:
            self._msg5_bridge_pool.remove(chosen)
        chosen.events.append(event)
        self._absorb_subscriber_identity(chosen, event)
        chosen.last_event_time = event.epoch_time
        if event.frame > chosen.end_frame:
            chosen.end_frame = event.frame
        self._track_msg_state(chosen, event)
        self._advance_lifecycle(chosen, event)
        self._mark_event_ownership(event, "access", chosen.attempt_id, "evidence", chosen.correlation_confidence)
        if _is_deregistration_ue_originating(event):
            self._handle_ue_terminated(event, matched=chosen)

    # ---- 主入口 ----

    def ingest(self, event: SignalEvent) -> None:
        """处理一个 SignalEvent（v2.1：三态隔离、专用桥接、显式失败短路、事件键归属）。"""
        if _has_transport_meta(event):
            self._seen_any_transport_meta = True
        if event.nas_payload_digest:
            self._seen_any_nas_digest = True
        self._observe_sctp(_extract_ue_key(event))

        # 0) 拆包失败混合行：严禁推进任何 UE 状态或参与强 ID 绑定
        if getattr(event, "unpack_state", "single_pdu") == "unpack_failed_mixed":
            self._unpack_failed_frames.append(event.frame)
            return

        # 1) RRC Reestablishment Request → 独立重建跟踪
        if _has_message_type(event, "RRC Reestablishment Request"):
            self._handle_reestab_request(event)
            return

        # 2) 重建相关的后续事件 → 匹配并推进 recovery tracker
        if _has_any_message(event, [
            "RRC Reestablishment",
            "RRC Reestablishment Complete",
            "UEContextModificationRequired",
            "UEContextModificationConfirm",
            "UEContextModificationRefuse",
            "UEContextModificationResponse",
        ]):
            recovery = self._match_recovery_event(event)
            if recovery is not None:
                recovery.add_event(event)
                recovery.advance_state(event)
                self._mark_event_ownership(event, "radio_recovery",
                                           recovery.event_id, "evidence",
                                           Confidence.HIGH)
                return

        # 3) RRC Reconfiguration / Reconfiguration Complete —
        #    优先匹配 recovery tracker，否则走普通接入关联（允许共存归属列表）
        if _has_any_message(event, ["RRC Reconfiguration",
                                     "RRC Reconfiguration Complete"]):
            recovery = self._match_recovery_event(event)
            if recovery is not None:
                recovery.add_event(event)
                recovery.advance_state(event)
                self._mark_event_ownership(event, "radio_recovery",
                                           recovery.event_id, "evidence",
                                           Confidence.HIGH)

        # 4) RRC Setup Request → 创建新尝试或识别为重传/重试（并即时封存同强 ID 旧成功代）
        if _has_message_type(event, "RRC Setup Request"):
            self._handle_rrc_setup_request(event)
            return

        # 4.5) InitialUEMessage → 必须先走证据驱动专用桥接（禁止先走通用 TMSI 匹配）
        if _has_message_type(event, "InitialUEMessage"):
            self._handle_initial_ue_message(event)
            return

        # 5) 检测显式失败终点 + Release + Deregistration（已消费则立即短路返回）
        if self._check_explicit_failure(event):
            return

        # 6) 关联到活跃尝试 + 推进生命周期（先跨生命周期查全量强键，再查弱键）
        attempt = self._correlate_to_active(event)
        if attempt:
            self._absorb_subscriber_identity(attempt, event)
            # 对已成功尝试，走严格 post-access 观察期（避免误写 access 归属或覆盖终点）
            if attempt.lifecycle == LifecycleState.SUCCEEDED:
                if self._is_pdu_nas_event(event):
                    self._collect_post_access_event(attempt, event)
                    return
                # 非 PDU 的后续事件（如 PDUSessionResourceSetup、Registration complete）
                self._collect_post_access_event(attempt, event)
                self._mark_event_ownership(event, "access", attempt.attempt_id,
                                           "evidence", attempt.correlation_confidence)
                return

            attempt.events.append(event)
            attempt.last_event_time = event.epoch_time
            if event.frame > attempt.end_frame:
                attempt.end_frame = event.frame

            # 跟踪 MSG4/MSG5
            self._track_msg_state(attempt, event)

            # 推进生命周期
            self._advance_lifecycle(attempt, event)

            # 记录事件归属
            self._mark_event_ownership(event, "access", attempt.attempt_id,
                                       "evidence", attempt.correlation_confidence)

            # 检查即时成功（双向乱序兼容）
            if attempt.lifecycle == LifecycleState.IN_PROGRESS:
                self._check_immediate_success(attempt, event)
        else:
            # v12: 未匹配到任何 attempt 的 PDU 事件 → 归入 orphan
            if self._is_pdu_nas_event(event):
                self._orphan_pdu_events.append(event)
                self._mark_event_ownership(
                    event, "orphan_pdu", "",
                    "orphan", Confidence.LOW)

    # ---- MSG 状态跟踪 ----

    def _track_msg_state(self, attempt: _ActiveAttempt, event: SignalEvent):
        """跟踪 MSG4/MSG5（首次记录不续期）及 PendingExpectation 相关消息状态。"""
        if _has_message_type(event, "RRC Setup") and not _has_message_type(event, "RRC Setup Request"):
            if not _has_message_type(event, "RRC Setup Complete"):
                attempt._seen_msg4 = True
                attempt._msg4_frame = event.frame
        if _has_message_type(event, "RRC Setup Complete"):
            if not attempt._seen_msg5:
                attempt._seen_msg5 = True
                attempt._msg5_frame = event.frame
                attempt._msg5_time = event.epoch_time
                attempt._msg5_event_key = _event_key(event)
                attempt._msg5_nas_digest = event.nas_payload_digest
                attempt._msg5_nas_tmsi = event.nas_5g_tmsi
                attempt._msg5_nas_class = _nas_request_class(event)
                attempt._msg5_est_cause = event.rrc_establishment_cause or attempt._msg3_est_cause
                attempt._msg5_nr_cgi = event.nr_cgi or attempt._msg3_nr_cgi
                if not attempt._known_ran and attempt not in self._msg5_bridge_pool:
                    self._msg5_bridge_pool.append(attempt)

        # PendingExpectation: Identity
        if _has_message_type(event, "Identity Request"):
            attempt._seen_identity_request = True
        if _has_message_type(event, "Identity Response"):
            attempt._seen_identity_response = True

        # PendingExpectation: Authentication
        if _has_message_type(event, "Authentication request"):
            attempt._seen_auth_request = True
        if _has_any_message(event, ["Authentication response", "Authentication Response"]):
            # check for both cases
            attempt._seen_auth_response = True

        # PendingExpectation: Security Mode (配对跟踪)
        if _has_message_type(event, "Security mode command"):
            attempt._seen_security_mode_command = True
            attempt._last_security_mode_command_frame = event.frame
            attempt._security_complete_after_last_cmd = False
        if _has_message_type(event, "Security mode complete"):
            attempt._seen_security_mode_complete = True
            # 检查这个 Complete 是否在最后一个 Command 之后
            if (attempt._last_security_mode_command_frame is not None
                    and event.frame >= attempt._last_security_mode_command_frame):
                attempt._security_complete_after_last_cmd = True

        # PendingExpectation: RRC Reconfig
        if _has_message_type(event, "RRC Reconfiguration") and not \
                _has_message_type(event, "RRC Reconfiguration Complete"):
            attempt._seen_rrc_reconfig = True
        if _has_message_type(event, "RRC Reconfiguration Complete"):
            attempt._seen_rrc_reconfig_complete = True

        # PendingExpectation: Context Setup
        if _has_message_type(event, "InitialContextSetupRequest"):
            attempt._seen_initial_context_setup_request = True

        # v7: Paging 跟踪 —— 不作为成功证据
        if _has_message_type(event, "Paging"):
            attempt._seen_paging = True
            attempt._paging_frame = event.frame

    # ---- RRC Setup Request 处理 ----

    def _handle_rrc_setup_request(self, event: SignalEvent):
        """处理 RRC Setup Request：严格重传检测 + 新代即时封存旧成功尝试。"""
        ue_key = _extract_ue_key(event)

        # 步骤 1：通过 RRC Initial ID 哈希桶检查是否为重传（严禁放宽为仅 F1 DU 相同）
        if ue_key.rrc_initial_ue_id:
            for active in list(self._idx_rrc_init.get(ue_key.rrc_initial_ue_id, ())):
                if active.is_retransmission(event, self.retransmission_window):
                    active.events.append(event)
                    self._absorb_subscriber_identity(active, event)
                    self._mark_event_ownership(event, "access", active.attempt_id,
                                               "evidence", active.correlation_confidence)
                    return

        # 步骤 2：新尝试 — 仅检查可能共享标识的 PENDING_RRC 旧尝试（MSG4 重试 / MSG3 超时）
        pending_check: list[_ActiveAttempt] = []
        seen_ids: set[int] = set()
        for _, cand in self._lookup_bucket_candidates(ue_key):
            if cand.lifecycle == LifecycleState.PENDING_RRC and id(cand) not in seen_ids:
                seen_ids.add(id(cand))
                pending_check.append(cand)
        # 同时清理超时未收 MSG4 的早期 PENDING_RRC（仅检查头部过期项，避免全量扫）
        for old in list(self._open_attempts):
            if old.lifecycle == LifecycleState.PENDING_RRC and not old._seen_msg4:
                if event.epoch_time - old.start_time > self.rrc_setup_response_timeout:
                    if id(old) not in seen_ids:
                        seen_ids.add(id(old))
                        pending_check.append(old)
            elif self._is_usable_sctp(ue_key) and old.lifecycle == LifecycleState.PENDING_RRC and old._seen_msg4:
                if id(old) not in seen_ids and self._is_same_ue(ue_key, old):
                    seen_ids.add(id(old))
                    pending_check.append(old)

        for old in pending_check:
            if old not in self._open_attempts or old.lifecycle != LifecycleState.PENDING_RRC:
                continue
            is_same_ue = self._is_same_ue(ue_key, old)
            if is_same_ue and old._seen_msg4 and not old._seen_msg5:
                self._open_attempts.remove(old)
                self._unregister_keys(old)
                old.lifecycle = LifecycleState.CLOSED
                old.freeze_access_terminal(event.frame, event.epoch_time, event.sub_index)
                diag = Diagnosis(
                    rule_id="MSG4_NO_MSG5_RETRY",
                    category="timeout",
                    title="超时失败：MSG4 后未收到 MSG5（检测到 RRC 重试）",
                    fact=(f"帧 {old._msg4_frame}: 网络下发 MSG4，"
                          f"帧 {event.frame}: 检测到同 UE 新的 RRC Setup Request（重试），"
                          f"旧尝试未观察到 MSG5"),
                    probable_causes=(
                        "UE 未收到 MSG4", "UE 未完成建链",
                        "MSG5 上行失败", "基站未收到 MSG5",
                    ),
                    confidence=Confidence.HIGH,
                    evidence_frames=tuple(e.frame for e in old.events),
                )
                closed = old.finalize(
                    AttemptOutcome.TIMEOUT_FAILURE, event, diag, "rrc_setup")
                closed.flow_type = FlowType.RRC_ESTABLISHMENT
                closed.analysis_scope = FlowType.RRC_ESTABLISHMENT.value
                self._completed_access.append(closed)
                self._mark_event_ownership(event, "access", old.attempt_id,
                                           "failure_terminal", Confidence.HIGH)
            elif (not old._seen_msg4
                  and event.epoch_time - old.start_time > self.rrc_setup_response_timeout):
                self._open_attempts.remove(old)
                self._unregister_keys(old)
                self._finalize_msg3_timeout(old, event)

        # 步骤 3：新代即时封存——不等待旧 ReleaseComplete，立即撤销同强 ID 旧成功尝试的活跃匹配资格
        self._seal_conflicting_succeeded(ue_key, event)

        # 创建新尝试
        gen = self._access_counter + 1
        attempt = _ActiveAttempt(
            attempt_id=self._next_access_id(),
            flow_type=FlowType.RRC_ESTABLISHMENT,
            ue_key="",
            correlation_confidence=Confidence.MEDIUM,
            start_frame=event.frame,
            start_time=event.epoch_time,
            end_frame=event.frame,
            end_time=event.epoch_time,
            events=[event],
            ue_keys=[ue_key],
            generation=gen,
        )
        attempt.lifecycle = LifecycleState.PENDING_RRC
        self._absorb_subscriber_identity(attempt, event)
        self._register_keys(attempt, ue_key)
        self._mark_event_ownership(event, "access", attempt.attempt_id,
                                   "start", Confidence.HIGH)
        self._open_attempts.append(attempt)

    def _absorb_subscriber_identity(self, attempt: _ActiveAttempt, event: SignalEvent) -> None:
        """归集单次尝试的 C-RNTI 与明文 IMSI，并维护单抓包内 5G-TMSI -> IMSI 跨轮映射。"""
        def _single_tmsi(raw: str | None) -> str:
            vals = list(dict.fromkeys(p.strip() for p in (raw or "").split(",") if p.strip()))
            return vals[0] if len(vals) == 1 else ""

        if event.c_rnti and not attempt._c_rnti:
            attempt._c_rnti = event.c_rnti
        prev_imsi = attempt._imsi
        if event.imsi:
            attempt._imsi = event.imsi
        tmsi = _single_tmsi(event.nas_5g_tmsi)
        is_assign_msg = (
            event.nas_mm_type == 0x42
            or _has_message_type(event, "Registration accept")
            or _has_message_type(event, "InitialContextSetupRequest")
            or _has_message_type(event, "RRC Reconfiguration")
        )
        if tmsi:
            if not attempt._imsi and tmsi in self._tmsi_to_imsi:
                attempt._imsi = self._tmsi_to_imsi[tmsi]
            elif attempt._imsi and is_assign_msg:
                self._tmsi_to_imsi[tmsi] = attempt._imsi
        if attempt._imsi and attempt._imsi != prev_imsi:
            for ev in attempt.events:
                ev_tmsi = _single_tmsi(ev.nas_5g_tmsi)
                if ev_tmsi and (
                    ev.nas_mm_type == 0x42
                    or _has_message_type(ev, "Registration accept")
                    or _has_message_type(ev, "InitialContextSetupRequest")
                    or _has_message_type(ev, "RRC Reconfiguration")
                ):
                    self._tmsi_to_imsi[ev_tmsi] = attempt._imsi

    def _is_same_ue(self, ue_key: UeKey, active: _ActiveAttempt) -> bool:
        """检查 ue_key 是否与 active 的 UE 匹配（强键冲突否决 + 共享 SCTP 保护）。"""
        if self._attempt_conflicts(active, ue_key):
            return False
        usable_sctp = self._is_usable_sctp(ue_key)
        for a_ue in active.ue_keys:
            if ue_key.matches_exact(a_ue):
                return True
            if usable_sctp and ue_key.matches_sctp(a_ue):
                return True
        return False

    def _finalize_msg3_timeout(self, active: _ActiveAttempt, trigger_event: SignalEvent):
        """MSG3 后无 MSG4 超时关闭。"""
        active.lifecycle = LifecycleState.CLOSED
        active.freeze_access_terminal(trigger_event.frame, trigger_event.epoch_time)
        diag = Diagnosis(
            rule_id="MSG3_NO_MSG4",
            category="timeout",
            title="超时失败：RRC Setup Request 后未收到 RRC Setup（MSG4）",
            fact=(f"帧 {active.start_frame}: RRC Setup Request (MSG3)，"
                  f"超时 {self.rrc_setup_response_timeout}s 内未收到 RRC Setup (MSG4)"),
            probable_causes=(
                "覆盖/上行解调问题", "准入限制",
                "基站处理异常", "下行丢失",
            ),
            confidence=Confidence.MEDIUM,
            evidence_frames=tuple(e.frame for e in active.events),
        )
        closed = active.finalize(AttemptOutcome.TIMEOUT_FAILURE, trigger_event,
                                 diag, "rrc_setup")
        closed.flow_type = FlowType.RRC_ESTABLISHMENT
        closed.analysis_scope = FlowType.RRC_ESTABLISHMENT.value
        self._completed_access.append(closed)

    # ---- RRC 重建处理 ----

    def _handle_reestab_request(self, event: SignalEvent):
        """处理 RRC Reestablishment Request（V15：重传检测 + 事务隔离）。

        规则：
        1. 同一 UE、同一 request signature、在 recovery_retransmission_window 内、
           旧 tracker 尚未收到响应 → 重传，归入旧 tracker 的重传证据。
        2. 时间超过重传窗口、RRC transaction/cell 标识变化、或旧 tracker 已收到
           响应 → 新事务。
        3. 新事务出现后，旧事务的接收边界立即封闭（next_request_boundary = event.frame），
           后续事件不得再归入旧事务。
        """
        ue_key = _extract_ue_key(event)
        new_signature = _build_request_signature(event)
        usable_sctp = self._is_usable_sctp(ue_key)

        # 步骤 1：检查是否为现有 tracker 的重传
        for tracker in self._recovery_trackers:
            if tracker.closed:
                continue
            for t_ue in tracker.ue_keys:
                if ue_key.matches_exact(t_ue) or (usable_sctp and ue_key.matches_sctp(t_ue)):
                    if tracker.request_signature == new_signature:
                        if abs(event.epoch_time - tracker.start_time) <= self.recovery_retransmission_window:
                            if tracker.state == RecoveryState.REQUESTED:
                                tracker.add_event(event)
                                self._mark_event_ownership(
                                    event, "radio_recovery", tracker.event_id,
                                    "evidence", Confidence.MEDIUM)
                                return
                    break

        # 步骤 2：这是新事务。关闭同一 UE 的旧未完成 tracker
        for tracker in list(self._recovery_trackers):
            if tracker.closed:
                continue
            for t_ue in tracker.ue_keys:
                if ue_key.matches_exact(t_ue) or (usable_sctp and ue_key.matches_sctp(t_ue)):
                    tracker.next_request_boundary = event.frame
                    tracker.closed = True
                    break

        # 步骤 3：创建新 tracker
        gen = self._recovery_counter + 1
        tracker = _RecoveryTracker(self._next_recovery_id(), event, generation=gen)
        self._recovery_trackers.append(tracker)
        self._mark_event_ownership(event, "radio_recovery", tracker.event_id,
                                   "start", Confidence.HIGH)

    # ---- 生命周期推进 ----

    def _advance_lifecycle(self, attempt: _ActiveAttempt, event: SignalEvent):
        """根据事件推进尝试的生命周期并分类流程类型。"""
        # 流程分类：RRC_ESTABLISHMENT → 升级为 INITIAL_REGISTRATION 或 SERVICE_REQUEST
        if attempt.flow_type in (FlowType.RRC_ESTABLISHMENT, FlowType.UNCLASSIFIED_ACCESS):
            if _has_message_type(event, "Registration request"):
                attempt.flow_type = FlowType.INITIAL_REGISTRATION
            elif _has_message_type(event, "Service request"):
                attempt.flow_type = FlowType.SERVICE_REQUEST

        if attempt.lifecycle != LifecycleState.PENDING_RRC:
            return

        if _has_message_type(event, "RRC Setup Complete"):
            attempt.advance_to_in_progress()
        elif _has_any_message(event, ["Registration request", "Service request"]):
            attempt.advance_to_in_progress()

    # ---- 即时成功判定 ----

    def _check_immediate_success(self, attempt: _ActiveAttempt, event: SignalEvent):
        """检查当前事件是否构成成功终点（v2.1：双向乱序兼容，按最后满足条件的事件键冻结）。"""
        has_reconfig = _has_message_type(event, "RRC Reconfiguration Complete")
        has_ctx_resp = _has_message_type(event, "InitialContextSetupResponse")
        has_nas_acc = _has_any_message(event, ["Registration accept", "Service accept"])
        if has_reconfig:
            attempt._seen_reconfig_complete = True
        if has_ctx_resp:
            attempt._seen_context_setup_response = True
        if has_nas_acc:
            attempt._seen_nas_accept = True

        if attempt._seen_reconfig_complete and attempt._seen_context_setup_response:
            if has_reconfig or has_ctx_resp or has_nas_acc:
                level = ("STRICT_NAS_VISIBLE" if attempt._seen_nas_accept
                         else "CONTEXT_CONFIRMED_NAS_PROTECTED")
                self._close_success(attempt, event, level)

    def _close_success(self, attempt: _ActiveAttempt, terminal_event: SignalEvent,
                       evidence_level: str):
        """立即关闭成功尝试，冻结接入终点事件键 (frame, sub_index)，保留分桶索引供 post-access 使用。"""
        if attempt.lifecycle in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
            return

        attempt.lifecycle = LifecycleState.SUCCEEDED
        attempt._terminal_event = terminal_event
        attempt.freeze_access_terminal(
            terminal_event.frame, terminal_event.epoch_time, terminal_event.sub_index)

        # v12: 构建并存储冻结的 AccessIdentity
        identity = self._build_access_identity(attempt)
        self._access_identities[attempt.attempt_id] = identity

        self._mark_event_ownership(terminal_event, "access", attempt.attempt_id,
                                   "success_terminal", Confidence.HIGH)

        if attempt in self._open_attempts:
            self._open_attempts.remove(attempt)
        if attempt in self._msg5_bridge_pool:
            self._msg5_bridge_pool.remove(attempt)
        # v2.1: 未封存的成功尝试留在分桶索引中，实现 O(1) PDU 与正常释放查询；新代到来再封存注销
        self._succeeded_attempts.append(attempt)

    # ---- 成功后的 PDU 观察期 ----

    def _collect_post_access_event(self, attempt: _ActiveAttempt, event: SignalEvent):
        """在接入成功后，收集 PDU 观察期事件（v2.1：按 (frame, sub_index) 严守终点边界与精确归属撤回）。"""
        if attempt._access_terminal_time is None:
            return
        gap = event.epoch_time - attempt._access_terminal_time
        term_key = attempt._access_terminal_event_key or (attempt._access_terminal_frame or 0, 0)
        if gap < 0 or _event_key(event) < term_key:
            return

        if self._is_pdu_nas_event(event):
            ue_key = _extract_ue_key(event)
            matched = None
            if gap <= self.pdu_observation_window or _has_strong_ue_key(ue_key):
                matched = self._match_pdu_to_attempt(event, ue_key)
            if matched is not None and matched.attempt_id == attempt.attempt_id:
                attempt.add_post_access_event(event)
                attempt._pdu_observation_end_frame = max(attempt._pdu_observation_end_frame or 0, event.frame)
                conf = Confidence.MEDIUM if gap <= self.pdu_observation_window else Confidence.LOW
                self._mark_event_ownership(event, "access_pdu", attempt.attempt_id, "evidence", conf)
            else:
                # 若此前误写入过 ("access", attempt.attempt_id)，精准撤回
                self._unmark_event_ownership(event, "access", attempt.attempt_id)
                self._orphan_pdu_events.append(event)
                self._mark_event_ownership(event, "orphan_pdu", "", "orphan", Confidence.LOW)
            return

        # 非 PDU 事件（例如承载资源建立 Request/Response、Registration complete）
        if gap <= self.pdu_observation_window or _has_strong_ue_key(_extract_ue_key(event)):
            attempt.add_post_access_event(event)
            attempt._pdu_observation_end_frame = max(attempt._pdu_observation_end_frame or 0, event.frame)

    # ---- 关联 ----

    def _correlate_to_active(self, event: SignalEvent) -> "_ActiveAttempt | None":
        """全局先强后弱跨生命周期关联：先在 open + 未封存 succeeded 中 O(1) 查全部强/弱键，再考虑弱回退。"""
        ue_key = _extract_ue_key(event)
        is_pdu = self._is_pdu_nas_event(event)
        is_resource = self._is_pdu_resource_event(event)

        # 步骤 1：跨 open + 未封存 succeeded 的 O(1) 分桶精确查找（同分多候选留未决，禁止盲选最新代）
        bucket_hits = self._lookup_bucket_candidates(ue_key)
        if bucket_hits:
            max_score = max(sc for sc, _ in bucket_hits)
            top = [att for sc, att in bucket_hits if sc == max_score]
            if len(top) > 1:
                if is_pdu or is_resource:
                    succ = [a for a in top if a.lifecycle == LifecycleState.SUCCEEDED]
                    if succ:
                        top = succ
                else:
                    opens = [a for a in top if a.lifecycle != LifecycleState.SUCCEEDED]
                    if opens:
                        top = opens
                if len(top) > 1:
                    return None
            chosen = top[0]
            if max_score >= 40:
                chosen.correlation_confidence = _max_confidence(chosen.correlation_confidence, Confidence.HIGH)
            self._merge_ue_key(chosen, ue_key, boundary_event=event)
            return chosen

        # 步骤 2：PDU NAS 事件严禁走 SCTP 或时间邻近回退
        if is_pdu:
            return None

        # 步骤 3：非共享 SCTP 匹配（仅无强键冲突的 open 尝试）
        open_active = [a for a in self._open_attempts if a.lifecycle != LifecycleState.CLOSED]
        if self._is_usable_sctp(ue_key):
            for active in open_active:
                if self._attempt_conflicts(active, ue_key):
                    continue
                if any(a_ue.has_sctp_pair() and ue_key.matches_sctp(a_ue) for a_ue in active.ue_keys):
                    active.correlation_confidence = _max_confidence(active.correlation_confidence, Confidence.MEDIUM)
                    self._merge_ue_key(active, ue_key, boundary_event=event)
                    return active

        # 步骤 4：受限时间邻近（禁止携带 NGAP ID 的事件通过时间邻近跨接口绑定未桥接 F1 尝试）
        if ue_key.ran_ue_ngap_id or ue_key.amf_ue_ngap_id:
            return None
        non_conflicting = [a for a in open_active if not self._attempt_conflicts(a, ue_key)]
        result = self._time_proximity_match(event, non_conflicting)
        if result is not None:
            self._merge_ue_key(result, ue_key, boundary_event=event)
        return result

    def _merge_ue_key(self, active: _ActiveAttempt, ue_key: UeKey,
                      boundary_event: SignalEvent | None = None):
        """补全事件携带的全部缺失标识（修复命中首字段即 return 漏补新 ID 的问题）。"""
        if self._attempt_conflicts(active, ue_key):
            return
        added = False
        if ue_key.f1_cu_ue_id and ue_key.f1_cu_ue_id not in active._known_f1_cu:
            added = True
        if ue_key.f1_du_ue_id and ue_key.f1_du_ue_id not in active._known_f1_du:
            added = True
        if ue_key.f1_du_context and ue_key.f1_du_context not in active._known_f1_du_ctx:
            added = True
        if ue_key.f1_du_ue_id and (ue_key.f1_du_context, ue_key.f1_du_ue_id) not in active._known_f1_du_scoped:
            added = True
        if ue_key.ran_ue_ngap_id and ue_key.ran_ue_ngap_id not in active._known_ran:
            added = True
        if ue_key.amf_ue_ngap_id and ue_key.amf_ue_ngap_id not in active._known_amf:
            added = True
        if ue_key.rrc_initial_ue_id and ue_key.rrc_initial_ue_id not in active._known_rrc_init:
            added = True
        if ue_key.nas_5g_tmsi and ue_key.nas_5g_tmsi not in active._known_nas_tmsi:
            added = True
        if not added and not ue_key.has_sctp_pair():
            return
        if added and active.lifecycle != LifecycleState.SUCCEEDED and boundary_event is not None:
            self._seal_conflicting_succeeded(ue_key, boundary_event, exclude=active)
        if added:
            active.ue_keys.append(ue_key)
            self._register_keys(active, ue_key)
        elif self._is_usable_sctp(ue_key) and not any(ue_key.matches_sctp(k) for k in active.ue_keys):
            active.ue_keys.append(ue_key)

    def _time_proximity_match(self, event: SignalEvent,
                               attempt_list: list[_ActiveAttempt] | None = None) -> "_ActiveAttempt | None":
        if attempt_list is None:
            attempt_list = self._open_attempts

        candidates = []
        for active in attempt_list:
            gap = abs(event.epoch_time - active.last_event_time)
            if gap <= self.f1_ngap_bridge_window:
                candidates.append((gap, active))

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[0])

        if len(candidates) >= 2 and abs(candidates[0][0] - candidates[1][0]) < 0.05:
            return None

        best = candidates[0][1]
        best.correlation_confidence = _max_confidence(best.correlation_confidence, Confidence.LOW)
        return best

    # ---- 统一的精确匹配入口 ----

    def match_event_to_attempt(self, event: SignalEvent,
                                restrict_to_pending: bool = True,
                                allow_time_fallback: bool = True) -> _ActiveAttempt | None:
        """统一的 UE 精确匹配入口（v2.1：优先 O(1) 哈希桶 + 强键冲突否决 + 共享 SCTP 保护）。"""
        ue_key = _extract_ue_key(event)
        candidates: list[tuple[int, _ActiveAttempt]] = []

        for score, active in self._lookup_bucket_candidates(ue_key):
            if restrict_to_pending and active.lifecycle in (
                    LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
                continue
            candidates.append((score, active))

        if not candidates:
            pool = (self._open_attempts if restrict_to_pending
                    else self._open_attempts + self._succeeded_attempts)
            for active in pool:
                if active.lifecycle == LifecycleState.CLOSED or active._sealed:
                    continue
                if restrict_to_pending and active.lifecycle == LifecycleState.SUCCEEDED:
                    continue
                if self._attempt_conflicts(active, ue_key):
                    continue
                score = self._score_ue_match(ue_key, active, event, allow_time_fallback=allow_time_fallback)
                if score > 0:
                    candidates.append((score, active))

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[0], reverse=True)
        if len(candidates) == 1 or candidates[0][0] > candidates[1][0]:
            return candidates[0][1]
        return None

    def _score_ue_match(self, ue_key: UeKey, active: _ActiveAttempt,
                         event: SignalEvent, allow_time_fallback: bool = True) -> int:
        """计算 UE 匹配得分（强键冲突直接返回 0，共享/未知 SCTP 禁用）。"""
        if self._attempt_conflicts(active, ue_key):
            return 0
        score = 0
        if ue_key.f1_cu_ue_id and ue_key.f1_cu_ue_id in active._known_f1_cu:
            score = max(score, 50)
        if ue_key.f1_du_ue_id and ue_key.f1_du_ue_id in active._known_f1_du:
            score = max(score, 50)
        if ue_key.ran_ue_ngap_id and ue_key.ran_ue_ngap_id in active._known_ran:
            score = max(score, 40)
        if ue_key.amf_ue_ngap_id and ue_key.amf_ue_ngap_id in active._known_amf:
            score = max(score, 40)
        if ue_key.rrc_initial_ue_id and ue_key.rrc_initial_ue_id in active._known_rrc_init:
            score = max(score, 30)
        if ue_key.nas_5g_tmsi and ue_key.nas_5g_tmsi in active._known_nas_tmsi:
            score = max(score, 30)
        if self._is_usable_sctp(ue_key):
            for a_ue in active.ue_keys:
                if ue_key.matches_sctp(a_ue):
                    score = max(score, 15)
                    break
        if allow_time_fallback and abs(event.epoch_time - active.last_event_time) <= self.f1_ngap_bridge_window:
            # 仅含 NGAP 强 ID 的事件不得靠时间邻近落到尚未见 MSG5 的 PENDING_RRC 尝试上
            ngap_only = bool((ue_key.ran_ue_ngap_id or ue_key.amf_ue_ngap_id)
                             and not (ue_key.f1_cu_ue_id or ue_key.f1_du_ue_id))
            if not (ngap_only and active.lifecycle == LifecycleState.PENDING_RRC):
                score = max(score, 5)
        return score

    # ---- RRC Reject 匹配 ----

    def _match_reject_to_recovery(self, event: SignalEvent) -> _RecoveryTracker | None:
        ue_key = _extract_ue_key(event)
        usable_sctp = self._is_usable_sctp(ue_key)
        candidates: list[tuple[int, _RecoveryTracker]] = []

        for tracker in self._recovery_trackers:
            if tracker.closed:
                continue
            for t_ue in tracker.ue_keys:
                score = 0
                if ue_key.matches_exact(t_ue):
                    score = 10
                elif usable_sctp and ue_key.matches_sctp(t_ue):
                    score = 5
                elif not _has_strong_ue_key(ue_key) and abs(event.epoch_time - tracker.start_time) <= self.recovery_match_window:
                    score = 1
                if score > 0:
                    candidates.append((score, tracker))
                    break

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[0], reverse=True)

        if len(candidates) == 1:
            return candidates[0][1]
        if candidates[0][0] > candidates[1][0]:
            return candidates[0][1]
        return None

    def _match_recovery_event(self, event: SignalEvent) -> _RecoveryTracker | None:
        ue_key = _extract_ue_key(event)
        usable_sctp = self._is_usable_sctp(ue_key)

        is_tail_event = _has_any_message(event, [
            "RRC Reconfiguration", "RRC Reconfiguration Complete",
        ]) and not _has_any_message(event, [
            "RRC Reestablishment", "RRC Reestablishment Complete",
            "RRC Reestablishment Request",
        ])

        is_core_event = not is_tail_event
        candidates: list[tuple[int, _RecoveryTracker]] = []

        for tracker in self._recovery_trackers:
            if is_core_event:
                if tracker.closed:
                    continue
                if event.frame < tracker.start_frame:
                    continue
                if tracker.next_request_boundary is not None and \
                        event.frame >= tracker.next_request_boundary:
                    continue

            if is_tail_event:
                if tracker.state != RecoveryState.SUCCEEDED or not tracker.closed:
                    continue
                if tracker._complete_frame is None or event.frame <= tracker._complete_frame:
                    continue
                if abs(event.epoch_time - tracker.end_time) > self.recovery_tail_window:
                    continue
                if tracker.next_request_boundary is not None and \
                        event.frame >= tracker.next_request_boundary:
                    continue

            for t_ue in tracker.ue_keys:
                score = 0
                if ue_key.matches_exact(t_ue):
                    score = 10
                elif usable_sctp and ue_key.matches_sctp(t_ue):
                    score = 5
                elif not _has_strong_ue_key(ue_key) and abs(event.epoch_time - tracker.start_time) <= self.recovery_match_window:
                    score = 1
                if score > 0:
                    candidates.append((score, tracker))
                    break

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[0], reverse=True)
        if len(candidates) == 1 or candidates[0][0] > candidates[1][0]:
            return candidates[0][1]
        return None

    def _match_reject_to_pending_rrc(self, event: SignalEvent) -> _ActiveAttempt | None:
        ue_key = _extract_ue_key(event)
        pending_candidates: list[_ActiveAttempt] = []

        for active in self._open_attempts:
            if active.lifecycle != LifecycleState.PENDING_RRC:
                continue
            pending_candidates.append(active)

        if not pending_candidates:
            return None

        scored: list[tuple[int, _ActiveAttempt]] = []
        for active in pending_candidates:
            score = self._score_ue_match(ue_key, active, event)
            if score > 0:
                scored.append((score, active))

        if not scored:
            if len(pending_candidates) == 1 and not _has_strong_ue_key(ue_key):
                only = pending_candidates[0]
                if not self._attempt_conflicts(only, ue_key) and abs(event.epoch_time - only.start_time) <= self.rrc_setup_response_timeout:
                    return only
            return None

        scored.sort(key=lambda x: x[0], reverse=True)

        if len(scored) == 1:
            return scored[0][1]
        if scored[0][0] > scored[1][0]:
            return scored[0][1]
        return None

    # ---- 显式失败检测 ----

    def _resolve_lifecycle_owner(self, event: SignalEvent) -> _ActiveAttempt | None:
        """统一注销/释放事件归属裁决：先跨 open + 未封存 succeeded 做强身份匹配，强键未命中绝不靠时间误杀他 UE。"""
        ue_key = _extract_ue_key(event)

        # 1) 跨生命周期 O(1) 分桶强/弱身份精确匹配（同分多候选留未决，禁止误关）
        bucket_hits = self._lookup_bucket_candidates(ue_key)
        if bucket_hits:
            max_sc = max(sc for sc, _ in bucket_hits)
            top = [a for sc, a in bucket_hits if sc == max_sc]
            return top[0] if len(top) == 1 else None

        # 2) 可用非共享 SCTP 跨生命周期精确匹配
        pool = [a for a in (self._open_attempts + self._succeeded_attempts)
                if a.lifecycle != LifecycleState.CLOSED and not a._sealed]
        if self._is_usable_sctp(ue_key):
            sctp_hits = [
                a for a in pool
                if not self._attempt_conflicts(a, ue_key)
                and any(k.has_sctp_pair() and ue_key.matches_sctp(k) for k in a.ue_keys)
            ]
            if sctp_hits:
                return sctp_hits[0] if len(sctp_hits) == 1 else None

        # 3) 强键未命中时：生产/含传输元数据/多尝试/存在成功尝试场景严禁时间回退误杀
        open_active = [a for a in self._open_attempts
                       if a.lifecycle not in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED)
                       and not self._attempt_conflicts(a, ue_key)]
        if _has_strong_ue_key(ue_key):
            if (self._seen_any_transport_meta or self._shared_sctp_pairs
                    or self._succeeded_attempts):
                return None
            ngap_only = bool((ue_key.ran_ue_ngap_id or ue_key.amf_ue_ngap_id)
                             and not (ue_key.f1_cu_ue_id or ue_key.f1_du_ue_id))
            cands = [
                a for a in open_active
                if abs(event.epoch_time - a.last_event_time) <= self.f1_ngap_bridge_window
                and not (ngap_only and (a.lifecycle == LifecycleState.PENDING_RRC or a._known_ran or a._known_amf))
            ]
            return cands[0] if len(cands) == 1 else None

        # 4) 无强 ID 事件（如纯 RRC Release）：仅唯一时间邻近 open 尝试且无代际冲突时命中
        cands = [
            a for a in open_active
            if a.contains_event_in_window(event, self.f1_ngap_bridge_window)
            and not self._has_generation_conflict(event, a)
        ]
        return cands[0] if len(cands) == 1 else None

    def _check_explicit_failure(self, event: SignalEvent) -> bool:
        """检查事件是否为显式失败终点或释放/注销事件。返回 True 表示已消费，ingest 立即短路。"""
        # RRC Reject
        if _has_message_type(event, "RRC Reject"):
            self._handle_rrc_reject(event)
            return True

        # UE 主动注销：先查释放事务，再跨 open+succeeded 强身份裁决；已成功 UE 归正常 release_cleanup，绝不误杀他 UE
        if _is_deregistration_ue_originating(event):
            release_tx = self._match_release_transaction(event)
            if release_tx is not None:
                self._absorb_to_release_transaction(release_tx, event)
                return True
            owner = self._resolve_lifecycle_owner(event)
            if owner is not None:
                if owner.lifecycle == LifecycleState.SUCCEEDED:
                    self._create_release_transaction(owner, event, post_success_normal=True)
                    self._mark_event_ownership(event, "release_cleanup", owner.attempt_id, "evidence", Confidence.HIGH)
                    return True
                self._handle_ue_terminated(event, matched=owner)
            return True

        # UEContextReleaseCommand / UEContextReleaseRequest / RRC Release（与注销统一裁决口径）
        if _has_any_message(event, ["UEContextReleaseCommand", "UEContextReleaseRequest",
                                     "RRC Release"]):
            release_tx = self._match_release_transaction(event)
            if release_tx is not None:
                self._absorb_to_release_transaction(release_tx, event)
                return True
            owner = self._resolve_lifecycle_owner(event)
            if owner is not None and owner.lifecycle == LifecycleState.SUCCEEDED:
                tx = self._create_release_transaction(owner, event, post_success_normal=True)
                self._absorb_to_release_transaction(tx, event)
                return True
            self._handle_release_before_success(event, matched=owner)
            return True

        # UEContextReleaseComplete: 终结释放事务（成功后正常释放不投射为 failure_terminal）
        if _has_message_type(event, "UEContextReleaseComplete"):
            release_tx = self._match_release_transaction(event)
            if release_tx is not None:
                self._complete_release_transaction(release_tx, event)
                return True
            owner = self._resolve_lifecycle_owner(event)
            if owner is not None and owner.lifecycle == LifecycleState.SUCCEEDED:
                self._mark_event_ownership(event, "release_cleanup", owner.attempt_id, "evidence", Confidence.HIGH)
                return True
            self._handle_release_before_success(event, matched=owner)
            return True

        # Registration reject
        if _has_message_type(event, "Registration reject"):
            cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
            self._close_with_precise_match(
                event, "REG_REJECT", "注册拒绝",
                f"帧 {event.frame}: 5GC 下发 Registration Reject",
                cause_text, "registration_upload")
            return True

        # Service reject
        if _has_message_type(event, "Service reject"):
            cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
            self._close_with_precise_match(
                event, "SERVICE_REJECT", "Service 拒绝",
                f"帧 {event.frame}: 5GC 下发 Service Reject",
                cause_text, "service_request_upload")
            return True

        # Authentication reject/failure
        if _has_any_message(event, ["Authentication reject", "Authentication failure"]):
            cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
            title = "鉴权拒绝" if _has_message_type(event, "Authentication reject") else "鉴权失败"
            self._close_with_precise_match(
                event, "AUTH_FAIL", title,
                f"帧 {event.frame}: {title}",
                cause_text, "authentication")
            return True

        # Security mode reject
        if _has_message_type(event, "Security mode reject"):
            self._close_with_precise_match(
                event, "SEC_MODE_REJECT", "安全模式拒绝",
                f"帧 {event.frame}: 安全模式被拒绝",
                "安全模式未完成", "authentication")
            return True

        # InitialContextSetupFailure
        if _has_message_type(event, "InitialContextSetupFailure"):
            cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
            self._close_with_precise_match(
                event, "CTX_SETUP_FAIL", "初始上下文建立失败",
                f"帧 {event.frame}: NGAP InitialContextSetupFailure",
                cause_text, "context_setup")
            return True

        # UEContextSetupFailure
        if _has_message_type(event, "UEContextSetupFailure"):
            cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
            self._close_with_precise_match(
                event, "UE_CTX_FAIL", "UE 上下文建立失败",
                f"帧 {event.frame}: F1AP UEContextSetupFailure",
                cause_text, "context_setup")
            return True

        return False

    def _handle_rrc_reject(self, event: SignalEvent):
        """RRC Reject 的精确匹配处理。"""
        # 步骤 1：匹配重建 tracker
        recovery = self._match_reject_to_recovery(event)
        if recovery is not None:
            recovery.add_event(event)
            recovery.advance_state(event)
            recovery.closed = True
            cause_text = ""
            for pc in event.protocol_causes:
                if pc.cause_value is not None:
                    cause_text = f"（{pc.protocol} cause #{pc.cause_value}）"
                    break
            diagnosis = Diagnosis(
                rule_id="RRC_REESTAB_REJECT",
                category="protocol",
                title="RRC 重建被拒绝",
                fact=(f"帧 {recovery.start_frame}: RRC Reestablishment Request "
                      f"→ 帧 {event.frame}: RRC Reject{cause_text}"),
                probable_causes=("无线链路恢复失败", "目标小区未准备就绪", "UE 上下文不存在"),
                confidence=Confidence.HIGH,
                evidence_frames=tuple(e.frame for e in recovery.events),
            )
            closed = recovery.finalize(RecoveryOutcome.EXPLICIT_FAILURE, diagnosis)
            self._completed_recovery.append(closed)
            self._recovery_trackers.remove(recovery)
            self._mark_event_ownership(event, "radio_recovery", recovery.event_id,
                                       "failure_terminal", Confidence.HIGH)
            return

        # 步骤 2：匹配 PENDING_RRC 接入尝试
        pending = self._match_reject_to_pending_rrc(event)
        if pending is not None:
            self._open_attempts.remove(pending)
            self._unregister_keys(pending)
            pending.lifecycle = LifecycleState.CLOSED
            pending.freeze_access_terminal(event.frame, event.epoch_time, event.sub_index)
            # 检查是否有 RRC Reject cause
            cause_text = _map_cause_to_text(event)
            probable_causes = (
                ("等待时间", "准入或资源限制")
                if cause_text is None else
                (cause_text,)
            )
            diagnosis = Diagnosis(
                rule_id="RRC_REJECT",
                category="protocol",
                title="RRC 拒绝",
                fact=f"帧 {event.frame}: 网络下发 RRC Reject",
                probable_causes=probable_causes,
                confidence=Confidence.HIGH,
                evidence_frames=(event.frame,),
            )
            closed = pending.finalize(AttemptOutcome.EXPLICIT_FAILURE, event,
                                      diagnosis, "rrc_setup")
            # 保持 flow_type = RRC_ESTABLISHMENT（如果尚未分类）
            if pending.flow_type == FlowType.RRC_ESTABLISHMENT:
                closed.flow_type = FlowType.RRC_ESTABLISHMENT
                closed.analysis_scope = FlowType.RRC_ESTABLISHMENT.value
            self._completed_access.append(closed)
            self._mark_event_ownership(event, "access", pending.attempt_id,
                                       "failure_terminal", Confidence.HIGH)
            return

        # 步骤 3：无匹配 → 未归属 RRC Reject

    def _close_with_precise_match(self, event: SignalEvent, rule_id: str,
                                    title: str, fact: str, cause_text: str,
                                    stage: str) -> None:
        """使用统一精确匹配关闭尝试（强键未命中时不得靠时间窗口误关其他 UE）。"""
        ue_key = _extract_ue_key(event)
        matched = self.match_event_to_attempt(
            event, restrict_to_pending=True, allow_time_fallback=not _has_strong_ue_key(ue_key)
        )
        if matched is None:
            if _has_strong_ue_key(ue_key):
                return
            candidates = []
            for active in self._open_attempts:
                if active.lifecycle in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
                    continue
                if self._attempt_conflicts(active, ue_key):
                    continue
                if active.contains_event_in_window(event, self.f1_ngap_bridge_window):
                    candidates.append(active)
            if len(candidates) == 1:
                matched = candidates[0]
            else:
                return

        self._open_attempts.remove(matched)
        self._unregister_keys(matched)
        matched.lifecycle = LifecycleState.CLOSED
        matched.freeze_access_terminal(event.frame, event.epoch_time, event.sub_index)

        probable_causes = (cause_text,)
        diagnosis = Diagnosis(
            rule_id=rule_id,
            category="protocol",
            title=title,
            fact=fact,
            probable_causes=probable_causes,
            confidence=Confidence.HIGH,
            evidence_frames=(event.frame,),
        )
        closed = matched.finalize(AttemptOutcome.EXPLICIT_FAILURE, event,
                                  diagnosis, stage)
        self._completed_access.append(closed)
        self._mark_event_ownership(event, "access", matched.attempt_id,
                                   "failure_terminal", Confidence.HIGH)

    def _handle_ue_terminated(self, event: SignalEvent, matched: Any = _UNSET) -> bool:
        """处理 UE 主动注销：在成功前终止尝试。返回 True 表示已关闭成功前尝试。"""
        if matched is _UNSET:
            matched = self._resolve_lifecycle_owner(event)
        if matched is None or matched.lifecycle in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
            return False

        if matched in self._open_attempts:
            self._open_attempts.remove(matched)
            self._unregister_keys(matched)
        if matched in self._msg5_bridge_pool:
            self._msg5_bridge_pool.remove(matched)
        matched.lifecycle = LifecycleState.CLOSED
        matched.freeze_access_terminal(event.frame, event.epoch_time, event.sub_index)

        self._create_release_transaction(matched, event, post_success_normal=False)

        stage_text = "RRC 建链后" if matched._seen_msg5 else "RRC 建链中"
        diagnosis = Diagnosis(
            rule_id="UE_TERMINATED",
            category="protocol",
            title="终端主动终止（计为接入失败）",
            fact=(f"帧 {event.frame}: UE 发起 Deregistration request (UE originating)，"
                  f"接入流程被终止。"),
            probable_causes=(
                "用户操作", "UE 策略",
                "SIM/网络状态变化", "上层业务触发",
            ),
            confidence=Confidence.HIGH,
            evidence_frames=(event.frame,),
        )
        closed = matched.finalize(AttemptOutcome.UE_TERMINATED, event,
                                  diagnosis, stage_text)
        self._completed_access.append(closed)
        self._mark_event_ownership(event, "access", matched.attempt_id,
                                   "failure_terminal", Confidence.HIGH)
        return True

    def _determine_pending_expectation(self, active: _ActiveAttempt,
                                         release_event: SignalEvent) -> dict:
        """按优先级确定 Release 发生时的 PendingExpectation。

        优先级表（Section 3.1）：
        1: MSG4 seen, no MSG5 → RRC建链/超时
        2: Identity Request, no Response → 身份识别/超时
        3: Auth Request, no Response → 鉴权/超时
        4: Security Mode Command, no paired Complete → 安全模式保护/超时
        5: RRC Reconfig, no Complete → 无线重配置/超时
        6: ContextSetupRequest, no ContextSetupResponse → 上下文建立/超时
        7: Release with parseable cause → 上下文释放
        8: No evidence → 未分类/抓包不完整

        Returns dict with: result, failure_category, failure_subtype, stage, fact
        """
        # Priority 1: MSG4 后无 MSG5
        if active._seen_msg4 and not active._seen_msg5:
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "MSG4 后未收到 MSG5",
                "stage": "rrc_setup",
                "title": "超时失败：MSG4 后未收到 MSG5，随后触发上下文释放",
                "fact": (f"帧 {active._msg4_frame}: 网络下发 MSG4，"
                         f"帧 {release_event.frame}: 收到 Release（{release_event.message_types}），"
                         f"未观察到 MSG5（RRC Setup Complete）"),
                "probable_causes": (
                    "UE 未收到 MSG4", "UE 未完成建链",
                    "MSG5 上行失败", "基站未收到 MSG5",
                ),
            }

        # Priority 2: Identity Request 后无 Identity Response
        if active._seen_identity_request and not active._seen_identity_response:
            paging_note = ""
            if active._seen_paging:
                paging_note = (f" 后续帧 {active._paging_frame} 观察到 Paging，"
                               f"但不构成 Identity Response。")
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "Identity Response 缺失",
                "stage": "identity_identification",
                "title": "超时失败：Identity Request 后未收到 Identity Response，随后发生上下文释放",
                "fact": (f"已发送 Identity Request，"
                         f"帧 {release_event.frame}: 收到 Release，"
                         f"未收到 Identity Response。{paging_note}"),
                "probable_causes": (
                    "UE/SIM 身份识别处理异常",
                    "上行调度或无线链路问题",
                    "NAS 消息传输/完整性问题",
                ),
            }

        # Priority 3: Auth Request 后无 Auth Response
        if active._seen_auth_request and not active._seen_auth_response:
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "Authentication Response 缺失",
                "stage": "authentication",
                "title": "超时失败：Authentication Request 后未收到 Authentication Response，随后发生上下文释放",
                "fact": (f"已发送 Authentication Request，"
                         f"帧 {release_event.frame}: 收到 Release，"
                         f"未收到 Authentication Response"),
                "probable_causes": (
                    "UE/USIM 鉴权处理异常",
                    "上行调度或无线链路问题",
                    "NAS 完整性/编码问题",
                    "AMF/AUSF/UDM 侧上下文或密钥协商问题",
                ),
            }

        # Priority 4: Security Mode Command 后无配对 Complete
        if active._seen_security_mode_command and not active._security_complete_after_last_cmd:
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "Security Mode Complete 缺失",
                "stage": "security_mode",
                "title": "超时失败：最后一个 Security Mode Command 后未收到对应的 Security Mode Complete，随后发生上下文释放",
                "fact": (f"帧 {active._last_security_mode_command_frame}: 最后下发 Security Mode Command，"
                         f"帧 {release_event.frame}: 收到 Release，"
                         f"未收到对应的 Security Mode Complete"),
                "probable_causes": (
                    "安全算法或完整性/加密配置不兼容",
                    "密钥派生或 NAS 安全上下文问题",
                    "UE 安全模式处理异常",
                    "下行命令或上行完成消息传输失败",
                ),
            }

        # Priority 5: RRC Reconfig 后无 Reconfig Complete
        if active._seen_rrc_reconfig and not active._seen_rrc_reconfig_complete:
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "RRC Reconfiguration Complete 缺失",
                "stage": "context_setup",
                "title": "超时失败：RRC Reconfiguration 后未收到 RRC Reconfiguration Complete，随后发生上下文释放",
                "fact": (f"已下发 RRC Reconfiguration，"
                         f"帧 {release_event.frame}: 收到 Release，"
                         f"未收到 RRC Reconfiguration Complete"),
                "probable_causes": (
                    "无线重配置失败", "UE 不兼容配置",
                    "下行/上行传输问题",
                ),
            }

        # Priority 6: ContextSetupRequest 后无 ContextSetupResponse
        if active._seen_initial_context_setup_request and not active._seen_context_setup_response:
            return {
                "result": "failure",
                "failure_category": "timeout",
                "failure_subtype": "上下文建立未完成",
                "stage": "context_setup",
                "title": "超时失败：InitialContextSetupRequest 后未收到 InitialContextSetupResponse，随后发生上下文释放",
                "fact": (f"已下发 InitialContextSetupRequest，"
                         f"帧 {release_event.frame}: 收到 Release，"
                         f"未收到 InitialContextSetupResponse"),
                "probable_causes": (
                    "gNB-CU/DU 上下文建立失败",
                    "无线资源配置问题",
                ),
            }

        # Priority 7: Release with parseable cause (v5: 归入"其他"而非独立类别)
        cause_text = _map_cause_to_text(release_event)
        if cause_text:
            return {
                "result": "failure",
                "failure_category": "other",
                "failure_subtype": f"上下文释放（{cause_text}）",
                "stage": active.current_stage,
                "title": "上下文提前释放",
                "fact": (f"帧 {release_event.frame}: 接入成功前收到上下文释放"
                         f"（{cause_text}）"),
                "probable_causes": (cause_text,),
            }

        # Priority 8: No clear evidence
        return {
            "result": "unclassified",
            "failure_category": "capture_incomplete",
            "failure_subtype": "抓包不完整",
            "stage": active.current_stage,
            "title": "未分类：抓包不完整",
            "fact": (f"帧 {release_event.frame}: 收到 Release，"
                     f"但无法确定明确的等待阶段和失败原因"),
            "probable_causes": ("抓包截断", "信令在其他接口"),
        }

    def _handle_release_before_success(self, event: SignalEvent, matched: Any = _UNSET):
        """处理成功前的上下文释放：使用 PendingExpectation 优先级判定 + 强键冲突与代际保护。"""
        if matched is _UNSET:
            matched = self._resolve_lifecycle_owner(event)

        if matched is None or matched.lifecycle in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
            return
        if matched not in self._open_attempts:
            return
        if self._has_generation_conflict(event, matched):
            return

        expectation = self._determine_pending_expectation(matched, event)
        if matched in self._open_attempts:
            self._open_attempts.remove(matched)
            self._unregister_keys(matched)
        if matched in self._msg5_bridge_pool:
            self._msg5_bridge_pool.remove(matched)
        matched.lifecycle = LifecycleState.CLOSED
        matched.freeze_access_terminal(event.frame, event.epoch_time, event.sub_index)

        result = expectation["result"]
        failure_cat = expectation["failure_category"]
        if result == "failure" and failure_cat == "timeout":
            outcome = AttemptOutcome.TIMEOUT_FAILURE
        elif result == "failure":
            outcome = AttemptOutcome.EXPLICIT_FAILURE
        else:
            outcome = AttemptOutcome.INCOMPLETE_CAPTURE

        diagnosis = Diagnosis(
            rule_id=f"RELEASE_{expectation['failure_category'].upper()}",
            category="timeout" if outcome == AttemptOutcome.TIMEOUT_FAILURE else "incomplete",
            title=expectation["title"],
            fact=expectation["fact"],
            probable_causes=expectation.get("probable_causes", ()),
            confidence=Confidence.HIGH,
            evidence_frames=(event.frame,),
        )
        closed = matched.finalize(outcome, event, diagnosis, expectation["stage"])
        closed.failure_subtype = expectation.get("failure_subtype", "")
        self._completed_access.append(closed)
        self._mark_event_ownership(event, "access", matched.attempt_id,
                                   "failure_terminal", Confidence.HIGH)

    # ---- 内部辅助 ----

    def _close_active_with_failure(self, event: SignalEvent, rule_id: str,
                                    title: str, stage: str) -> None:
        """旧接口兼容：使用精确匹配关闭活跃尝试。"""
        cause_text = _map_cause_to_text(event) or "见协议 cause 字段"
        self._close_with_precise_match(event, rule_id, title,
                                         f"帧 {event.frame}: {title}",
                                         cause_text, stage)

    def _register_keys(self, attempt: "_ActiveAttempt", ue_key: UeKey):
        """按接口与 ID 类型分桶注册，F1 DU 本地 ID 按 DU 上下文隔离，支持多代并存。"""
        if ue_key.f1_du_context:
            attempt._known_f1_du_ctx.add(ue_key.f1_du_context)
        if ue_key.f1_du_ue_id:
            attempt._known_f1_du.add(ue_key.f1_du_ue_id)
            scoped = (ue_key.f1_du_context, ue_key.f1_du_ue_id)
            attempt._known_f1_du_scoped.add(scoped)
            self._idx_f1_du.setdefault(scoped, set()).add(attempt)
            self._idx_f1_du_raw.setdefault(ue_key.f1_du_ue_id, set()).add(attempt)
        pairs = (
            (self._idx_f1_cu, attempt._known_f1_cu, ue_key.f1_cu_ue_id),
            (self._idx_ran, attempt._known_ran, ue_key.ran_ue_ngap_id),
            (self._idx_amf, attempt._known_amf, ue_key.amf_ue_ngap_id),
            (self._idx_rrc_init, attempt._known_rrc_init, ue_key.rrc_initial_ue_id),
            (self._idx_nas_tmsi, attempt._known_nas_tmsi, ue_key.nas_5g_tmsi),
        )
        for bucket, known_set, val in pairs:
            if val:
                known_set.add(val)
                bucket.setdefault(val, set()).add(attempt)
        if ue_key.f1_cu_ue_id:
            self._f1_key_map[ue_key.f1_cu_ue_id] = attempt
        if ue_key.f1_du_ue_id:
            self._f1_key_map[ue_key.f1_du_ue_id] = attempt

    def _unregister_keys(self, attempt: "_ActiveAttempt"):
        """仅精确移除当前代次成员（discard），严禁 pop 误删同键其他代或同号其他 DU。"""
        for scoped in attempt._known_f1_du_scoped:
            members = self._idx_f1_du.get(scoped)
            if members is not None:
                members.discard(attempt)
                if not members:
                    del self._idx_f1_du[scoped]
        for val in attempt._known_f1_du:
            members = self._idx_f1_du_raw.get(val)
            if members is not None:
                members.discard(attempt)
                if not members:
                    del self._idx_f1_du_raw[val]
        pairs = (
            (self._idx_f1_cu, attempt._known_f1_cu),
            (self._idx_ran, attempt._known_ran),
            (self._idx_amf, attempt._known_amf),
            (self._idx_rrc_init, attempt._known_rrc_init),
            (self._idx_nas_tmsi, attempt._known_nas_tmsi),
        )
        for bucket, known_set in pairs:
            for val in known_set:
                members = bucket.get(val)
                if members is not None:
                    members.discard(attempt)
                    if not members:
                        del bucket[val]
        for val in attempt._known_f1_cu:
            if self._f1_key_map.get(val) is attempt:
                del self._f1_key_map[val]
        for val in attempt._known_f1_du:
            if self._f1_key_map.get(val) is attempt:
                del self._f1_key_map[val]

    def _finalize_attempt(self, active: "_ActiveAttempt",
                          outcome: AttemptOutcome, reason: str):
        active.lifecycle = LifecycleState.CLOSED
        diag = Diagnosis(
            rule_id="TIMEOUT" if outcome == AttemptOutcome.TIMEOUT_FAILURE else "INCOMPLETE",
            category="timeout" if outcome == AttemptOutcome.TIMEOUT_FAILURE else "incomplete",
            title=reason,
            fact=reason,
            probable_causes=(),
            confidence=Confidence.MEDIUM,
            evidence_frames=tuple(e.frame for e in active.events[-3:]),
        )
        closed = active.finalize(outcome, None, diag, active.current_stage)
        self._completed_access.append(closed)

    def _recompute_frame_ownership(self, frame: int) -> None:
        """按确定性决胜键 (role_priority DESC, sub_index ASC, owner_kind ASC, owner_id ASC) 选出物理帧代表项。"""
        sub_keys = self._frame_sub_keys.get(frame)
        if not sub_keys:
            self._frame_ownership.pop(frame, None)
            return
        best = None
        best_rank = None
        for ek in sub_keys:
            sub_idx = ek[1]
            for fo in self._event_ownership.get(ek, ()):
                rank = (-_ownership_role_priority(fo), sub_idx, fo.owner_kind, fo.owner_id)
                if best_rank is None or rank < best_rank:
                    best_rank = rank
                    best = fo
        if best is None:
            self._frame_ownership.pop(frame, None)
        else:
            self._frame_ownership[frame] = best

    def _mark_event_ownership(self, event: SignalEvent, kind: str, owner_id: str,
                               role: str, confidence: Confidence):
        self._mark_frame_ownership(event.frame, kind, owner_id, role, confidence, sub_index=event.sub_index)

    def _unmark_event_ownership(self, event: SignalEvent, kind: str, owner_id: str):
        """精准移除误写入的归属项（如 PDU 严格匹配失败转 orphan 时撤销先写的 access 归属）。"""
        ek = (event.frame, event.sub_index)
        records = self._event_ownership.get(ek)
        if not records:
            return
        filtered = [fo for fo in records if not (fo.owner_kind == kind and fo.owner_id == owner_id)]
        if len(filtered) == len(records):
            return
        if filtered:
            self._event_ownership[ek] = filtered
        else:
            del self._event_ownership[ek]
            if event.frame in self._frame_sub_keys:
                self._frame_sub_keys[event.frame].discard(ek)
                if not self._frame_sub_keys[event.frame]:
                    del self._frame_sub_keys[event.frame]
        self._recompute_frame_ownership(event.frame)

    def _mark_frame_ownership(self, frame: int, kind: str, owner_id: str,
                               role: str, confidence: Confidence, sub_index: int = 0):
        from .models import FrameOwnership
        ek = (frame, sub_index)
        new_fo = FrameOwnership(owner_kind=kind, owner_id=owner_id, role=role, confidence=confidence)
        records = self._event_ownership.setdefault(ek, [])
        self._frame_sub_keys.setdefault(frame, set()).add(ek)
        for i, existing in enumerate(records):
            if existing.owner_kind == kind and existing.owner_id == owner_id:
                if (_ownership_role_priority(new_fo) > _ownership_role_priority(existing)
                        or (_ownership_role_priority(new_fo) == _ownership_role_priority(existing)
                            and new_fo.confidence.order > existing.confidence.order)):
                    records[i] = new_fo
                self._recompute_frame_ownership(frame)
                return
        records.append(new_fo)
        self._recompute_frame_ownership(frame)

    # ---- v12: PDU 证据辅助方法 ----

    @staticmethod
    def _is_pdu_nas_event(event: SignalEvent) -> bool:
        """判断是否为 NAS-5GS PDU 会话建立消息（非纯承载资源消息）。

        v18/Section 5.1 & 0.3.4: 优先使用 nas-5gs.sm.message_type 权威字段，
        SM type 不为 None 时不因 Info 文本含资源消息名而排除。
        同时包含 PDUSessionResourceSetupRequest 和 DL NAS transport
        (PDU session establishment accept) 的帧应同时产生两类证据。

        严格区分：
        - 有 PDU SM type (0xC1/0xC2/0xC3) → True（即使 Info 含资源类型）
        - 纯 NGAP PDUSessionResourceSetupRequest/Response（无 SM type）→ False
        - Info 文本含 PDU establishment → True（降级）
        """
        # 步骤 1: 优先使用 nas-5gs.sm.message_type（0xC1/0xC2/0xC3）
        # v18: SM type 是权威字段，不因 Info 文本含资源消息名而排除。
        # 同时包含 PDUSessionResourceSetupRequest 和 DL NAS transport
        # (PDU session establishment accept) 的帧应同时产生两类证据。
        if event.nas_sm_type is not None:
            from .event_extractor import classify_nas_sm_type
            if classify_nas_sm_type(event.nas_sm_type) is not None:
                return True

        # 步骤 2: 没有 SM type 时，排除纯承载资源消息
        resource_types = [
            "PDUSessionResourceSetupRequest",
            "PDUSessionResourceSetupResponse",
        ]
        if _has_any_message(event, resource_types):
            return False

        # 步骤 3: 降级使用 Info 文本
        pdu_nas_types = [
            "PDU session establishment request",
            "PDU session establishment accept",
            "PDU session establishment reject",
        ]
        return _has_any_message(event, pdu_nas_types)

    @staticmethod
    def _is_pdu_resource_event(event: SignalEvent) -> bool:
        """判断是否为 NGAP/F1AP PDUSessionResource 承载消息。"""
        resource_types = [
            "PDUSessionResourceSetupRequest",
            "PDUSessionResourceSetupResponse",
        ]
        return _has_any_message(event, resource_types)

    def _build_access_identity(self, active: _ActiveAttempt) -> AccessIdentity:
        """为成功 attempt 构建冻结的 AccessIdentity。

        P0-2: 使用 active.generation（创建时冻结值），不使用 self._access_counter。
        """
        return AccessIdentity(
            attempt_id=active.attempt_id,
            generation=active.generation,
            ue_keys=tuple(active.ue_keys),
            success_terminal_frame=active._access_terminal_frame,
            success_terminal_time=active._access_terminal_time,
        )

    def _extract_pdu_evidence(self, event: SignalEvent) -> PduMessageEvidence | None:
        """从 SignalEvent 提取结构化的 PDU 消息证据（v13：NAS 5GSM 权威）。

        规则（Section 4.1）：
        1. 优先使用 nas-5gs.sm.message_type（0xC1/0xC2/0xC3）
        2. 已解码的 NAS-5GS 消息名可作为降级来源，但必须同时存在 nas-5gs 协议层
        3. nas_sm_type 与已解码消息名冲突时，标记 AMBIGUOUS，不判已建立
        4. Info 文本不能独立生成证据
        """
        from .event_extractor import has_nas_5gs_protocol, classify_nas_sm_type, check_nas_sm_type_conflict

        # 步骤 1：必须包含 nas-5gs 协议层
        if not has_nas_5gs_protocol(event):
            return None

        # 步骤 2：确定是否是 NAS PDU 事件
        if not self._is_pdu_nas_event(event):
            return None

        # 步骤 3：以 NAS SM type 为权威来源确定消息类别
        nas_sm_class = classify_nas_sm_type(event.nas_sm_type)

        # 步骤 4：从信息文本确定消息类别（仅作为降级来源）
        info_message = None
        if _has_message_type(event, "PDU session establishment request"):
            info_message = "request"
        elif _has_message_type(event, "PDU session establishment accept"):
            info_message = "accept"
        elif _has_message_type(event, "PDU session establishment reject"):
            info_message = "reject"

        # 步骤 5：冲突检测
        has_conflict = check_nas_sm_type_conflict(
            event.nas_sm_type, event.nas_sm_decoded_name)

        # 步骤 6：确定最终消息类别和来源
        if nas_sm_class is not None:
            message = nas_sm_class
            source = "nas_sm_type"
        elif info_message is not None:
            # 降级：使用已解码的消息名（必须有 nas-5gs 协议层，已在步骤 1 验证）
            message = info_message
            source = "nas_5gs_decoded_name"
        else:
            return None

        # 步骤 7：构建证据
        protocol_layer = "nas-5gs"
        source_field = ""
        if event.nas_sm_type is not None:
            source_field = f"nas-5gs.sm.message_type={event.nas_sm_type}"

        # 置信度评估
        confidence = Confidence.LOW
        ue_key = _extract_ue_key(event)

        # 有强 UE key + 无冲突 = HIGH
        has_strong_ue = bool(
            ue_key.f1_cu_ue_id or ue_key.f1_du_ue_id
            or ue_key.ran_ue_ngap_id or ue_key.amf_ue_ngap_id
        )
        if event.nas_sm_type is not None and has_strong_ue and not has_conflict:
            confidence = Confidence.HIGH
        elif event.nas_sm_type is not None:
            confidence = Confidence.MEDIUM
        elif has_strong_ue:
            confidence = Confidence.MEDIUM
        # else: LOW (Info-based but has nas-5gs protocol)

        # 如果存在冲突，置信度降为 LOW 并标记来源
        if has_conflict:
            confidence = Confidence.LOW
            source = "nas_sm_type"  # 仍以 SM type 为准，但标记冲突

        # 方向归一化（v13：使用箭头前后位置判断）
        direction_class = "unknown"
        if event.direction:
            d = event.direction
            if "→" in d:
                # 有箭头：取箭头前面的部分判断源侧
                before_arrow = d.split("→")[0].strip()
                if "UE" in before_arrow:
                    direction_class = "ul"
                else:
                    direction_class = "dl"
            elif d.startswith("UE"):
                direction_class = "ul"
            elif not d.startswith("UE"):
                direction_class = "dl"

        # 构建规范化 UE identity key
        ue_identity = (
            ue_key.f1_cu_ue_id or "",
            ue_key.f1_du_ue_id or "",
            ue_key.ran_ue_ngap_id or "",
            ue_key.amf_ue_ngap_id or "",
            ue_key.rrc_initial_ue_id or "",
            ue_key.nas_5g_tmsi or "",
        )

        return PduMessageEvidence(
            procedure="establishment",
            message=message,
            pdu_session_id=event.pdu_session_id,
            ue_key=ue_key,
            frame=event.frame,
            epoch_time=event.epoch_time,
            direction=event.direction if event.direction else "",
            protocol_layer=protocol_layer,
            source_field=source_field,
            confidence=confidence,
            nas_sm_type=event.nas_sm_type,
            dnn=event.dnn,
            s_nssai=(f"{event.s_nssai_sst}:{event.s_nssai_sd}"
                     if event.s_nssai_sst else None),
            ss_cmode=event.ssc_mode,
            direction_class=direction_class,
            source=source,
            ue_identity_key=ue_identity,
            nas_sm_decoded_name=event.nas_sm_decoded_name,
            sub_index=event.sub_index,
        )

    # ---- v12: 严格 PDU 匹配 ----

    def _ue_keys_compatible(self, key1, key2) -> bool:
        """v2.1: 检查两个 UeKey 是否兼容（强键/DU 上下文冲突否决 + 禁止未知/共享 SCTP 伪兼容）。"""
        if key1 is None or key2 is None:
            return False
        if _f1_du_context_conflicts(getattr(key1, "f1_du_context", None), getattr(key2, "f1_du_context", None)):
            return False

        strong_fields = ['f1_cu_ue_id', 'f1_du_ue_id', 'ran_ue_ngap_id', 'amf_ue_ngap_id']
        weak_fields = ['rrc_initial_ue_id', 'nas_5g_tmsi']

        has_match = False
        has_conflict = False

        for f in strong_fields + weak_fields:
            v1 = getattr(key1, f, None)
            v2 = getattr(key2, f, None)
            if v1 is not None and v2 is not None:
                if v1 == v2:
                    has_match = True
                else:
                    has_conflict = True
                    break

        if has_conflict:
            return False
        if has_match:
            return True

        # 仅在双侧均无强标识且非未知/非共享 SCTP 流时允许 SCTP 弱回退
        if (hasattr(key1, 'has_sctp_pair') and key1.has_sctp_pair()
                and hasattr(key2, 'has_sctp_pair') and key2.has_sctp_pair()
                and self._is_usable_sctp(key1) and self._is_usable_sctp(key2)):
            if (key1.sctp_assoc_index == key2.sctp_assoc_index
                    and key1.sctp_stream_id == key2.sctp_stream_id):
                return True

        return False

    def _match_pdu_to_attempt(self, event: SignalEvent,
                               ue_key: UeKey) -> _ActiveAttempt | None:
        """严格 PDU 事件匹配（v2.1：O(1) 哈希分桶 + 封存隔离 + (frame, sub_index) 终点边界）。"""
        evidence = self._extract_pdu_evidence(event)
        if evidence is None:
            return None

        soft_candidates: list[tuple[int, _ActiveAttempt]] = []
        strong_cross_window: list[tuple[int, _ActiveAttempt]] = []
        ev_key = _event_key(event)

        for score, active in self._lookup_bucket_candidates(ue_key):
            if active.lifecycle != LifecycleState.SUCCEEDED or active._sealed:
                continue
            if active._access_terminal_time is not None:
                gap = event.epoch_time - active._access_terminal_time
                term_key = active._access_terminal_event_key or (active._access_terminal_frame or 0, 0)
                if gap < 0 or ev_key < term_key:
                    continue
                in_window = gap <= self.pdu_observation_window
            else:
                in_window = True

            if in_window:
                soft_candidates.append((score, active))
            elif score >= 40:
                strong_cross_window.append((score, active))

        candidates = soft_candidates
        if not candidates and strong_cross_window:
            for score, active in strong_cross_window:
                next_attempt_start = self._find_next_attempt_start_for_ue(
                    active, event.epoch_time)
                if next_attempt_start is not None:
                    continue
                candidates.append((score, active))

        if not candidates:
            return None

        candidates.sort(key=lambda x: x[0], reverse=True)
        if len(candidates) == 1 or candidates[0][0] > candidates[1][0]:
            return candidates[0][1]
        return None

    def _find_next_attempt_start_for_ue(
        self, target: _ActiveAttempt, event_time: float
    ) -> float | None:
        """O(1) 哈希分桶查找同一 UE 的下一次尝试起始时间（F1 DU 仅限同 DU 上下文）。"""
        term_t = target._access_terminal_time or target.end_time
        for scoped in target._known_f1_du_scoped:
            for other in self._idx_f1_du.get(scoped, ()):
                if other is target or other.lifecycle == LifecycleState.CLOSED:
                    continue
                if other.start_time > term_t and other.start_time <= event_time:
                    return other.start_time
        for bucket, known in (
            (self._idx_f1_cu, target._known_f1_cu),
            (self._idx_ran, target._known_ran),
            (self._idx_amf, target._known_amf),
            (self._idx_rrc_init, target._known_rrc_init),
            (self._idx_nas_tmsi, target._known_nas_tmsi),
        ):
            for val in known:
                for other in bucket.get(val, ()):
                    if other is target or other.lifecycle == LifecycleState.CLOSED:
                        continue
                    if other.start_time > term_t and other.start_time <= event_time:
                        return other.start_time
        return None

    @staticmethod
    def _is_same_ue_key(a: UeKey, b: UeKey) -> bool:
        """检查两个 UeKey 是否指向同一 UE（任何强标识匹配，F1 本地 ID 需同 DU 上下文）。"""
        if _f1_du_context_conflicts(a.f1_du_context, b.f1_du_context):
            return False
        if a.f1_cu_ue_id and b.f1_cu_ue_id and a.f1_cu_ue_id == b.f1_cu_ue_id:
            return True
        if a.f1_du_ue_id and b.f1_du_ue_id and a.f1_du_ue_id == b.f1_du_ue_id:
            return True
        if a.ran_ue_ngap_id and b.ran_ue_ngap_id and a.ran_ue_ngap_id == b.ran_ue_ngap_id:
            return True
        if a.amf_ue_ngap_id and b.amf_ue_ngap_id and a.amf_ue_ngap_id == b.amf_ue_ngap_id:
            return True
        if a.rrc_initial_ue_id and b.rrc_initial_ue_id and a.rrc_initial_ue_id == b.rrc_initial_ue_id:
            return True
        if a.nas_5g_tmsi and b.nas_5g_tmsi and a.nas_5g_tmsi == b.nas_5g_tmsi:
            return True
        return False

    def _validate_pdu_pairing(self, request: PduMessageEvidence,
                               accept_or_reject: PduMessageEvidence) -> tuple[bool, str]:
        """验证 Request 与 Accept/Reject 的严格配对条件。

        返回 (is_valid, reason)：
        - is_valid: True 表示配对有效
        - reason: 配对通过或失败的原因（供诊断窗口显示）

        必须满足的条件（Section 3.2）：
        1. 同一 attempt 观察窗口
        2. UE key 强匹配
        3. pdu_session_id 相同
        4. Accept/Reject 帧号 > Request
        5. 方向正确
        6. NAS 5GSM procedure/session 上下文一致
        """
        reasons: list[str] = []

        # 条件 2：UE key 强匹配
        ue_match = False
        if request.ue_key and accept_or_reject.ue_key:
            if (hasattr(request.ue_key, 'matches_exact')
                    and request.ue_key.matches_exact(accept_or_reject.ue_key)):
                ue_match = True
                reasons.append("UE key 精确匹配")
            elif (hasattr(request.ue_key, 'matches_sctp')
                    and request.ue_key.matches_sctp(accept_or_reject.ue_key)):
                # SCTP 匹配只是弱证据，还需要其他条件
                reasons.append("UE key SCTP 匹配（弱）")

        if not ue_match and request.ue_key and accept_or_reject.ue_key:
            # 检查是否有共同的非 None 强标识
            has_strong = False
            req_ue = request.ue_key
            ack_ue = accept_or_reject.ue_key
            if (req_ue.f1_cu_ue_id and ack_ue.f1_cu_ue_id
                    and req_ue.f1_cu_ue_id == ack_ue.f1_cu_ue_id):
                has_strong = True
            elif (req_ue.f1_du_ue_id and ack_ue.f1_du_ue_id
                    and req_ue.f1_du_ue_id == ack_ue.f1_du_ue_id):
                has_strong = True
            elif (req_ue.ran_ue_ngap_id and ack_ue.ran_ue_ngap_id
                    and req_ue.ran_ue_ngap_id == ack_ue.ran_ue_ngap_id):
                has_strong = True
            elif (req_ue.amf_ue_ngap_id and ack_ue.amf_ue_ngap_id
                    and req_ue.amf_ue_ngap_id == ack_ue.amf_ue_ngap_id):
                has_strong = True
            if has_strong:
                ue_match = True
                reasons.append("UE key 强标识匹配")

        if not ue_match:
            return False, "UE key 不匹配：Request 和 Accept/Reject 的 UE 标识不一致"

        # 条件 3：PDU Session ID 相同
        if request.pdu_session_id and accept_or_reject.pdu_session_id:
            if request.pdu_session_id == accept_or_reject.pdu_session_id:
                reasons.append(f"PDU Session ID={request.pdu_session_id} 匹配")
            else:
                return False, (f"PDU Session ID 不匹配："
                              f"Request={request.pdu_session_id}, "
                              f"Accept/Reject={accept_or_reject.pdu_session_id}")
        elif request.pdu_session_id or accept_or_reject.pdu_session_id:
            # 一方有 Session ID，另一方没有 → 降低置信度但不拒绝
            reasons.append("PDU Session ID 不完整（一方缺失），降低置信度")

        # 条件 4：Accept/Reject 事件键 (frame, sub_index) 严格大于 Request
        req_key = (request.frame, request.sub_index)
        ack_key = (accept_or_reject.frame, accept_or_reject.sub_index)
        if ack_key > req_key:
            reasons.append(f"帧序正确：Request({request.frame}:{request.sub_index}) < "
                          f"Response({accept_or_reject.frame}:{accept_or_reject.sub_index})")
        else:
            return False, (f"帧序错误：Request({request.frame}:{request.sub_index}) >= "
                          f"Response({accept_or_reject.frame}:{accept_or_reject.sub_index})")

        # 条件 5：方向正确（v13 归一化）
        # Request 应为上行（ul）：UE → gNB/5GC
        # Accept/Reject 应为下行（dl）：gNB/5GC → UE
        req_dc = getattr(request, 'direction_class', 'unknown')
        ack_dc = getattr(accept_or_reject, 'direction_class', 'unknown')

        if req_dc != "unknown" and ack_dc != "unknown":
            if req_dc == "ul" and ack_dc == "dl":
                reasons.append("方向正确（UL Request → DL Response）")
            elif req_dc == ack_dc:
                # 方向相同：可能是测试数据（全部默认 UL），也可能是抓包点限制
                # 不得因此拒绝配对，但降低置信度
                reasons.append(f"方向相同({req_dc})，可能受抓包点限制，降低置信度")
            elif req_dc == "dl" and ack_dc == "ul":
                return False, (f"方向颠倒：Request 为 DL({request.direction})，"
                              f"Response 为 UL({accept_or_reject.direction})")
            else:
                # 一方 unknown，仍可配对但降低置信度
                reasons.append(f"方向部分可观测（Request={req_dc}, Response={ack_dc}），低置信度")
        elif request.direction and accept_or_reject.direction:
            # 回退：原始方向字符串匹配
            if request.direction == accept_or_reject.direction:
                reasons.append("方向未区分（可能为测试默认值或同抓包点），降低置信度")
            else:
                req_dir_ok = ("UE" in request.direction and "→" in request.direction)
                ack_dir_ok = ("UE" in accept_or_reject.direction and "→" in accept_or_reject.direction
                             and not accept_or_reject.direction.startswith("UE"))
                if req_dir_ok and ack_dir_ok:
                    reasons.append("方向正确")
                elif not req_dir_ok and not ack_dir_ok:
                    reasons.append("方向不可观测，降低置信度")
                else:
                    return False, (f"方向错误：Request({request.direction}) "
                                  f"vs Response({accept_or_reject.direction})")
        else:
            reasons.append("方向不可观测，低置信度")

        # 条件 6：DNN/S-NSSAI/SSC mode 辅助核对（非强制）
        if request.dnn and accept_or_reject.dnn:
            if request.dnn == accept_or_reject.dnn:
                reasons.append(f"DNN={request.dnn} 一致")
        if request.s_nssai and accept_or_reject.s_nssai:
            if request.s_nssai == accept_or_reject.s_nssai:
                reasons.append(f"S-NSSAI={request.s_nssai} 一致")

        reason_text = "；".join(reasons)
        return True, reason_text

    # ---- 最终处理 ----

    def finalize(self, capture: CaptureMetadata):
        """抓包结束后处理所有未完结与已封存的尝试（每条成功尝试唯一结算一次，O(N) 清理）。"""
        capture_end = (capture.last_frame_time
                       if capture.last_frame_time else 0.0)

        # 合并已封存 + 未封存成功尝试，去重并按 attempt_id 顺序唯一结算一次
        pending_succeeded: list[_ActiveAttempt] = []
        seen_succ: set[str] = set()
        for active in self._sealed_succeeded_attempts + self._succeeded_attempts:
            if active.attempt_id not in seen_succ:
                seen_succ.add(active.attempt_id)
                pending_succeeded.append(active)
        pending_succeeded.sort(key=lambda a: (a.start_frame, a.generation))
        self._sealed_succeeded_attempts.clear()
        self._succeeded_attempts.clear()

        for active in pending_succeeded:
            self._unregister_keys(active)
            flow_type_name = active.flow_type.value
            completed_stage = "context_setup"
            evidence_level = "CONTEXT_CONFIRMED_NAS_PROTECTED"

            has_nas_accept = any(
                _has_message_type(e, "Registration accept")
                or _has_message_type(e, "Service accept")
                for e in active.events
            )
            if has_nas_accept:
                evidence_level = "STRICT_NAS_VISIBLE"
                completed_stage = ("registration_confirm"
                                   if active.flow_type == FlowType.INITIAL_REGISTRATION
                                   else "radio_config_complete")

            terminal_frame = active._access_terminal_frame or active.end_frame
            diagnosis = Diagnosis(
                rule_id=f"SUCCESS_{flow_type_name.upper()}",
                category="success",
                title=f"{flow_type_name} 接入成功",
                fact=(f"接入成功。起始帧: {active.start_frame}，"
                      f"成功终点帧: {terminal_frame}"),
                probable_causes=(),
                confidence=Confidence.HIGH,
                evidence_frames=tuple(sorted(set(
                    e.frame for e in active.events))),
            )
            terminal_event = active._terminal_event
            if terminal_event is None:
                for e in reversed(active.events):
                    if _has_message_type(e, "InitialContextSetupResponse"):
                        terminal_event = e
                        break
            closed = active.finalize_success(
                terminal_event or active.events[-1],
                evidence_level, completed_stage, diagnosis)

            pdu = self._build_pdu_result(active, capture_end)
            closed.pdu_session = pdu
            if pdu.sessions:
                closed.pdu_sessions = list(pdu.sessions)
            if active.attempt_id in self._access_identities:
                closed.access_identity = self._access_identities[active.attempt_id]

            self._completed_access.append(closed)

        # 处理未完成的接入尝试（O(N) 清理）
        open_snapshot = list(self._open_attempts)
        self._open_attempts.clear()
        self._msg5_bridge_pool.clear()
        for active in open_snapshot:
            if active.lifecycle in (LifecycleState.SUCCEEDED, LifecycleState.CLOSED):
                continue
            self._unregister_keys(active)
            self._finalize_open_attempt(active, capture_end)

        # 结算兜底：对最终仍缺 IMSI 的已完成尝试，按 rrc_5g_s_tmsi_part1 只读反查唯一无歧义候选（绝不写回 _tmsi_to_imsi）
        if self._tmsi_to_imsi:
            for att in self._completed_access:
                if att.imsi:
                    continue
                cands = {
                    self._tmsi_to_imsi[t]
                    for ev in att.associated_events
                    if (t := _tmsi_from_rrc_part1(ev.rrc_5g_s_tmsi_part1)) and t in self._tmsi_to_imsi
                }
                if len(cands) == 1:
                    att.imsi = next(iter(cands))

        # 按起始帧与代次排序输出，保持确定性展示顺序
        self._completed_access.sort(key=lambda a: (a.start_frame, int(a.attempt_id[1:]) if a.attempt_id[1:].isdigit() else 0))

        # 处理未关闭的无线恢复 tracker（包括已被 advance_state 关闭的）
        for tracker in list(self._recovery_trackers):
            if tracker.closed:
                self._recovery_trackers.remove(tracker)
                # v6: 如果 tracker 被 advance_state 标记为 SUCCEEDED，需要正确 finalize
                if tracker.state == RecoveryState.SUCCEEDED:
                    diagnosis = Diagnosis(
                        rule_id="RRC_REESTAB_SUCCESS",
                        category="success",
                        title="RRC 重建成功",
                        fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request "
                              f"→ 帧 {tracker._complete_frame}: RRC Reestablishment Complete"),
                        probable_causes=(),
                        confidence=Confidence.HIGH,
                        evidence_frames=tuple(e.frame for e in tracker.events),
                    )
                    closed = tracker.finalize(RecoveryOutcome.SUCCESS, diagnosis)
                    self._completed_recovery.append(closed)
                elif tracker.state == RecoveryState.REJECTED:
                    # 已被 _handle_rrc_reject 处理并移除，不应到达这里
                    pass
                else:
                    # V15: tracker 被新 Request 边界关闭（非成功/非拒绝）
                    # state 为 REQUESTED 或 REESTABLISHMENT_RECEIVED
                    # → 判为未完成，原因明确为"在下一次重建立 Request 前未见 Complete"
                    boundary_info = ""
                    if tracker.next_request_boundary is not None:
                        boundary_info = (
                            f"，下一重建立 Request 始于帧 {tracker.next_request_boundary}"
                        )
                    if tracker.state == RecoveryState.REESTABLISHMENT_RECEIVED:
                        diagnosis = Diagnosis(
                            rule_id="RRC_REESTAB_NEW_REQUEST_BOUNDARY",
                            category="incomplete",
                            title="重建立未完成：在下一次重建立 Request 前未见 Complete",
                            fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request "
                                  f"→ 帧 {tracker._reestab_frame}: RRC Reestablishment"
                                  f"{boundary_info}，"
                                  f"未收到 RRC Reestablishment Complete"),
                            probable_causes=("UE 未完成重建立", "无线链路再次失败",
                                             "目标小区未就绪", "新 Request 发起"),
                            confidence=Confidence.MEDIUM,
                            evidence_frames=tuple(e.frame for e in tracker.events),
                        )
                    else:
                        diagnosis = Diagnosis(
                            rule_id="RRC_REESTAB_NEW_REQUEST_BOUNDARY",
                            category="incomplete",
                            title="重建立未完成：在下一次重建立 Request 前未见 Complete",
                            fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request"
                                  f"{boundary_info}，"
                                  f"未收到任何响应"),
                            probable_causes=("抓包截断", "无线链路失败",
                                             "目标小区未就绪", "新 Request 发起"),
                            confidence=Confidence.LOW,
                            evidence_frames=tuple(e.frame for e in tracker.events),
                        )
                    closed = tracker.finalize(RecoveryOutcome.INCOMPLETE, diagnosis)
                    self._completed_recovery.append(closed)
                continue
            self._recovery_trackers.remove(tracker)
            # 根据状态确定结果
            if tracker.state == RecoveryState.SUCCEEDED:
                # 已被 RRC Reestablishment Complete 关闭，不应到达这里
                diagnosis = Diagnosis(
                    rule_id="RRC_REESTAB_SUCCESS",
                    category="success",
                    title="RRC 重建成功",
                    fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request "
                          f"→ 帧 {tracker._complete_frame}: RRC Reestablishment Complete"),
                    probable_causes=(),
                    confidence=Confidence.HIGH,
                    evidence_frames=tuple(e.frame for e in tracker.events),
                )
                closed = tracker.finalize(RecoveryOutcome.SUCCESS, diagnosis)
            elif tracker.state == RecoveryState.REESTABLISHMENT_RECEIVED:
                # 已收到 Reestablishment 但未收到 Complete
                diagnosis = Diagnosis(
                    rule_id="RRC_REESTAB_NO_COMPLETE",
                    category="incomplete",
                    title="重建立未完成：等待 RRC Reestablishment Complete 超时",
                    fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request "
                          f"→ 帧 {tracker._reestab_frame}: RRC Reestablishment，"
                          f"但未收到 RRC Reestablishment Complete"),
                    probable_causes=("UE 未完成重建立", "无线链路再次失败",
                                     "目标小区未就绪", "抓包截断"),
                    confidence=Confidence.MEDIUM,
                    evidence_frames=tuple(e.frame for e in tracker.events),
                )
                closed = tracker.finalize(RecoveryOutcome.INCOMPLETE, diagnosis)
            else:
                # REQUESTED: 仅 Request，无后续
                diagnosis = Diagnosis(
                    rule_id="RRC_REESTAB_INCOMPLETE",
                    category="incomplete",
                    title="重建立未完成：抓包结束前未获得明确结论",
                    fact=(f"帧 {tracker.start_frame}: RRC Reestablishment Request"
                          f"（抓包结束前未获得明确结论）"),
                    probable_causes=("抓包截断", "后续信令在其他接口"),
                    confidence=Confidence.LOW,
                    evidence_frames=tuple(e.frame for e in tracker.events),
                )
                closed = tracker.finalize(RecoveryOutcome.INCOMPLETE, diagnosis)
            self._completed_recovery.append(closed)

    def _finalize_open_attempt(self, active: _ActiveAttempt, capture_end: float):
        """根据尝试状态选择合适的超时/不完整诊断。"""
        elapsed = capture_end - active.start_time if capture_end > 0 else 0

        # MSG4 后无 MSG5
        if active._seen_msg4 and not active._seen_msg5:
            if elapsed >= self.rrc_setup_complete_timeout:
                active.lifecycle = LifecycleState.CLOSED
                active.freeze_access_terminal(
                    active._msg4_frame or active.end_frame,
                    active.end_time)
                diag = Diagnosis(
                    rule_id="MSG4_NO_MSG5",
                    category="timeout",
                    title="超时失败：RRC Setup 后未收到 RRC Setup Complete（MSG5）",
                    fact=(f"帧 {active._msg4_frame}: 网络已下发 MSG4，"
                          f"未观察到 MSG5"),
                    probable_causes=(
                        "UE 未收到 MSG4", "UE 未完成建链",
                        "MSG5 上行失败", "基站未收到 MSG5",
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence_frames=tuple(e.frame for e in active.events),
                )
                closed = active.finalize(AttemptOutcome.TIMEOUT_FAILURE, None,
                                         diag, "rrc_setup")
                if active.flow_type == FlowType.UNCLASSIFIED_ACCESS:
                    closed.flow_type = FlowType.RRC_ESTABLISHMENT
                    closed.analysis_scope = FlowType.RRC_ESTABLISHMENT.value
                self._completed_access.append(closed)
                return

        # MSG3 后无 MSG4
        if not active._seen_msg4:
            if elapsed >= self.rrc_setup_response_timeout:
                diag = Diagnosis(
                    rule_id="MSG3_NO_MSG4",
                    category="timeout",
                    title="超时失败：RRC Setup Request 后未收到 RRC Setup（MSG4）",
                    fact=(f"帧 {active.start_frame}: MSG3 已发，"
                          f"超时 {self.rrc_setup_response_timeout}s 内未收到 MSG4"),
                    probable_causes=(
                        "覆盖/上行解调", "准入限制",
                        "基站处理异常", "下行丢失",
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence_frames=tuple(e.frame for e in active.events),
                )
                closed = active.finalize(AttemptOutcome.TIMEOUT_FAILURE, None,
                                         diag, "rrc_setup")
                closed.flow_type = FlowType.RRC_ESTABLISHMENT
                closed.analysis_scope = FlowType.RRC_ESTABLISHMENT.value
                self._completed_access.append(closed)
                return

        # 已见 MSG5 但无 InitialUEMessage
        if active._seen_msg5 and active.flow_type == FlowType.UNCLASSIFIED_ACCESS:
            if elapsed >= self.initial_ue_message_timeout:
                diag = Diagnosis(
                    rule_id="NO_INITIAL_UE_MESSAGE",
                    category="timeout",
                    title="超时失败：InitialUEMessage 缺失",
                    fact=(f"帧 {active._msg5_frame}: 已观察到 MSG5，"
                          f"超时 {self.initial_ue_message_timeout}s 内无 InitialUEMessage"),
                    probable_causes=(
                        "F1/NG 桥接失败", "gNB-CU 未转发 NAS",
                        "AMF 未响应",
                    ),
                    confidence=Confidence.MEDIUM,
                    evidence_frames=tuple(e.frame for e in active.events),
                )
                closed = active.finalize(AttemptOutcome.TIMEOUT_FAILURE, None,
                                         diag, "registration_upload")
                self._completed_access.append(closed)
                return

        # v7: Identity Request 后无 Identity Response 超时判定
        # Paging 不是成功证据——Identity Request 后仅 Paging 必须判为超时
        if active._seen_identity_request and not active._seen_identity_response:
            if elapsed >= self.identity_response_timeout:
                paging_info = ""
                if active._seen_paging:
                    paging_info = (f" 帧 {active._paging_frame}: 后续观察到 Paging，"
                                   f"但不构成 Identity Response")
                diag = Diagnosis(
                    rule_id="IDENTITY_TIMEOUT",
                    category="timeout",
                    title="超时失败：Identity Request 后未收到 Identity Response",
                    fact=(f"已下发 Identity Request，"
                          f"超时 {self.identity_response_timeout}s 内未收到 Identity Response。"
                          f"{paging_info}"),
                    probable_causes=(
                        "UE/SIM 身份识别处理异常",
                        "上行调度或无线链路问题",
                        "NAS 消息传输/完整性问题",
                    ),
                    confidence=Confidence.HIGH,
                    evidence_frames=tuple(e.frame for e in active.events),
                )
                closed = active.finalize(AttemptOutcome.TIMEOUT_FAILURE, None,
                                         diag, "identity_identification")
                self._completed_access.append(closed)
                return

        # 通用：超时或不完整
        deadline = active.start_time + self.attempt_timeout
        active.lifecycle = LifecycleState.CLOSED
        if capture_end >= deadline and len(active.events) <= 3:
            self._finalize_attempt(active, AttemptOutcome.TIMEOUT_FAILURE,
                                   f"超时 {self.attempt_timeout}s 未完成")
        else:
            self._finalize_attempt(active, AttemptOutcome.INCOMPLETE_CAPTURE,
                                   "抓包在流程完成前结束")

    def _build_pdu_result(self, active: _ActiveAttempt,
                           capture_end: float) -> PduSessionResult:
        """从活跃尝试的观察期事件构建 PDU 会话结果（v13：逻辑会话 + 重传折叠）。

        核心改进 vs v12：
        1. 先按 logical_key 分组建 LogicalPduSession（不再每个 Request 一个组）
        2. 组内按重传窗口折叠重复 Request/Accept/Reject
        3. 每个逻辑会话只有一个状态 —— 重传不产生额外 IN_PROGRESS
        4. Accept/Reject 作为组内共享资源，不按单帧一对一消费
        5. 资源证据独立追踪，不改写 NAS PDU 状态
        """
        # ── v2.1: 按 (frame, sub_index) 去重且严格过滤 >= access_terminal_event_key ──
        term_key = active._access_terminal_event_key
        if term_key is None and active._access_terminal_frame is not None:
            term_key = (active._access_terminal_frame, 0)
        seen_ev_keys: set[tuple[int, int]] = set()
        all_events: list[SignalEvent] = []
        for e in active._post_access_events:
            ek = _event_key(e)
            if term_key is not None and ek < term_key:
                continue
            if ek not in seen_ev_keys:
                seen_ev_keys.add(ek)
                all_events.append(e)
        if term_key is not None:
            for e in active.events:
                ek = _event_key(e)
                if e.frame == term_key[0] and ek >= term_key and ek not in seen_ev_keys:
                    seen_ev_keys.add(ek)
                    all_events.append(e)
        all_events.sort(key=_event_key)

        # ── 收集承载资源证据 ──
        _resource_evidences: list[ResourceEvidence] = []
        for e in all_events:
            if self._is_pdu_resource_event(e):
                ue_key = _extract_ue_key(e)
                sid = e.pdu_session_id
                evidence = ResourceEvidence(
                    message=("request"
                             if _has_any_message(e, ["PDUSessionResourceSetupRequest"])
                             else "response"),
                    pdu_session_id=sid,
                    ue_key=ue_key,
                    frame=e.frame,
                    epoch_time=e.epoch_time,
                    direction=e.direction,
                    attempt_id=active.attempt_id,
                    generation=active.generation,
                    sub_index=e.sub_index,
                )
                _resource_evidences.append(evidence)

        # 提取 NAS 5GSM PDU 证据
        pdu_evidences: list[PduMessageEvidence] = []
        for e in all_events:
            evidence = self._extract_pdu_evidence(e)
            if evidence is not None:
                pdu_evidences.append(evidence)

        # ── V19: PDU Response 优先级最高 ──
        resource_responses = [
            e for e in _resource_evidences if e.message == "response"
        ]
        if resource_responses:
            response = min(resource_responses, key=lambda e: (e.frame, e.sub_index))
            response_key = (response.frame, response.sub_index)
            response_ue_key = response.ue_key

            _nas_request_evs: list[PduMessageEvidence] = []
            _nas_accept_evs: list[PduMessageEvidence] = []

            for ev in sorted(pdu_evidences, key=lambda e: (e.frame, e.sub_index)):
                if (ev.frame, ev.sub_index) >= response_key:
                    continue
                if response_ue_key and ev.ue_key:
                    if not self._ue_keys_compatible(response_ue_key, ev.ue_key):
                        continue
                if ev.message == "request":
                    _nas_request_evs.append(ev)
                elif ev.message == "accept":
                    _nas_accept_evs.append(ev)

            _nas_request_ev = _nas_request_evs[-1] if _nas_request_evs else None
            _nas_accept_ev = _nas_accept_evs[-1] if _nas_accept_evs else None
            _nas_request_frame = _nas_request_ev.frame if _nas_request_ev else None
            _nas_accept_frame = _nas_accept_ev.frame if _nas_accept_ev else None
            _dup_request_frames = [ev.frame for ev in _nas_request_evs[:-1]]
            _dup_accept_frames = [ev.frame for ev in _nas_accept_evs[:-1]]

            _resource_req_frames = sorted([
                e.frame for e in _resource_evidences
                if e.message == "request" and (e.frame, e.sub_index) < response_key
            ])

            # 构建证据帧列表（方案 Section 2.4）
            _evidence_frames = [response.frame]
            _evidence_frames.extend(_resource_req_frames)
            if _nas_request_frame:
                _evidence_frames.append(_nas_request_frame)
            if _nas_accept_frame:
                _evidence_frames.append(_nas_accept_frame)
            _evidence_frames.extend(_dup_request_frames)
            _evidence_frames.extend(_dup_accept_frames)

            # 构建 match_summary（方案 Section 2.4: 不得包含"关联信息不足"）
            _match_parts = [
                f"PDU 已建立：PDUSessionResourceSetupResponse（帧{response.frame}）"
            ]
            if _nas_request_frame:
                _match_parts.append(f"NAS Request: 帧{_nas_request_frame}")
            if _nas_accept_frame:
                _match_parts.append(f"NAS Accept: 帧{_nas_accept_frame}")
            if not _nas_request_frame and not _nas_accept_frame:
                _match_parts.append("NAS PDU 字段未在当前抓包点可见")

            # 构建 sessions 列表（供详情展示，方案 Section 2.4）
            _sessions: list[PduSessionEvidenceGroup] = []
            if _nas_request_ev or _nas_accept_ev:
                _group = PduSessionEvidenceGroup(
                    session_id=response.pdu_session_id,
                    status=PduSessionStatus.ESTABLISHED,
                    request_evidence=_nas_request_ev,
                    accept_evidence=_nas_accept_ev,
                    match_confidence=Confidence.HIGH,
                    match_details=(
                        "PDU 已建立（Response 优先）："
                        f"PDUSessionResourceSetupResponse 帧{response.frame}"
                    ),
                    ue_key_summary=self._format_ue_key_for_display(
                        _nas_request_ev.ue_key if _nas_request_ev
                        else _nas_accept_ev.ue_key if _nas_accept_ev
                        else response_ue_key),
                    resource_status=PduResourceStatus.CONFIRMED.value,
                    duplicate_request_frames=_dup_request_frames,
                    duplicate_accept_frames=_dup_accept_frames,
                )
                _sessions.append(_group)

            _total_retrans = len(_dup_request_frames) + len(_dup_accept_frames)

            return PduSessionResult(
                status=PduSessionStatus.ESTABLISHED,
                outcome=AttemptOutcome.SUCCESS,
                session_id=response.pdu_session_id,
                request_frame=_nas_request_frame,
                accept_frame=_nas_accept_frame,
                completion_frame=response.frame,
                evidence_frames=sorted(set(_evidence_frames)),
                observation_end_frame=active._pdu_observation_end_frame,
                resource_status=PduResourceStatus.CONFIRMED.value,
                match_summary=", ".join(_match_parts),
                sessions=_sessions,
                retransmission_count=_total_retrans,
            )

        # ── 无 Response → 检查是否有 NAS PDU 证据 ──
        if not pdu_evidences:
            return PduSessionResult(
                status=PduSessionStatus.NOT_OBSERVED,
                outcome=AttemptOutcome.UNKNOWN,
                observation_end_frame=active._pdu_observation_end_frame,
                match_summary="未观察到 PDU 建立证据",
            )

        # ── v18/Section 5.2: 使用兼容 UE 匹配分组 ──
        # 无 Response 时，NAS Request/Accept 严格关联作为第二优先级规则
        # （方案 Section 2.3 规则 5）
        # 不再使用完整 ue_identity_key 元组相等，
        # 改为按 session_id 粗分后再按兼容 UE 键合并。
        generation = active.generation

        # 步骤 A: 按 Session ID 粗分
        # v18: 未知 Session ID 的事件先统一放入 __unknown__ 桶，再按兼容 UE 键拆分
        sid_to_evs: dict[str, list[PduMessageEvidence]] = {}
        unknown_evs: list[PduMessageEvidence] = []
        for ev in pdu_evidences:
            sid = ev.pdu_session_id
            if sid is None:
                unknown_evs.append(ev)
            else:
                if sid not in sid_to_evs:
                    sid_to_evs[sid] = []
                sid_to_evs[sid].append(ev)

        # 步骤 B: 每个 Session ID 组内按兼容 UE 键细分
        logical_groups: dict[tuple, list[PduMessageEvidence]] = {}
        _ue_group_counter = 0

        def _split_by_compatible_ue(evs):
            """按兼容 UE 键将事件列表拆分为子组。"""
            ue_groups = []
            for ev in evs:
                placed = False
                for grp in ue_groups:
                    rep = grp[0]
                    if self._ue_keys_compatible(rep.ue_key, ev.ue_key):
                        grp.append(ev)
                        placed = True
                        break
                if not placed:
                    ue_groups.append([ev])
            return ue_groups

        for sid, evs in sid_to_evs.items():
            for grp in _split_by_compatible_ue(evs):
                _ue_group_counter += 1
                rep_ue_id = grp[0].ue_identity_key if grp[0].ue_identity_key else ()
                logical_key = (
                    active.attempt_id,
                    generation,
                    rep_ue_id,
                    sid,
                    "establishment",
                )
                logical_groups[logical_key] = grp

        # v18: 未知 Session ID 的事件按兼容 UE 键拆分
        # Section 5.2: Session ID 缺失时只允许唯一 Request→Response 链，降为 AMBIGUOUS
        for grp in _split_by_compatible_ue(unknown_evs):
            _ue_group_counter += 1
            rep_ue_id = grp[0].ue_identity_key if grp[0].ue_identity_key else ()
            # 使用唯一的未知会话标识
            unknown_sid = f"__unknown_{_ue_group_counter}__"
            logical_key = (
                active.attempt_id,
                generation,
                rep_ue_id,
                unknown_sid,
                "establishment",
            )
            logical_groups[logical_key] = grp

        # ── v13: 步骤 2: 每组内折叠重传，构建 LogicalPduSession ──
        logical_sessions: list = []
        from .models import LogicalPduSession
        from .event_extractor import has_nas_5gs_protocol

        for logical_key, evidences in logical_groups.items():
            # 按消息类型分组（按 (frame, sub_index) 排序）
            req_evs = sorted(
                [e for e in evidences if e.message == "request"],
                key=lambda e: (e.frame, e.sub_index))
            acc_evs = sorted(
                [e for e in evidences if e.message == "accept"],
                key=lambda e: (e.frame, e.sub_index))
            rej_evs = sorted(
                [e for e in evidences if e.message == "reject"],
                key=lambda e: (e.frame, e.sub_index))

            # 重传折叠：同一类型 + 同方向 + 在 retransmission_window_seconds 内
            def _fold_retransmissions(
                ev_list: list[PduMessageEvidence],
            ) -> tuple[list[PduMessageEvidence], list[int]]:
                """折叠重传帧。返回 (unique_evidences, duplicate_frames)。"""
                if len(ev_list) <= 1:
                    return ev_list, []
                unique: list[PduMessageEvidence] = []
                duplicates: list[int] = []
                window = self.retransmission_window
                for ev in ev_list:
                    is_dup = False
                    for u in unique:
                        if (ev.message == u.message
                                and getattr(ev, 'direction_class', '') == getattr(u, 'direction_class', '')
                                and abs(ev.epoch_time - u.epoch_time) <= window):
                            duplicates.append(ev.frame)
                            is_dup = True
                            break
                    if not is_dup:
                        unique.append(ev)
                return unique, duplicates

            unique_reqs, dup_req_frames = _fold_retransmissions(req_evs)
            unique_accs, dup_acc_frames = _fold_retransmissions(acc_evs)
            unique_rejs, dup_rej_frames = _fold_retransmissions(rej_evs)

            # 构建 LogicalPduSession
            # P0-2: 候选响应选择"最早合法响应"—— 若 Accept 和 Reject 均出现，
            # 按合法时序选择最先完成的响应
            _rep_acc = unique_accs[0] if unique_accs else None
            _rep_rej = unique_rejs[0] if unique_rejs else None

            # P0-2: 若 Accept 和 Reject 同时存在，按时间选择最早响应
            _conflict_note = ""
            if _rep_acc is not None and _rep_rej is not None:
                if _rep_rej.epoch_time < _rep_acc.epoch_time:
                    # Reject 早于 Accept → 以 Reject 为准，Accept 作为冲突证据
                    _rep_rej = _rep_rej  # 保持
                    _conflict_note = (
                        f"同时观察到 Accept（帧 {_rep_acc.frame}，"
                        f"时间 {_rep_acc.epoch_time:.3f}s）和 Reject"
                        f"（帧 {_rep_rej.frame}，时间 {_rep_rej.epoch_time:.3f}s），"
                        f"按最早合法响应选 Reject。Accept 保留为冲突证据。")
                else:
                    # Accept 早于或等于 Reject → 以 Accept 为准
                    _conflict_note = (
                        f"同时观察到 Accept（帧 {_rep_acc.frame}，"
                        f"时间 {_rep_acc.epoch_time:.3f}s）和 Reject"
                        f"（帧 {_rep_rej.frame}，时间 {_rep_rej.epoch_time:.3f}s），"
                        f"按最早合法响应选 Accept。Reject 保留为冲突证据。")

            session = LogicalPduSession(
                logical_key=logical_key,
                request_frames=req_evs,
                accept_frames=acc_evs,
                reject_frames=rej_evs,
                representative_request=unique_reqs[0] if unique_reqs else None,
                representative_accept=_rep_acc,
                representative_reject=_rep_rej,
                all_evidence_frames=sorted(set(
                    e.frame for e in evidences)),
            )

            # ── v18/Section 5 步骤 5: 先把资源 Request/Response 归属到逻辑会话 ──
            # 必须在 NAS Accept/Reject 验证之前填充 resource_status，
            # 否则验证时看到的永远是默认 NOT_OBSERVED。
            _resource_reqs: list[ResourceEvidence] = []
            _resource_resps: list[ResourceEvidence] = []
            _logical_sid = logical_key[3]  # PDU Session ID from logical_key
            _is_unknown_sid = (
                isinstance(_logical_sid, str)
                and _logical_sid.startswith("__unknown_")
            )
            # 获取逻辑会话的代表 UE key（用于兼容匹配）
            _rep_ue_key = evidences[0].ue_key if evidences else None

            for re in _resource_evidences:
                if re.attempt_id != active.attempt_id:
                    continue

                matched = False
                # v18/Section 0.2 两级关联规则：
                # Level 1: Session ID 精确一致 + UE 强标识兼容 → 直接归属
                if (re.pdu_session_id is not None
                        and not _is_unknown_sid
                        and re.pdu_session_id == _logical_sid):
                    matched = True
                # Level 2: 一侧或双方 Session ID 缺失，使用兼容 UE 键匹配
                # 条件：同一 attempt、同一 generation、UE 强标识兼容、时序正确
                elif (_is_unknown_sid or re.pdu_session_id is None):
                    if _rep_ue_key is not None and re.ue_key is not None:
                        if self._ue_keys_compatible(re.ue_key, _rep_ue_key):
                            # 时序检查：资源必须在会话的第一个 Request 之后
                            _first_req = session.representative_request
                            if _first_req is not None:
                                if re.epoch_time >= _first_req.epoch_time:
                                    matched = True
                            else:
                                # 没有 Request 但有 Accept/Reject，
                                # 资源仍按 UE 兼容归属（后续 NAS 验证会处理）
                                matched = True

                if matched:
                    if re.message == "request":
                        _resource_reqs.append(re)
                    elif re.message == "response":
                        _resource_resps.append(re)

            if _resource_reqs and _resource_resps:
                # 有请求 + 响应 → 资源已确认
                session.resource_status = PduResourceStatus.CONFIRMED.value
                session.resource_request_frames = _resource_reqs
                session.resource_response_frames = _resource_resps
                session.all_evidence_frames.extend(
                    [r.frame for r in _resource_reqs + _resource_resps])
            elif _resource_reqs:
                # 只有请求 → 资源进行中
                session.resource_status = PduResourceStatus.IN_PROGRESS.value
                session.resource_request_frames = _resource_reqs
                session.all_evidence_frames.extend(
                    [r.frame for r in _resource_reqs])
            else:
                session.resource_status = PduResourceStatus.NOT_OBSERVED.value

            # ── v18/Section 5 步骤 6: 验证 NAS Request → Accept/Reject 配对 ──
            # 判定契约：
            #   established = NAS Request→Accept 合法配对。
            #   已在上方处理的 PDU Response 具有更高优先级；承载资源只用于
            #   证据展示，不能把已确认的 NAS 建立降级为未完成。
            #   rejected = NAS Request→Reject 合法配对
            #   in_progress = 有合法 Request/已见 Accept 但资源未完成
            #   ambiguous = PDU 证据存在但无法唯一归属
            rep_req = session.representative_request
            rep_acc = session.representative_accept
            rep_rej = session.representative_reject

            if rep_req is None:
                # 有 Accept/Reject 但没有 Request → AMBIGUOUS
                session.status = PduSessionStatus.AMBIGUOUS
                session.diagnosis = (
                    f"观察到 PDU Session 响应消息（帧"
                    f"{[e.frame for e in acc_evs + rej_evs]}），"
                    f"但未找到对应的 Request")
                session.confidence = Confidence.LOW
            elif rep_acc is not None and (
                    rep_rej is None or rep_acc.epoch_time <= rep_rej.epoch_time):
                # Accept 是最早合法响应（或唯一响应）
                # 验证 Request → Accept 配对
                is_valid, reason = self._validate_pdu_pairing(rep_req, rep_acc)
                if is_valid:
                    # 合法 NAS Request → Accept 已确认 PDU 建立。承载资源
                    # 的可见性受抓包点影响，不能作为否决条件。
                    session.status = PduSessionStatus.ESTABLISHED
                    session.confidence = Confidence.HIGH
                    dup_info = ""
                    if dup_req_frames:
                        dup_info += f" Req重传: {dup_req_frames}"
                    if dup_acc_frames:
                        dup_info += f" Accept重传: {dup_acc_frames}"
                    if _conflict_note:
                        dup_info += f" | {_conflict_note}"
                    session.diagnosis = (
                        f"PDU Session {rep_req.pdu_session_id or '?'}: "
                        f"Request(帧{rep_req.frame}) → Accept(帧{rep_acc.frame}) 匹配成立。"
                        f"{reason}{dup_info}")
                else:
                    # Request 和 Accept 存在但验证失败 → AMBIGUOUS
                    session.status = PduSessionStatus.AMBIGUOUS
                    session.confidence = Confidence.LOW
                    session.diagnosis = (
                        f"Request(帧{rep_req.frame}) 和 Accept(帧{rep_acc.frame}) "
                        f"存在但配对失败: {reason}")
            elif rep_rej is not None:
                is_valid, reason = self._validate_pdu_pairing(rep_req, rep_rej)
                if is_valid:
                    session.status = PduSessionStatus.REJECTED
                    session.confidence = Confidence.HIGH
                    dup_info = ""
                    if dup_req_frames:
                        dup_info += f" Req重传: {dup_req_frames}"
                    if dup_rej_frames:
                        dup_info += f" Reject重传: {dup_rej_frames}"
                    if _conflict_note:
                        dup_info += f" | {_conflict_note}"
                    session.diagnosis = (
                        f"PDU Session {rep_req.pdu_session_id or '?'}: "
                        f"Request(帧{rep_req.frame}) → Reject(帧{rep_rej.frame}) 匹配成立。"
                        f"{reason}{dup_info}")
                else:
                    session.status = PduSessionStatus.AMBIGUOUS
                    session.confidence = Confidence.LOW
                    session.diagnosis = (
                        f"Request(帧{rep_req.frame}) 和 Reject(帧{rep_rej.frame}) "
                        f"存在但配对失败: {reason}")
            else:
                # 只有 Request，没有 Accept/Reject → IN_PROGRESS
                session.status = PduSessionStatus.IN_PROGRESS
                session.confidence = Confidence.MEDIUM
                dup_info = ""
                if dup_req_frames:
                    dup_info = f" Request重传: {dup_req_frames}"
                session.diagnosis = (
                    f"Request(帧{rep_req.frame}) 已发送，"
                    f"观察窗口内未见匹配的 Accept/Reject。{dup_info}")

            logical_sessions.append(session)

        # ── v18/Section 0.2.3: 未知 Session ID 的多候选闭环冲突检测 ──
        # "Session ID 缺失"不是单独的失败条件。它只会在无法唯一关联时
        # 导致 PDU 关联信息不足；不能覆盖一个已经由完整、唯一闭环证明的
        # 业务面建立结果。
        #
        # 当同一 UE 存在多个未知 Session ID 的完整闭环（资源 CONFIRMED）时，
        # 无法唯一确定归属 → 全部降级为 AMBIGUOUS。
        _unknown_sessions = [
            s for s in logical_sessions
            if (isinstance(s.logical_key[3], str)
                and s.logical_key[3].startswith("__unknown_"))
        ]
        if len(_unknown_sessions) > 1:
            # 按兼容 UE 键分组
            _unknown_ue_groups: list[list] = []
            for us in _unknown_sessions:
                us_ue_key = (
                    us.representative_request.ue_key
                    if us.representative_request else None
                )
                placed = False
                for grp in _unknown_ue_groups:
                    rep = grp[0]
                    rep_ue_key = (
                        rep.representative_request.ue_key
                        if rep.representative_request else None
                    )
                    if (us_ue_key is not None and rep_ue_key is not None
                            and self._ue_keys_compatible(us_ue_key, rep_ue_key)):
                        grp.append(us)
                        placed = True
                        break
                if not placed:
                    _unknown_ue_groups.append([us])
            # 同一 UE 组内多个完整闭环 → 全部 AMBIGUOUS
            for grp in _unknown_ue_groups:
                _confirmed_in_group = [
                    s for s in grp
                    if s.resource_status == PduResourceStatus.CONFIRMED.value
                ]
                if len(_confirmed_in_group) > 1:
                    for s in grp:
                        if s.status not in (PduSessionStatus.AMBIGUOUS,
                                            PduSessionStatus.NOT_OBSERVED):
                            if s.status == PduSessionStatus.ESTABLISHED:
                                s.diagnosis = (
                                    f"存在多个候选闭环（{len(_confirmed_in_group)}个），"
                                    f"Session ID 均未知，无法唯一归属。"
                                    f"原判定: {s.diagnosis}")
                            s.status = PduSessionStatus.AMBIGUOUS
                            s.confidence = Confidence.LOW

        # ── v13: 步骤 4: 转换为兼容的 PduSessionEvidenceGroup 并汇总 ──

        sessions: list[PduSessionEvidenceGroup] = []
        all_dup_request_frames: list[int] = []
        all_dup_accept_frames: list[int] = []
        all_dup_reject_frames: list[int] = []
        ambiguous_frames: list[int] = []

        for ls in logical_sessions:
            s_dup_req = [e.frame for e in ls.request_frames
                        if ls.representative_request
                        and (e.frame, e.sub_index) != (ls.representative_request.frame, ls.representative_request.sub_index)]
            s_dup_acc = [e.frame for e in ls.accept_frames
                        if ls.representative_accept
                        and (e.frame, e.sub_index) != (ls.representative_accept.frame, ls.representative_accept.sub_index)]
            s_dup_rej = [e.frame for e in ls.reject_frames
                        if ls.representative_reject
                        and (e.frame, e.sub_index) != (ls.representative_reject.frame, ls.representative_reject.sub_index)]

            all_dup_request_frames.extend(s_dup_req)
            all_dup_accept_frames.extend(s_dup_acc)
            all_dup_reject_frames.extend(s_dup_rej)

            group = PduSessionEvidenceGroup(
                session_id=(ls.representative_request.pdu_session_id
                           if ls.representative_request else None),
                status=ls.status,
                request_evidence=ls.representative_request,
                accept_evidence=ls.representative_accept,
                reject_evidence=ls.representative_reject,
                match_confidence=ls.confidence,
                match_details=ls.diagnosis,
                ue_key_summary=self._format_ue_key_for_display(
                    ls.representative_request.ue_key
                    if ls.representative_request else None),
                diagnosis=ls.diagnosis,
                duplicate_request_frames=s_dup_req,
                duplicate_accept_frames=s_dup_acc,
                duplicate_reject_frames=s_dup_rej,
                resource_status=ls.resource_status,
            )

            if ls.status == PduSessionStatus.AMBIGUOUS:
                ambiguous_frames.extend(ls.all_evidence_frames)

            sessions.append(group)

        # ── 汇总状态 ──
        if not sessions:
            return PduSessionResult(
                status=PduSessionStatus.NOT_OBSERVED,
                outcome=AttemptOutcome.UNKNOWN,
                observation_end_frame=active._pdu_observation_end_frame,
            )

        # 取"最佳"会话状态作为汇总
        status_order = {
            PduSessionStatus.ESTABLISHED: 5,
            PduSessionStatus.REJECTED: 4,
            PduSessionStatus.AMBIGUOUS: 3,
            PduSessionStatus.IN_PROGRESS: 2,
            PduSessionStatus.NOT_OBSERVED: 1,
        }
        best_session = max(sessions, key=lambda s: status_order.get(s.status, 0))

        outcome_map = {
            PduSessionStatus.ESTABLISHED: AttemptOutcome.SUCCESS,
            PduSessionStatus.REJECTED: AttemptOutcome.EXPLICIT_FAILURE,
            PduSessionStatus.IN_PROGRESS: AttemptOutcome.INCOMPLETE_CAPTURE,
            PduSessionStatus.AMBIGUOUS: AttemptOutcome.UNKNOWN,
            PduSessionStatus.NOT_OBSERVED: AttemptOutcome.UNKNOWN,
        }

        # 获取首帧信息
        all_requests = sorted(
            [e for e in pdu_evidences if e.message == "request"],
            key=lambda e: e.frame)
        first_req = all_requests[0] if all_requests else None
        first_acc = best_session.accept_evidence
        first_rej = best_session.reject_evidence

        # 构建证据帧列表
        evidence_frames: list[int] = []
        for s in sessions:
            if s.request_evidence:
                evidence_frames.append(s.request_evidence.frame)
            if s.accept_evidence:
                evidence_frames.append(s.accept_evidence.frame)
            if s.reject_evidence:
                evidence_frames.append(s.reject_evidence.frame)
            evidence_frames.extend(s.duplicate_request_frames)
            evidence_frames.extend(s.duplicate_accept_frames)
            evidence_frames.extend(s.duplicate_reject_frames)

        # 构建匹配摘要（v18: 用户可读标签）
        match_parts: list[str] = []
        for s in sessions:
            sid_display = s.session_id or "?"
            if s.status == PduSessionStatus.ESTABLISHED:
                dup_note = ""
                if s.duplicate_request_frames or s.duplicate_accept_frames:
                    dup_note = "（含重传）"
                match_parts.append(
                    f"Session {sid_display}: PDU 已建立 "
                    f"(帧{s.request_evidence.frame}→{s.accept_evidence.frame}){dup_note}"
                )
            elif s.status == PduSessionStatus.REJECTED:
                match_parts.append(
                    f"Session {sid_display}: PDU 被拒绝 "
                    f"(帧{s.request_evidence.frame}→{s.reject_evidence.frame})"
                )
            elif s.status == PduSessionStatus.AMBIGUOUS:
                # V20: 不再输出"关联信息不足"；内部状态仅用于诊断
                match_parts.append(
                    f"Session {sid_display}: PDU 证据存在但未唯一关联"
                )
            elif s.status == PduSessionStatus.IN_PROGRESS:
                match_parts.append(
                    f"Session {sid_display}: PDU 未完成"
                )
            elif s.status == PduSessionStatus.NOT_OBSERVED:
                match_parts.append(
                    f"Session {sid_display}: 未建立 PDU"
                )
            else:
                match_parts.append(
                    f"Session {sid_display}: {s.status.value}"
                )
        match_summary = " | ".join(match_parts) if match_parts else ""

        # v18/Section 2.3: orphan 帧排除重传帧
        # 收集所有已使用的帧（代表帧 + 重传帧）
        all_paired = set()
        for s in sessions:
            if s.accept_evidence:
                all_paired.add(s.accept_evidence.frame)
            if s.reject_evidence:
                all_paired.add(s.reject_evidence.frame)
            if s.request_evidence:
                all_paired.add(s.request_evidence.frame)
            # 排除重传帧（不应算作孤儿）
            all_paired.update(s.duplicate_request_frames)
            all_paired.update(s.duplicate_accept_frames)
            all_paired.update(s.duplicate_reject_frames)
        orphan_pdu_frames = [e.frame for e in pdu_evidences
                            if e.frame not in all_paired]

        # 重传统计
        total_retrans = sum(
            len(s.duplicate_request_frames) +
            len(s.duplicate_accept_frames) +
            len(s.duplicate_reject_frames)
            for s in sessions
        )

        # v18/Section 2.6: 资源状态按优先级汇总
        # confirmed > in_progress > ambiguous > not_observed
        # 不得被前一个 not_observed 截断后面的 confirmed
        resource_priority = {
            "confirmed": 4,
            "in_progress": 3,
            "ambiguous": 2,
            "not_observed": 1,
        }
        resource_status = ""
        best_resource_priority = 0
        for s in sessions:
            rs = s.resource_status
            if rs and resource_priority.get(rs, 0) > best_resource_priority:
                resource_status = rs
                best_resource_priority = resource_priority.get(rs, 0)

        # v13: ambiguity_reason
        ambiguity_reason = ""
        if best_session.status == PduSessionStatus.AMBIGUOUS:
            ambiguity_reason = best_session.diagnosis

        # ── V20: AMBIGUOUS → ESTABLISHED 投影 ──
        # 方案 Section 2.2 规则 3: 接入已成功时，原 ambiguous 直接投影为 PDU 已建立。
        # 该投影必须在 PduSessionResult 创建之前完成，
        # 避免 UI 与统计通过标签映射看到旧状态。
        if best_session.status == PduSessionStatus.AMBIGUOUS:
            best_session_status = PduSessionStatus.ESTABLISHED
            best_session_outcome = AttemptOutcome.SUCCESS
            match_summary = "PDU 已建立"
            ambiguous_frames = []
            ambiguity_reason = ""
        else:
            best_session_status = best_session.status
            best_session_outcome = outcome_map.get(best_session.status, AttemptOutcome.UNKNOWN)

        return PduSessionResult(
            status=best_session_status,
            outcome=best_session_outcome,
            session_id=best_session.session_id,
            request_frame=first_req.frame if first_req else None,
            accept_frame=first_acc.frame if first_acc else None,
            reject_frame=first_rej.frame if first_rej else None,
            completion_frame=(first_acc.frame if first_acc
                            else first_rej.frame if first_rej
                            else None),
            cause=_map_cause_to_text(
                next((e for e in all_events
                     if first_rej and e.frame == first_rej.frame), None)
            ) if first_rej else None,
            evidence_frames=list(set(evidence_frames)),
            sessions=sessions,
            ambiguous_frames=list(set(ambiguous_frames)),
            orphan_frames=orphan_pdu_frames,
            match_summary=match_summary,
            resource_status=resource_status,
            logical_sessions=logical_sessions,
            retransmission_count=total_retrans,
            ambiguity_reason=ambiguity_reason,
        )

    @staticmethod
    def _format_ue_key_for_display(ue_key: Any) -> str:
        """格式化 UE key 用于诊断显示。"""
        if ue_key is None:
            return "unknown"
        parts = []
        if hasattr(ue_key, 'f1_cu_ue_id') and ue_key.f1_cu_ue_id:
            parts.append(f"F1_CU={ue_key.f1_cu_ue_id}")
        if hasattr(ue_key, 'f1_du_ue_id') and ue_key.f1_du_ue_id:
            parts.append(f"F1_DU={ue_key.f1_du_ue_id}")
        if hasattr(ue_key, 'ran_ue_ngap_id') and ue_key.ran_ue_ngap_id:
            parts.append(f"RAN={ue_key.ran_ue_ngap_id}")
        if hasattr(ue_key, 'amf_ue_ngap_id') and ue_key.amf_ue_ngap_id:
            parts.append(f"AMF={ue_key.amf_ue_ngap_id}")
        if hasattr(ue_key, 'rrc_initial_ue_id') and ue_key.rrc_initial_ue_id:
            parts.append(f"RRC_ID={ue_key.rrc_initial_ue_id}")
        return ", ".join(parts) if parts else "unknown"
