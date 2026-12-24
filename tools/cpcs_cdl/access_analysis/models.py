"""
access_analysis/models.py —— 接入分析数据模型

所有 dataclass / enum 定义。核心层不得 import tkinter。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from enum import Enum
from pathlib import Path
from typing import Tuple, Dict, Any, Sequence


# ═══════════════════════════════════════════════════════════════════
# 枚举
# ═══════════════════════════════════════════════════════════════════

class AttemptOutcome(Enum):
    SUCCESS = "success"
    EXPLICIT_FAILURE = "explicit_failure"
    TIMEOUT_FAILURE = "timeout_failure"
    INCOMPLETE_CAPTURE = "incomplete_capture"
    UNKNOWN = "unknown"
    UE_TERMINATED = "ue_terminated"       # UE 主动终止（计为接入失败，但非协议拒绝）


class FlowType(Enum):
    INITIAL_REGISTRATION = "initial_registration"
    SERVICE_REQUEST = "service_request"
    UNCLASSIFIED_ACCESS = "unclassified_access"
    RRC_ESTABLISHMENT = "rrc_establishment"   # RRC 建链（MSG4后无MSG5，未进入注册/Service Request）


class AttemptResult(Enum):
    """统一的结果枚举 —— 只允许：成功、失败、未分类。"""
    SUCCESS = "success"
    FAILURE = "failure"
    UNCLASSIFIED = "unclassified"


class FailureCategory(Enum):
    """失败类别 —— 只在结果为失败时填写。"""
    REJECT = "reject"                      # 拒绝（RRC/注册/Service/安全模式 等）
    TIMEOUT = "timeout"                    # 超时
    UE_TERMINATED = "ue_terminated"        # 终端主动终止
    CONTEXT_RELEASE = "context_release"    # 上下文提前释放（v5: 内部兼容，不对外暴露）
    PROTOCOL = "protocol"                  # 协议失败
    CAPTURE_INCOMPLETE = "capture_incomplete"  # 抓包不完整
    OTHER = "other"                        # 其他


class StageStatus(Enum):
    """阶段状态 —— 只有全部条件成立才显示完成。"""
    COMPLETE = "complete"                  # 所有必要条件已满足
    IN_PROGRESS = "in_progress"            # 部分条件已满足
    NOT_REACHED = "not_reached"            # 未到达该阶段
    FAILED = "failed"                      # 在该阶段失败
    NOT_OBSERVABLE = "not_observable"      # NAS 加密不可观测


class PduSessionStatus(Enum):
    """PDU 会话建立状态。"""
    NOT_OBSERVED = "not_observed"    # 未观察到 PDU Session Establishment Request
    IN_PROGRESS = "in_progress"      # PDU Request 已见，抓包结束前未见 Accept/Reject
    ESTABLISHED = "established"      # PDU Request → Accept 完成（严格匹配）
    REJECTED = "rejected"            # PDU Request → Reject（严格匹配）
    AMBIGUOUS = "ambiguous"          # 有 PDU 字样但 UE/session/方向无法唯一关联


class Confidence(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def order(self) -> int:
        """用于比较的数值顺序。"""
        return {"high": 3, "medium": 2, "low": 1}[self.value]


class PduResourceStatus(Enum):
    """PDU 承载资源确认状态。"""
    CONFIRMED = "confirmed"          # 观察到同 UE/同 Session 的资源配置 Request → Response
    IN_PROGRESS = "in_progress"      # 已见资源配置 Request，未见 Response
    NOT_OBSERVED = "not_observed"    # 未观察到 PDUSessionResourceSetup
    AMBIGUOUS = "ambiguous"          # 资源消息存在但归属不唯一


class AmbiguityReason(Enum):
    """PDU 歧义的具体原因。"""
    NO_UE_KEY = "no_ue_key"
    MULTIPLE_CANDIDATES = "multiple_candidates"
    DIRECTION_UNKNOWN = "direction_unknown"
    SESSION_ID_MISSING = "session_id_missing"
    WEAK_SCTP_ONLY = "weak_sctp_only"
    NAS_ENCRYPTED = "nas_encrypted"
    CROSS_GENERATION = "cross_generation"          # v13: Accept 同时匹配多个 generation
    NAS_SM_TYPE_CONFLICT = "nas_sm_type_conflict"  # v13: NAS SM type 与解码名称冲突
    INFO_ONLY_SOURCE = "info_only_source"           # v13: 仅 Info 文本，不是协议字段


@dataclass(frozen=True)
class AccessIdentity:
    """冻结的接入身份标识 —— 用于成功 attempt 的严格 PDU 匹配。

    attempt_id + generation + UE key 集合 + 成功终点帧/时间 + NGAP UE context。
    纯时间邻近不得生成 PDU 证据。
    """
    attempt_id: str
    generation: int = 0
    ue_keys: tuple = ()                        # tuple[UeKey, ...]
    success_terminal_frame: int | None = None
    success_terminal_time: float | None = None
    ngap_ue_context: str | None = None         # NGAP UE context 标识


@dataclass(frozen=True)
class PduMessageEvidence:
    """NAS-5GS PDU 会话建立消息的结构化证据。

    只能从 NAS-5GS 5GSM message type 或等价的明确协议字段生成。
    Info 文本只能作为显示补充，不能单独生成 PDU 建立证据。

    v13: 增加 attempt_id、generation、direction_class、source、
    retransmission_group 等字段以支持重传折叠和代际归属。
    """
    procedure: str                              # "establishment"
    message: str                                # "request" | "accept" | "reject"
    pdu_session_id: str | None = None           # PDU Session ID（NAS-5GS 字段）
    ue_key: Any = None                          # UeKey
    frame: int = 0
    epoch_time: float = 0.0
    direction: str = ""                         # "UE → gNB" (UL) / "gNB → UE" (DL) / ""
    protocol_layer: str = "nas-5gs"             # 协议层
    source_field: str = ""                      # 来源字段（如 "nas-5gs.sm.message_type"）
    confidence: Confidence = Confidence.LOW     # 证据置信度
    nas_sm_type: int | None = None              # NAS 5GSM message type value
    dnn: str | None = None                      # DNN（辅助核验）
    s_nssai: str | None = None                  # 切片（辅助核验）
    ss_cmode: str | None = None                 # SSC mode（辅助核验）
    # v13: 代际归属和重传分组
    attempt_id: str | None = None               # 归属后填写的 attempt ID
    generation: int | None = None               # AccessIdentity generation
    direction_class: str = "unknown"            # "ul" | "dl" | "unknown"（归一化方向）
    source: str = "nas_sm_type"                 # "nas_sm_type" | "nas_5gs_decoded_name" | "info_only"
    retransmission_group: str | None = None     # 重传分组键（同组重传共享）
    ue_identity_key: tuple = ()                 # 规范化后的强 UE 键
    nas_sm_decoded_name: str = ""               # 已解码的 NAS-5GS 消息名（降级来源）
    sub_index: int = 0                          # 同物理帧内子 PDU 序号（从 0 起）


@dataclass
class PduSessionEvidenceGroup:
    """单个 PDU 会话的证据组（Request + Accept/Reject 配对）。

    v13: 增加重传帧列表和资源状态。
    """
    session_id: str | None = None               # PDU Session ID
    status: PduSessionStatus = PduSessionStatus.NOT_OBSERVED
    request_evidence: PduMessageEvidence | None = None
    accept_evidence: PduMessageEvidence | None = None
    reject_evidence: PduMessageEvidence | None = None
    match_confidence: Confidence = Confidence.LOW
    match_details: str = ""                     # 匹配说明（供诊断窗口显示）
    ue_key_summary: str = ""                    # UE key 摘要
    diagnosis: str = ""                         # 诊断信息
    # v13: 重传支持
    duplicate_request_frames: list[int] = field(default_factory=list)
    duplicate_accept_frames: list[int] = field(default_factory=list)
    duplicate_reject_frames: list[int] = field(default_factory=list)
    # v13: 资源状态
    resource_status: str = ""                   # PduResourceStatus value
    resource_request_frame: int | None = None
    resource_response_frame: int | None = None


@dataclass(frozen=True)
class ResourceEvidence:
    """PDUSessionResource 承载资源消息的结构化证据。"""
    message: str                                # "request" | "response"
    pdu_session_id: str | None = None
    ue_key: Any = None                          # UeKey
    frame: int = 0
    epoch_time: float = 0.0
    direction: str = ""
    attempt_id: str | None = None               # 归属后填写
    generation: int | None = None
    sub_index: int = 0                          # 同物理帧内子 PDU 序号（从 0 起）


@dataclass
class LogicalPduSession:
    """逻辑 PDU 会话：按 logical_key 聚合后的统一视图。

    v13: 替代原先"每个 Request 一个 PduSessionEvidenceGroup"的模式。
    同一 logical_key 内的重复 Request/Accept/Reject 被折叠为一个逻辑会话。
    """
    logical_key: tuple = ()                     # (attempt_id, generation, ue_identity, session_id, procedure)
    request_frames: list[PduMessageEvidence] = field(default_factory=list)
    accept_frames: list[PduMessageEvidence] = field(default_factory=list)
    reject_frames: list[PduMessageEvidence] = field(default_factory=list)
    resource_request_frames: list[ResourceEvidence] = field(default_factory=list)
    resource_response_frames: list[ResourceEvidence] = field(default_factory=list)
    # 重传折叠后的代表帧
    representative_request: PduMessageEvidence | None = None
    representative_accept: PduMessageEvidence | None = None
    representative_reject: PduMessageEvidence | None = None
    # 判定结果
    status: PduSessionStatus = PduSessionStatus.NOT_OBSERVED
    resource_status: PduResourceStatus = PduResourceStatus.NOT_OBSERVED
    confidence: Confidence = Confidence.LOW
    diagnosis: str = ""
    # 所有关联帧号（含重传）
    all_evidence_frames: list[int] = field(default_factory=list)


class LifecycleState(Enum):
    """接入尝试的内部生命周期状态。"""
    PENDING_RRC = "pending_rrc"            # 已见 RRC Setup Request，等待 Setup Complete 或 Reject
    IN_PROGRESS = "in_progress"            # 已见 Setup Complete 或 NAS 消息，正在推进
    SUCCEEDED = "succeeded"                # 已确认成功终点
    CLOSED = "closed"                      # 已以非成功方式关闭（失败/超时/不完整）


class RecoveryOutcome(Enum):
    """无线恢复事件的结果。"""
    SUCCESS = "success"
    EXPLICIT_FAILURE = "explicit_failure"
    INCOMPLETE = "incomplete"


class RecoveryState(Enum):
    """RRC 重建的独立状态机（不借用普通接入状态机）。"""
    REQUESTED = "requested"
    REESTABLISHMENT_RECEIVED = "reestablishment_received"
    COMPLETE_RECEIVED = "complete_received"
    SUCCEEDED = "succeeded"
    REJECTED = "rejected"
    INCOMPLETE = "incomplete"


class ReleaseState(Enum):
    """释放事务的状态机。"""
    REQUESTED = "requested"
    RRC_RELEASE = "rrc_release"
    COMMANDED = "commanded"
    COMPLETED = "completed"


class SuccessEvidenceLevel(Enum):
    STRICT_NAS_VISIBLE = "STRICT_NAS_VISIBLE"
    CONTEXT_CONFIRMED_NAS_PROTECTED = "CONTEXT_CONFIRMED_NAS_PROTECTED"


# ═══════════════════════════════════════════════════════════════════
# 底层事件模型
# ═══════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class ProtocolCause:
    """协议层 cause 值（NGAP/F1AP/NAS）。"""
    protocol: str          # "ngap", "f1ap", "nas-5gs"
    cause_group: str       # "radioNetwork", "transport", "nas", "protocol", "misc"
    cause_value: int | None
    cause_display: str     # 原始显示文字


@dataclass(frozen=True)
class SignalEvent:
    """从 TShark 轻量字段提取的稳定领域事件。

    二次分析不得直接操作 Treeview 字符串。先把每帧转换为 SignalEvent。
    """
    frame: int
    epoch_time: float
    display_time: str
    protocols: tuple[str, ...]        # e.g. ("f1ap", "nr-rrc", "nas-5gs")
    message_types: tuple[str, ...]    # e.g. ("RRCSetupComplete", "Registration request")
    direction: str                     # "UE → gNB", "gNB → 5GC", etc.
    src_ip: str
    dst_ip: str
    sctp_src_port: int | None = None
    sctp_dst_port: int | None = None
    sctp_assoc_index: int | None = None
    sctp_data_stream_id: int | None = None
    f1_cu_ue_id: str | None = None
    f1_du_ue_id: str | None = None
    ran_ue_ngap_id: str | None = None
    amf_ue_ngap_id: str | None = None
    rrc_initial_ue_id: str | None = None
    rrc_transaction_id: str | None = None
    nas_5g_tmsi: str | None = None
    nas_mm_type: int | None = None
    nas_sm_type: int | None = None
    nas_5gmm_cause: int | None = None
    nas_5gsm_cause: int | None = None
    # v12: PDU Session 结构化字段
    pdu_session_id: str | None = None       # NAS-5GS PDU Session ID
    dnn: str | None = None                  # Data Network Name
    s_nssai_sst: str | None = None          # 切片 SST
    s_nssai_sd: str | None = None           # 切片 SD
    ssc_mode: str | None = None             # SSC mode
    # v13: NAS 5GSM decoded message name（降级来源）
    nas_sm_decoded_name: str = ""           # 已解码的 NAS-5GS 消息名
    protocol_causes: tuple[ProtocolCause, ...] = ()
    info: str = ""
    # v2.1: 多用户/多 PDU 拆包与证据驱动桥接字段（尾部追加，向后兼容）
    sub_index: int = 0
    nas_payload_digest: str | None = None   # 仅内存 SHA-256 摘要，禁止存储原始 NAS 字节
    rrc_5g_s_tmsi_part1: str | None = None
    rrc_establishment_cause: str | None = None
    nr_cgi: str | None = None
    unpack_state: str = "single_pdu"        # "single_pdu" | "unpacked_ok" | "unpack_failed_mixed"
    c_rnti: str | None = None
    imsi: str | None = None

    def with_direction(self, direction: str) -> "SignalEvent":
        """返回仅修改 direction 字段的新 SignalEvent。

        使用 dataclasses.replace 确保新增字段自动保留，禁止手动复制构造函数参数列表。
        """
        from dataclasses import replace
        return replace(self, direction=direction)


# ═══════════════════════════════════════════════════════════════════
# 帧归属模型
# ═══════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class FrameOwnership:
    """精确的帧归属记录 —— 只用真正被关联的帧标记，禁止按帧号范围填色。"""
    owner_kind: str          # "access" | "radio_recovery" | "release_cleanup"
    owner_id: str            # "A001", "R001" 等
    role: str                # "start" | "evidence" | "success_terminal" | "failure_terminal"
    confidence: Confidence


# ═══════════════════════════════════════════════════════════════════
# 释放事务模型（v7）
# ═══════════════════════════════════════════════════════════════════

@dataclass
class ReleaseTransaction:
    """释放事务 —— 独立于 AccessAttempt 的 open/closed 生命周期。

    当 UE 主动注销或接入成功前触发上下文释放时创建。
    旧 attempt 的释放收尾帧归属到此事务，而非新 attempt。
    """
    release_id: str
    source_attempt_id: str
    ue_keys: list
    start_frame: int
    start_time: float
    evidence_frames: list[int]
    state: str  # ReleaseState value
    end_frame: int = 0
    end_time: float = 0.0
    # 释放窗口结束时间（可配置）
    release_window_end: float = 0.0
    # v2.1: 成功后正常释放标记（收尾归属 release_cleanup，不投射为 failure_terminal）
    post_success_normal: bool = False


# ═══════════════════════════════════════════════════════════════════
# 分析结果模型
# ═══════════════════════════════════════════════════════════════════

@dataclass(frozen=True)
class Diagnosis:
    """诊断结果：事实与推测分栏。"""
    rule_id: str
    category: str            # "protocol", "timeout", "incomplete", "success"
    title: str               # 简短标题
    fact: str                # 事实描述
    probable_causes: tuple[str, ...]  # 可能原因（不是定论）
    confidence: Confidence
    evidence_frames: tuple[int, ...]


@dataclass
class StageResult:
    """单个阶段的检查结果。"""
    stage_name: str
    status: str = "not_reached"            # StageStatus value
    display_status: str = ""               # 投影后的显示状态（如 "未出现"）
    completed: bool = False                 # deprecated — use status
    evidence_frames: list[int] = field(default_factory=list)
    missing_messages: list[str] = field(default_factory=list)
    waiting_for: str = ""                   # 当前等待的消息
    duration_s: float | None = None
    notes: str = ""


@dataclass
class PduSessionResult:
    """PDU Session 子流程结果（兼容保留单个汇总字段）。

    兼容保留旧字段（status/outcome/session_id/request_frame 等），
    新增 sessions 列表支持多 PDU 会话。

    v13: 增加 resource_status、logical_sessions、retransmission 等字段。
    """
    status: PduSessionStatus = PduSessionStatus.NOT_OBSERVED
    outcome: AttemptOutcome = AttemptOutcome.UNKNOWN
    session_id: str | None = None
    request_frame: int | None = None
    accept_frame: int | None = None
    reject_frame: int | None = None
    completion_frame: int | None = None            # PDU 完成帧（Accept/Reject）
    observation_end_frame: int | None = None       # 观察窗口结束帧
    cause: str | None = None                       # PDU Reject 的 cause（5GSM）
    diagnosis: Diagnosis | None = None
    evidence_frames: list[int] = field(default_factory=list)
    # v12: 多会话支持
    sessions: list[PduSessionEvidenceGroup] = field(default_factory=list)
    # v12: 歧义/孤儿帧
    ambiguous_frames: list[int] = field(default_factory=list)
    orphan_frames: list[int] = field(default_factory=list)
    match_summary: str = ""                        # 匹配摘要（供诊断窗口）
    # v13: 资源状态
    resource_status: str = ""                      # PduResourceStatus value（汇总）
    resource_request_frame: int | None = None
    resource_response_frame: int | None = None
    # v13: 逻辑会话
    logical_sessions: list[LogicalPduSession] = field(default_factory=list)
    # v13: 重传统计
    retransmission_count: int = 0                  # 重传帧总数
    # v13: 诊断详情
    ambiguity_reason: str = ""                     # AmbiguityReason value（歧义原因）


@dataclass
class AccessAttempt:
    """一次接入尝试的完整分析结果。"""
    attempt_id: str                                         # "A001", "A002"
    flow_type: FlowType
    ue_key: str                                             # 关联键
    correlation_confidence: Confidence
    start_frame: int
    end_frame: int                                          # 接入终点帧（成功/失败终点，永不被 PDU 覆盖）
    start_time: float
    end_time: float
    outcome: AttemptOutcome
    lifecycle_state: str = ""                               # LifecycleState value
    success_evidence_level: str | None = None               # SuccessEvidenceLevel value
    analysis_scope: str = ""                                # "initial_registration", "service_request"
    current_or_failed_stage: str = ""                       # 当前阶段或失败阶段
    result: str = ""                                         # AttemptResult value（成功/失败/未分类）
    failure_category: str = ""                               # FailureCategory value（失败类别）
    failure_subtype: str = ""                                # 具体失败描述 e.g. "MSG4 后未收到 MSG5"
    failure_frame: int | None = None
    failure_time: float | None = None
    success_terminal_frame: int | None = None               # 成功终点帧（InitialContextSetupResponse），冻结后不变
    access_terminal_frame: int | None = None                # 接入终点帧（冻结，等于 success_terminal_frame 或 failure_frame）
    access_terminal_time: float | None = None               # 接入终点时间（冻结）
    primary_reason: Diagnosis | None = None
    alternative_reasons: list[Diagnosis] = field(default_factory=list)
    stages: list[StageResult] = field(default_factory=list)
    evidence_frames: list[int] = field(default_factory=list)
    associated_events: list[SignalEvent] = field(default_factory=list)    # 精确关联事件（禁止用帧号范围回放）
    post_access_observation_frames: list[int] = field(default_factory=list)  # 成功后的 PDU 观察期帧
    pdu_session: PduSessionResult | None = None
    # v12: 多 PDU 会话支持
    pdu_sessions: list[PduSessionEvidenceGroup] = field(default_factory=list)
    # v12: 冻结的接入身份标识（用于严格 PDU 匹配）
    access_identity: AccessIdentity | None = None
    # v2.1: 有序 post-access 事件与精确终点事件键 (frame, sub_index)
    post_access_events: list[SignalEvent] = field(default_factory=list)
    access_terminal_event_key: tuple[int, int] | None = None
    bridge_evidence: str = ""
    c_rnti: str = ""
    imsi: str = ""


@dataclass
class RadioRecoveryEvent:
    """无线恢复异常事件（独立于接入统计）。

    RRC Reestablishment Request → Reject/Timeout 等，不计入接入成功率。
    ID 为 R001、R002 ……

    V15: 明确区分 start_frame（Request）、success_terminal_frame（首次 Complete）、
    end_frame（最后一个合法关联证据帧）。
    """
    event_id: str                                           # "R001", "R002"
    start_frame: int
    end_frame: int
    start_time: float
    end_time: float
    outcome: RecoveryOutcome
    ue_key: str                                             # 关联键
    correlation_confidence: Confidence
    primary_reason: Diagnosis | None = None
    evidence_frames: list[int] = field(default_factory=list)
    description: str = ""                                   # 人类可读摘要
    # V15: 成功终点帧（首次 RRC Reestablishment Complete）
    success_terminal_frame: int | None = None


@dataclass
class CaptureMetadata:
    """抓包文件的元数据。"""
    pcap_path: str
    total_frames: int
    first_frame_time: float | None = None
    last_frame_time: float | None = None
    capture_duration_s: float | None = None                 # 抓包时间跨度
    pcap_fingerprint: str = ""


@dataclass
class AnalysisConfig:
    """分析配置（从 access_analysis_rules.json 加载）。"""
    timeouts: dict = field(default_factory=lambda: {
        "attempt_timeout_seconds": 15.0,
        "rrc_response_timeout_seconds": 3.0,
        "step_timeout_seconds": 5.0,
        "f1_ngap_bridge_window_seconds": 2.0,
        "retransmission_window_seconds": 2.0,
    })
    flows: dict = field(default_factory=dict)

    @classmethod
    def from_file(cls, path: str | Path) -> "AnalysisConfig":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return cls(
            timeouts=data.get("timeouts", {}),
            flows=data.get("flows", {}),
        )


@dataclass
class ExtractionDiagnostics:
    """提取诊断：记录 TShark 查询和事件规范化的过程信息。

    用于区分"真实没有信令"和"解析器失效"。
    """
    tshark_path: str = ""
    tshark_version: str = ""
    decode_rules: list[str] = field(default_factory=list)
    raw_row_count: int = 0
    event_count: int = 0
    discarded_count: int = 0
    discarded_by_reason: dict[str, int] = field(default_factory=dict)
    discarded_first_reason: dict[str, str] = field(default_factory=dict)
    capability_missing: list[str] = field(default_factory=list)
    capability_degraded: list[str] = field(default_factory=list)
    command: str = ""
    stderr_tail: str = ""
    warnings: list[str] = field(default_factory=list)
    # v2.1: 两阶段提取、拆包降级与分项耗时诊断
    pass1_returncode: int = 0
    pass2_returncode: int | None = None
    candidate_multi_pdu_frames: int = 0
    unpacked_ok_frames: int = 0
    unpacked_failed_frames: int = 0
    unpacked_failed_frame_numbers: list[int] = field(default_factory=list)
    unpacker_version: str = "v2.2"
    unpack_degraded: bool = False
    tshark_profile_fingerprint: str = ""
    pass1_time_s: float = 0.0
    pass2_time_s: float = 0.0
    normalize_time_s: float = 0.0

    @property
    def all_discarded(self) -> bool:
        """所有原始行是否都被丢弃。"""
        return self.raw_row_count > 0 and self.event_count == 0

    @property
    def has_diagnostics(self) -> bool:
        """是否有可用诊断信息。"""
        return self.raw_row_count > 0 or bool(self.warnings) or bool(self.capability_missing)


@dataclass
class ParsedCaptureSnapshot:
    """统一输入快照：一次 TShark 查询的结果持久化。

    避免接入流程分析重复查询 TShark，保证主列表与分析使用相同
    decode-as 规则、相同抓包指纹和相同帧集合。
    """
    decode_context: Any = None           # DecodeContext（避免循环导入）
    capabilities: Any = None             # TSharkCapabilities
    raw_signaling_rows: list[dict] = field(default_factory=list)
    signal_events: list[Any] = field(default_factory=list)  # list[SignalEvent]
    discarded_rows: int = 0
    discarded_reasons: dict[str, int] = field(default_factory=dict)
    extraction_diagnostics: ExtractionDiagnostics | None = None
    pcap_fingerprint: str = ""
    created_at: float = 0.0
    # v2.1: 完整快照缓存校验键
    tshark_path: str = ""
    tshark_version: str = ""
    tshark_profile_fingerprint: str = ""
    unpacker_version: str = "v2.2"
    unpack_degraded: bool = False


@dataclass
class ExtractionResult:
    """统一提取与拆包返回结果（供原 GUI 与工作台共用）。"""
    events: list[SignalEvent] = field(default_factory=list)
    raw_rows: list[dict] = field(default_factory=list)
    diagnostics: ExtractionDiagnostics | None = None
    pass1_returncode: int = 0
    pass2_returncode: int | None = None
    warnings: list[str] = field(default_factory=list)


@dataclass
class AnalysisReport:
    """对 analyze_access() 返回的完整分析报告。

    明确分为：
      - access_attempts: 初始注册 / Service Request 接入尝试
      - radio_recovery_events: 无线恢复异常（不计入接入统计）
      - frame_ownership: 精确帧归属
    """
    access_attempts: list[AccessAttempt] = field(default_factory=list)
    radio_recovery_events: list[RadioRecoveryEvent] = field(default_factory=list)
    frame_ownership: dict[int, FrameOwnership] = field(default_factory=dict)
    capture: CaptureMetadata | None = None
    config: AnalysisConfig | None = None
    extraction_diagnostics: ExtractionDiagnostics | None = None  # v10: 提取诊断

    # 统计（仅基于 access_attempts）
    total_attempts: int = 0
    success_count: int = 0
    explicit_failure_count: int = 0
    timeout_failure_count: int = 0
    incomplete_count: int = 0
    unknown_count: int = 0
    unclassified_count: int = 0
    ue_terminated_count: int = 0         # 终端主动终止（计入失败分母，但单列统计）
    radio_recovery_count: int = 0
    recovery_success_count: int = 0
    recovery_failure_count: int = 0
    recovery_incomplete_count: int = 0
    analysis_time_s: float = 0.0
    warnings: list[str] = field(default_factory=list)
    # 失败类别细分
    failure_reject_count: int = 0        # 拒绝
    failure_timeout_count: int = 0       # 超时
    failure_terminated_count: int = 0    # 终端中止
    failure_context_release_count: int = 0  # 上下文释放
    failure_protocol_count: int = 0      # 协议失败
    failure_capture_incomplete_count: int = 0  # 抓包不完整
    failure_other_count: int = 0         # 其他
    failure_total: int = 0               # 失败总数

    # PDU 业务面建立成功率统计（v5 新增）
    pdu_established_count: int = 0       # PDU 已建立
    pdu_not_observed_count: int = 0      # PDU 未建立（NOT_OBSERVED）
    pdu_in_progress_count: int = 0       # PDU 未完成（IN_PROGRESS）
    pdu_rejected_count: int = 0          # PDU 被拒绝
    pdu_ambiguous_count: int = 0         # PDU 证据不确定（AMBIGUOUS，v12 新增）
    # v12: orphan PDU 统计
    orphan_pdu_event_count: int = 0      # 孤儿 PDU 事件数
    # v2.1: 事件级多归属列表与桥接统计
    event_ownership: dict[tuple[int, int], list[FrameOwnership]] = field(default_factory=dict)
    bridge_ambiguous_count: int = 0
    bridge_unresolved_count: int = 0
    bridge_stats: dict[str, Any] = field(default_factory=dict)

    @property
    def pdu_success_rate_denominator(self) -> int:
        """v18: PDU 成功率分母 = 接入结果为"成功"的尝试数。"""
        return self.success_count

    @property
    def pdu_success_rate(self) -> float | None:
        """v18: PDU 业务面成功率 = PDU 已建立数 / 成功接入数。"""
        denom = self.pdu_success_rate_denominator
        if denom == 0:
            return None
        return self.pdu_established_count / denom

    @property
    def attempts(self) -> list[AccessAttempt]:
        """兼容层：attempts 只表示 access_attempts。"""
        return self.access_attempts

    @property
    def success_rate_denominator(self) -> int:
        """成功率分母 = 成功 + 失败总数（不含未分类）。"""
        return self.success_count + self.failure_total

    @property
    def success_rate(self) -> float | None:
        denom = self.success_rate_denominator
        if denom == 0:
            return None
        return self.success_count / denom

    def to_dict(self) -> dict:
        """导出为可序列化字典。"""
        return {
            "total_attempts": self.total_attempts,
            "success_count": self.success_count,
            "explicit_failure_count": self.explicit_failure_count,
            "timeout_failure_count": self.timeout_failure_count,
            "incomplete_count": self.incomplete_count,
            "unknown_count": self.unknown_count,
            "unclassified_count": self.unclassified_count,
            "ue_terminated_count": self.ue_terminated_count,
            "radio_recovery_count": self.radio_recovery_count,
            "success_rate": self.success_rate,
            "analysis_time_s": self.analysis_time_s,
            "warnings": self.warnings,
            "failure_total": self.failure_total,
            "failure_reject_count": self.failure_reject_count,
            "failure_timeout_count": self.failure_timeout_count,
            "failure_terminated_count": self.failure_terminated_count,
            "failure_context_release_count": self.failure_context_release_count,
            "failure_protocol_count": self.failure_protocol_count,
            "failure_capture_incomplete_count": self.failure_capture_incomplete_count,
            "failure_other_count": self.failure_other_count,
            "pdu_established_count": self.pdu_established_count,
            "pdu_not_observed_count": self.pdu_not_observed_count,
            "pdu_in_progress_count": self.pdu_in_progress_count,
            "pdu_rejected_count": self.pdu_rejected_count,
            "pdu_ambiguous_count": self.pdu_ambiguous_count,
            "orphan_pdu_event_count": self.orphan_pdu_event_count,
            "pdu_success_rate_denominator": self.pdu_success_rate_denominator,
            "pdu_success_rate": self.pdu_success_rate,
            "access_attempts": [_attempt_to_dict(a) for a in self.access_attempts],
            "radio_recovery_events": [_recovery_to_dict(r) for r in self.radio_recovery_events],
            "frame_ownership": {
                str(fn): {
                    "owner_kind": fo.owner_kind,
                    "owner_id": fo.owner_id,
                    "role": fo.role,
                    "confidence": fo.confidence.value,
                }
                for fn, fo in self.frame_ownership.items()
            },
            "event_ownership": {
                f"{fn}:{sub}": [
                    {
                        "owner_kind": fo.owner_kind,
                        "owner_id": fo.owner_id,
                        "role": fo.role,
                        "confidence": fo.confidence.value,
                    }
                    for fo in fos
                ]
                for (fn, sub), fos in self.event_ownership.items()
            },
            "bridge_ambiguous_count": self.bridge_ambiguous_count,
            "bridge_unresolved_count": self.bridge_unresolved_count,
        }


def _attempt_to_dict(attempt: AccessAttempt) -> dict:
    """将单个 AccessAttempt 序列化为字典。"""
    d = {
        "attempt_id": attempt.attempt_id,
        "flow_type": attempt.flow_type.value,
        "ue_key": attempt.ue_key,
        "c_rnti": attempt.c_rnti,
        "imsi": attempt.imsi,
        "correlation_confidence": attempt.correlation_confidence.value,
        "start_frame": attempt.start_frame,
        "end_frame": attempt.end_frame,
        "start_time": attempt.start_time,
        "end_time": attempt.end_time,
        "outcome": attempt.outcome.value,
        "lifecycle_state": attempt.lifecycle_state,
        "success_evidence_level": attempt.success_evidence_level,
        "current_or_failed_stage": attempt.current_or_failed_stage,
        "result": attempt.result,
        "failure_category": attempt.failure_category,
        "failure_subtype": attempt.failure_subtype,
        "failure_frame": attempt.failure_frame,
        "failure_time": attempt.failure_time,
        "success_terminal_frame": attempt.success_terminal_frame,
        "access_terminal_frame": attempt.access_terminal_frame,
        "evidence_frames": attempt.evidence_frames,
        "post_access_observation_frames": attempt.post_access_observation_frames,
    }
    if attempt.primary_reason:
        d["primary_reason"] = {
            "rule_id": attempt.primary_reason.rule_id,
            "category": attempt.primary_reason.category,
            "title": attempt.primary_reason.title,
            "fact": attempt.primary_reason.fact,
            "probable_causes": list(attempt.primary_reason.probable_causes),
            "confidence": attempt.primary_reason.confidence.value,
        }
    if attempt.pdu_session:
        d["pdu_session"] = {
            "status": attempt.pdu_session.status.value,
            "outcome": attempt.pdu_session.outcome.value,
            "session_id": attempt.pdu_session.session_id,
            "request_frame": attempt.pdu_session.request_frame,
            "completion_frame": attempt.pdu_session.completion_frame,
            "cause": attempt.pdu_session.cause,
            "match_summary": attempt.pdu_session.match_summary,
            "ambiguous_frames": attempt.pdu_session.ambiguous_frames,
            "orphan_frames": attempt.pdu_session.orphan_frames,
        }
    # v12: PDU sessions list
    if attempt.pdu_sessions:
        d["pdu_sessions"] = [
            {
                "session_id": s.session_id,
                "status": s.status.value,
                "match_confidence": s.match_confidence.value,
                "match_details": s.match_details,
                "ue_key_summary": s.ue_key_summary,
                "diagnosis": s.diagnosis,
                "request_frame": s.request_evidence.frame if s.request_evidence else None,
                "accept_frame": s.accept_evidence.frame if s.accept_evidence else None,
                "reject_frame": s.reject_evidence.frame if s.reject_evidence else None,
            }
            for s in attempt.pdu_sessions
        ]
    d["stages"] = [
        {
            "stage_name": s.stage_name,
            "status": s.status,
            "display_status": s.display_status,
            "completed": s.completed,
            "evidence_frames": s.evidence_frames,
            "missing_messages": s.missing_messages,
            "waiting_for": s.waiting_for,
            "notes": s.notes,
        }
        for s in attempt.stages
    ]
    return d


def _recovery_to_dict(recovery: RadioRecoveryEvent) -> dict:
    """将单个 RadioRecoveryEvent 序列化为字典。"""
    d = {
        "event_id": recovery.event_id,
        "start_frame": recovery.start_frame,
        "end_frame": recovery.end_frame,
        "start_time": recovery.start_time,
        "end_time": recovery.end_time,
        "outcome": recovery.outcome.value,
        "ue_key": recovery.ue_key,
        "correlation_confidence": recovery.correlation_confidence.value,
        "description": recovery.description,
        "evidence_frames": recovery.evidence_frames,
        "success_terminal_frame": recovery.success_terminal_frame,
    }
    if recovery.primary_reason:
        d["primary_reason"] = {
            "rule_id": recovery.primary_reason.rule_id,
            "category": recovery.primary_reason.category,
            "title": recovery.primary_reason.title,
            "fact": recovery.primary_reason.fact,
            "probable_causes": list(recovery.primary_reason.probable_causes),
            "confidence": recovery.primary_reason.confidence.value,
        }
    return d
