"""
tests/fixtures/__init__.py —— 测试数据生成工具

基于 ATTACH_SUCC.txt 和 135.pcapng 的分析要求，
生成脱敏的 SignalEvent fixture 供单元测试使用。
"""
from access_analysis.models import (
    SignalEvent, ProtocolCause, CaptureMetadata,
    FlowType, AttemptOutcome, RecoveryOutcome, Confidence, AnalysisConfig,
    RadioRecoveryEvent, FrameOwnership,
)


def make_capture_metadata(pcap_path: str = "test.pcapng",
                          total_frames: int = 100,
                          first_time: float = 0.0,
                          last_time: float = 10.0) -> CaptureMetadata:
    return CaptureMetadata(
        pcap_path=pcap_path,
        total_frames=total_frames,
        first_frame_time=first_time,
        last_frame_time=last_time,
        capture_duration_s=last_time - first_time,
        pcap_fingerprint="test_fixture",
    )


def make_default_config() -> AnalysisConfig:
    """返回包含默认流程定义的配置。"""
    return AnalysisConfig(
        timeouts={
            "attempt_timeout_seconds": 15.0,
            "rrc_response_timeout_seconds": 3.0,
            "rrc_setup_response_timeout_seconds": 5.0,
            "rrc_setup_complete_timeout_seconds": 5.0,
            "initial_ue_message_timeout_seconds": 3.0,
            "authentication_timeout_seconds": 5.0,
            "security_mode_timeout_seconds": 5.0,
            "reconfiguration_timeout_seconds": 5.0,
            "step_timeout_seconds": 5.0,
            "f1_ngap_bridge_window_seconds": 2.0,
            "retransmission_window_seconds": 2.0,
            "pdu_observation_window_seconds": 10.0,
        },
        flows={
            "rrc_establishment": {
                "classifier_any": ["RRC Setup Request"],
            },
            "initial_registration": {
                "classifier_any": ["Registration request"],
                "success_all": [
                    "RRC Setup Complete", "Registration accept",
                    "Registration complete", "RRC Reconfiguration Complete",
                    "InitialContextSetupResponse",
                ],
                "context_confirm_all": [
                    "RRC Setup Complete", "InitialUEMessage",
                    "InitialContextSetupRequest",
                    "RRC Reconfiguration Complete",
                    "InitialContextSetupResponse",
                ],
                "explicit_fail_any": [
                    "RRC Reject", "Registration reject",
                    "Authentication reject", "Authentication failure",
                    "Security mode reject", "InitialContextSetupFailure",
                    "UEContextSetupFailure",
                ],
            },
            "service_request": {
                "classifier_any": ["Service request"],
                "success_all": [
                    "RRC Setup Complete", "Service accept",
                    "RRC Reconfiguration Complete",
                    "InitialContextSetupResponse",
                ],
                "context_confirm_all": [
                    "RRC Setup Complete", "InitialUEMessage",
                    "InitialContextSetupRequest",
                    "RRC Reconfiguration Complete",
                    "InitialContextSetupResponse",
                ],
                "explicit_fail_any": [
                    "RRC Reject", "Service reject",
                    "InitialContextSetupFailure", "UEContextSetupFailure",
                ],
            },
        },
    )


def make_event(frame: int, epoch: float,
               message_types: list[str],
               f1_cu: str | None = None,
               f1_du: str | None = None,
               ran_ngap: str | None = None,
               amf_ngap: str | None = None,
               rrc_initial: str | None = None,
               sctp_assoc_index: int | None = None,
               sctp_data_stream_id: int | None = None,
               **kwargs) -> SignalEvent:
    """快捷创建 SignalEvent 的辅助函数。"""
    defaults = dict(
        display_time=f"00:00:{epoch:06.3f}",
        protocols=("f1ap", "nr-rrc"),
        direction="UE → gNB",
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        info=", ".join(message_types),
        sctp_assoc_index=sctp_assoc_index,
        sctp_data_stream_id=sctp_data_stream_id,
    )
    defaults.update(kwargs)
    return SignalEvent(
        frame=frame,
        epoch_time=epoch,
        message_types=tuple(message_types),
        f1_cu_ue_id=f1_cu,
        f1_du_ue_id=f1_du,
        ran_ue_ngap_id=ran_ngap,
        amf_ue_ngap_id=amf_ngap,
        rrc_initial_ue_id=rrc_initial,
        **{k: v for k, v in defaults.items()
           if k in SignalEvent.__dataclass_fields__},
    )


def make_initial_registration_success_events() -> list[SignalEvent]:
    """生成一个成功的初始注册流程的测试事件序列。

    帧 789-821 范围（模拟 ATTACH_SUCC.txt 中的初始注册成功流程）。
    """
    f1_cu = "1"
    f1_du = "1"
    ran_ngap = "1"
    amf_ngap = "1"
    t0 = 100.0

    return [
        # RRC 建链
        make_event(789, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(790, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(791, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du, rrc_initial="0xABCD"),
        # F1->NG：InitialUEMessage
        make_event(792, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 鉴权与 NAS 安全
        make_event(793, t0 + 0.5, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(794, t0 + 0.6, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(795, t0 + 0.7, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(796, t0 + 0.8, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 上下文建立（NAS 可见）
        make_event(810, t0 + 1.0, ["Registration accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(812, t0 + 1.2, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(814, t0 + 1.3, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(815, t0 + 1.4, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(818, t0 + 1.5, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        # 注册确认
        make_event(820, t0 + 1.6, ["Registration complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
    ]


def make_service_request_success_events() -> list[SignalEvent]:
    """生成一个成功的 Service Request 流程的测试事件序列。

    帧 654-675 范围（模拟 ATTACH_SUCC.txt 中的 Service Request 成功流程）。
    """
    f1_cu = "2"
    f1_du = "2"
    ran_ngap = "2"
    amf_ngap = "2"
    t0 = 80.0

    return [
        make_event(654, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(655, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(656, t0 + 0.2, ["RRC Setup Complete", "Service request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(657, t0 + 0.3, ["InitialUEMessage", "Service request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(658, t0 + 0.5, ["InitialContextSetupRequest", "Service accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(660, t0 + 0.6, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(664, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(667, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        # PDU Session 建立（成功）+ v18 资源确认
        make_event(670, t0 + 0.9, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1"),
        make_event(675, t0 + 1.0, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1"),
        # v18: 承载资源确认
        make_event(680, t0 + 1.1, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        make_event(685, t0 + 1.2, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
    ]


def make_rrc_reject_events() -> list[SignalEvent]:
    """RRC Reject 的测试事件。"""
    f1_du = "1"
    return [
        make_event(100, 50.0, ["RRC Setup Request"], f1_du=f1_du),
        make_event(101, 50.1, ["RRC Reject"], f1_du=f1_du),
    ]


def make_registration_reject_events() -> list[SignalEvent]:
    """Registration Reject 的测试事件。"""
    f1_cu = "3"
    f1_du = "3"
    ran_ngap = "3"
    amf_ngap = "3"
    t0 = 60.0

    return [
        make_event(200, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(201, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(202, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(203, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(205, t0 + 0.5, ["Registration reject"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   nas_5gmm_cause=7),  # "UE 标识不能被网络识别"
    ]


def make_incomplete_capture_events() -> list[SignalEvent]:
    """截断抓包的测试事件（只有 RRC Setup Request，无后续消息）。"""
    return [
        make_event(300, 70.0, ["RRC Setup Request"]),
    ]


def make_two_ue_interleaved_events() -> list[SignalEvent]:
    """两个 UE 交错的测试事件。"""
    ue1_cu, ue1_du = "10", "10"
    ue2_cu, ue2_du = "20", "20"

    return [
        # UE1 RRC 建链
        make_event(400, 80.0, ["RRC Setup Request"], f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(401, 80.1, ["RRC Setup"], f1_cu=ue1_cu, f1_du=ue1_du),
        # UE2 RRC 建链（在 UE1 完成前插入）
        make_event(402, 80.15, ["RRC Setup Request"], f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(403, 80.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(404, 80.25, ["RRC Setup"], f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(405, 80.3, ["RRC Setup Complete", "Service request"],
                   f1_cu=ue2_cu, f1_du=ue2_du),
        # UE1 继续
        make_event(406, 80.35, ["InitialUEMessage", "Registration request"],
                   ran_ngap="10", protocols=("ngap", "nas-5gs")),
        # UE2 继续
        make_event(407, 80.4, ["InitialUEMessage", "Service request"],
                   ran_ngap="20", protocols=("ngap", "nas-5gs")),
    ]


def make_rrc_reestablishment_fail_events() -> list[SignalEvent]:
    """RRC 重建失败的测试事件（135.pcapng 帧 138-139 模式）。

    A001 已成功后，出现独立的 RRC Reestablishment Request → Reject。
    """
    f1_cu_a001 = "0"
    f1_du_a001 = "46"
    f1_du_r001 = "47"
    f1_cu_r001 = "1"
    ran_ngap_a001 = "0"
    amf_ngap_a001 = "6872"
    t0 = 100.0

    return [
        # A001：初始注册成功
        make_event(35, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu_a001, f1_du=f1_du_a001),
        make_event(37, t0 + 0.044, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu_a001, f1_du=f1_du_a001),
        make_event(38, t0 + 0.045, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap_a001, amf_ngap=amf_ngap_a001,
                   protocols=("ngap", "nas-5gs")),
        make_event(39, t0 + 0.048, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap_a001, amf_ngap=amf_ngap_a001,
                   protocols=("ngap",)),
        make_event(45, t0 + 0.184, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu_a001, f1_du=f1_du_a001),
        make_event(48, t0 + 0.185, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap_a001, amf_ngap=amf_ngap_a001,
                   protocols=("ngap",)),
        # A002 也会成功（略过细节）

        # R001：独立的 RRC 重建失败
        make_event(138, t0 + 15.620, ["RRC Reestablishment Request"],
                   f1_du=f1_du_r001, f1_cu=f1_cu_r001),
        make_event(139, t0 + 15.621, ["RRC Reject"],
                   f1_du=f1_du_r001, f1_cu=f1_cu_r001),
    ]
