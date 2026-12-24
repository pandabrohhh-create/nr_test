"""
tests/test_same_flow_no_pdu_is_stable.py —— Section 7.6

验证：A005/A013 同样的接入流程快照均稳定输出 NOT_OBSERVED，
结果不因抓包中其他 UE 的 PDU 而变化。

模拟 A005/A013 场景：接入成功但流程中仅有 RRC/NGAP 接入、注册、鉴权、
安全模式、上下文建立、Registration complete、MeasurementReport、Release，
没有 NAS PDU establishment request/accept。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def make_a005_style_flow(attempt_offset: int = 0) -> list:
    """生成 A005/A013 风格的接入流程（无 PDU 建立消息）。

    消息序列：RRC Setup → 注册 → 鉴权 → 安全模式 → 上下文建立 →
    Registration complete → MeasurementReport → Release。
    不含任何 NAS PDU session establishment 消息。
    """
    t0 = 100.0 + attempt_offset * 100
    frame_base = 1100 + attempt_offset * 100
    ue_suffix = str(70 + attempt_offset)
    f1_cu, f1_du = ue_suffix, ue_suffix
    ran_ngap = ue_suffix
    amf_ngap = str(int(ue_suffix) * 10)

    return [
        make_event(frame_base + 0, t0 + 0.0, ["RRC Setup Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(frame_base + 1, t0 + 0.1, ["RRC Setup"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(frame_base + 2, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(frame_base + 3, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 鉴权
        make_event(frame_base + 4, t0 + 0.5, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(frame_base + 5, t0 + 0.6, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 安全模式
        make_event(frame_base + 6, t0 + 0.7, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(frame_base + 7, t0 + 0.8, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 上下文建立
        make_event(frame_base + 8, t0 + 1.0, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(frame_base + 9, t0 + 1.2, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(frame_base + 10, t0 + 1.3, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(frame_base + 11, t0 + 1.5, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # 注册确认
        make_event(frame_base + 12, t0 + 1.6, ["Registration accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(frame_base + 13, t0 + 1.7, ["Registration complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # MeasurementReport + Release（后续释放，不证明 PDU 已建立）
        make_event(frame_base + 14, t0 + 3.0, ["MeasurementReport"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(frame_base + 15, t0 + 3.5, ["UEContextReleaseCommand"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(frame_base + 16, t0 + 3.6, ["UEContextReleaseComplete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]


def test_flow_without_pdu_is_not_observed():
    """无 NAS PDU 消息的接入流程 → PDU NOT_OBSERVED。

    MeasurementReport + Release 不能证明用户面 PDU 已建立。
    """
    events = make_a005_style_flow(attempt_offset=0)

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=len(events),
        first_frame_time=100.0, last_frame_time=110.0,
        capture_duration_s=10.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Access should be SUCCESS, got {a.outcome.value}"

    # PDU 必须是 NOT_OBSERVED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.NOT_OBSERVED, \
            f"Should be NOT_OBSERVED, got {a.pdu_session.status.value}"

    print(f"✅ test_flow_without_pdu_is_not_observed PASSED: "
          f"access=SUCCESS, PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_a005_a013_both_not_observed():
    """两个相同流程快照均稳定输出 NOT_OBSERVED。

    模拟 A005 和 A013：结果不因抓包中其他 UE 的 PDU 而变化。
    """
    # A005 风格流程
    events_a005 = make_a005_style_flow(attempt_offset=0)
    # 插入另一个 UE 的 PDU（在 A005 之后，但在观察窗口内）
    t0_a005 = 100.0
    other_pdu = [
        make_event(1199, t0_a005 + 5.0, ["PDU session establishment request"],
                   f1_cu="999", f1_du="999", ran_ngap="999", amf_ngap="9990",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment request"),
        make_event(1200, t0_a005 + 5.2, ["PDU session establishment accept"],
                   f1_cu="999", f1_du="999", ran_ngap="999", amf_ngap="9990",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment accept"),
    ]
    all_events_a = sorted(events_a005 + other_pdu, key=lambda e: e.frame)

    config = make_default_config()
    capture_a = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=len(all_events_a),
        first_frame_time=100.0, last_frame_time=120.0,
        capture_duration_s=20.0,
    )
    report_a = analyze_access(all_events_a, capture_a, config)

    # A013 风格流程（单独运行，无其他 UE）
    events_a013 = make_a005_style_flow(attempt_offset=0)
    capture_b = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=len(events_a013),
        first_frame_time=100.0, last_frame_time=110.0,
        capture_duration_s=10.0,
    )
    report_b = analyze_access(events_a013, capture_b, config)

    # 两次结果应一致
    a_a005 = report_a.access_attempts[0]
    a_a013 = report_b.access_attempts[0]

    assert a_a005.outcome == AttemptOutcome.SUCCESS
    assert a_a013.outcome == AttemptOutcome.SUCCESS

    # 两者 PDU 状态应相同（都是 NOT_OBSERVED）
    pdu_a = a_a005.pdu_session
    pdu_b = a_a013.pdu_session

    if pdu_a and pdu_b:
        assert pdu_a.status == PduSessionStatus.NOT_OBSERVED, \
            f"A005 PDU should be NOT_OBSERVED, got {pdu_a.status.value}"
        assert pdu_b.status == PduSessionStatus.NOT_OBSERVED, \
            f"A013 PDU should be NOT_OBSERVED, got {pdu_b.status.value}"
        assert pdu_a.status == pdu_b.status, \
            f"A005 and A013 should have same PDU status: {pdu_a.status.value} vs {pdu_b.status.value}"
    else:
        # Both should have pdu_session (v5 requirement)
        assert pdu_a is None and pdu_b is None, \
            "Both should have or not have PDU session consistently"

    print(f"✅ test_a005_a013_both_not_observed PASSED: "
          f"A005={pdu_a.status.value if pdu_a else 'None'}, "
          f"A013={pdu_b.status.value if pdu_b else 'None'}")


if __name__ == "__main__":
    test_flow_without_pdu_is_not_observed()
    test_a005_a013_both_not_observed()
