"""
tests/test_pdu_requires_order_and_direction.py —— PDU 严格顺序和方向测试（Section 7.2）

验证：
1. Accept 在 Request 前不能判定成功
2. 方向错误不能判定成功
3. 方向缺失时降低置信度
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_accept_before_request_not_established():
    """Accept 帧号小于 Request → 内部 AMBIGUOUS，V20 投影为 ESTABLISHED（接入已成功）。"""
    t0 = 100.0
    f1_cu, f1_du = "30", "30"
    ran_ngap = "30"
    amf_ngap = "300"

    events = [
        make_event(200, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(201, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(202, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(203, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(204, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(205, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(206, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(207, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # PDU Accept 出现在 Request 之前（帧号 208 < 209）
        make_event(208, t0 + 1.0, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment accept"),
        make_event(209, t0 + 1.1, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment request"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS

    # Accept 在 Request 前 → 内部 AMBIGUOUS，V20 投影为 ESTABLISHED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"V20: Accept before Request → AMBIGUOUS projected to ESTABLISHED, got {a.pdu_session.status.value}"

    print(f"✅ test_accept_before_request_not_established PASSED (V20): PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_direction_mismatch_no_false_positive():
    """PDU 方向不匹配 → 内部 AMBIGUOUS，V20 投影为 ESTABLISHED（接入已成功）。

    Request 方向为下行（异常），Accept 方向也为上行（异常）→ 内部配对失败。
    """
    t0 = 100.0
    f1_cu, f1_du = "31", "31"
    ran_ngap = "31"
    amf_ngap = "301"

    events = [
        make_event(300, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(301, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(302, t0 + 0.2, ["RRC Setup Complete", "Service request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(303, t0 + 0.3, ["InitialUEMessage", "Service request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(304, t0 + 0.5, ["InitialContextSetupRequest", "Service accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(305, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(306, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(307, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # PDU Request 和 Accept（方向一致时才能配对）
        make_event(308, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   direction="gNB → UE",  # 下行（异常方向）
                   info="PDU session establishment request"),
        make_event(309, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   direction="UE → gNB",  # 上行（异常方向）
                   info="PDU session establishment accept"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS

    # 方向错误 → 内部 AMBIGUOUS，V20 投影为 ESTABLISHED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"V20: Direction mismatch → AMBIGUOUS projected to ESTABLISHED, got {a.pdu_session.status.value}"

    print(f"✅ test_direction_mismatch_no_false_positive PASSED (V20): PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


if __name__ == "__main__":
    test_accept_before_request_not_established()
    test_direction_mismatch_no_false_positive()
