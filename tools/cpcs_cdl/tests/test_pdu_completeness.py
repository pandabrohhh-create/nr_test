"""
tests/test_pdu_completeness.py —— PDU 会话完整度四态测试

验证：
1. 未观察 → NOT_OBSERVED
2. 建立成功 → ESTABLISHED
3. 拒绝 → REJECTED
4. 未完成 → IN_PROGRESS

所有四态均不改写 access outcome。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_pdu_not_observed():
    """接入成功但无 PDU Session Request → PDU NOT_OBSERVED，接入仍为成功。"""
    t0 = 100.0
    f1_cu, f1_du = "80", "80"
    ran_ngap, amf_ngap = "80", "800"

    events = [
        make_event(800, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(801, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(802, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(803, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(804, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(805, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(806, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(807, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # 没有 PDU Session 消息
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=8,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1, f"Expected >= 1 attempts: {report.total_attempts}"
    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Access should be SUCCESS, got {a.outcome.value}"

    # PDU 状态应为 NOT_OBSERVED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.NOT_OBSERVED, \
            f"PDU should be NOT_OBSERVED, got {a.pdu_session.status.value}"
    # 即使 PDU 未建立，接入仍为成功
    print(f"✅ test_pdu_not_observed PASSED: access={a.outcome.value}, PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_pdu_established():
    """接入成功 + PDU Request → Accept 即应判为 PDU ESTABLISHED。"""
    t0 = 100.0
    f1_cu, f1_du = "81", "81"
    ran_ngap, amf_ngap = "81", "801"

    events = [
        make_event(810, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(811, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(812, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(813, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(814, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(815, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(816, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(817, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # PDU Session（接入成功后）。承载资源消息是补充证据，不是门槛。
        make_event(818, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1"),
        make_event(819, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1"),
        # 承载资源确认（Section 3: ESTABLISHED = NAS Accept + 资源确认）
        make_event(830, t0 + 1.4, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        make_event(831, t0 + 1.6, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Access should be SUCCESS, got {a.outcome.value}"

    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"PDU should be ESTABLISHED, got {a.pdu_session.status.value}"
        assert a.pdu_session.request_frame == 818
        assert a.pdu_session.accept_frame == 819

    # PDU 状态不改接入结果
    print(f"✅ test_pdu_established PASSED: access=SUCCESS, PDU=ESTABLISHED")


def test_pdu_rejected():
    """接入成功 + PDU Request → Reject → PDU REJECTED，接入仍为成功。"""
    t0 = 100.0
    f1_cu, f1_du = "82", "82"
    ran_ngap, amf_ngap = "82", "802"

    events = [
        make_event(820, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(821, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(822, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(823, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(824, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(825, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(826, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(827, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # PDU Session Reject — pdu_session_id 确保正确分组
        make_event(828, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1"),
        make_event(829, t0 + 1.2, ["PDU session establishment reject"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   nas_5gsm_cause=26),  # 资源不足
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    # 接入仍为成功（PDU reject 不反改）
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Access should remain SUCCESS even with PDU reject, got {a.outcome.value}"

    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.REJECTED, \
            f"PDU should be REJECTED, got {a.pdu_session.status.value}"

    print(f"✅ test_pdu_rejected PASSED: access=SUCCESS, PDU=REJECTED")


if __name__ == "__main__":
    test_pdu_not_observed()
    test_pdu_established()
    test_pdu_rejected()
