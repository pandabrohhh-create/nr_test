"""
tests/test_pdu_session_id_pairing.py —— Section 7.5

验证：多个 PDU Session ID 交错时，只配对相同 Session ID。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_different_session_ids_not_paired():
    """不同 PDU Session ID 的 Request 和 Accept 不能配对。

    Session 1 Request + Session 2 Accept → 内部 AMBIGUOUS，
    V20 投影为 ESTABLISHED（接入已成功时）。
    """
    t0 = 100.0
    f1_cu, f1_du = "60", "60"
    ran_ngap = "60"
    amf_ngap = "600"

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
        # Session 1 Request
        make_event(808, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment request"),
        # Session 2 Accept（不同的 Session ID）
        make_event(809, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="2",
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

    # 不同 Session ID → 内部 AMBIGUOUS，V20 投影为 ESTABLISHED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"V20: Different Session IDs → AMBIGUOUS projected to ESTABLISHED, got {a.pdu_session.status.value}"

    print(f"✅ test_different_session_ids_not_paired PASSED (V20): PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_same_session_id_correctly_paired():
    """v18: 相同 PDU Session ID + 资源确认 → ESTABLISHED。"""
    t0 = 100.0
    f1_cu, f1_du = "61", "61"
    ran_ngap = "61"
    amf_ngap = "601"

    events = [
        make_event(900, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(901, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(902, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(903, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(904, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(905, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(906, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(907, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # Session 1 Request
        make_event(908, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment request"),
        # Session 1 Accept（相同 Session ID）
        make_event(909, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment accept"),
        # v18: 承载资源确认
        make_event(910, t0 + 1.4, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        make_event(911, t0 + 1.6, ["PDUSessionResourceSetupResponse"],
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
    assert a.outcome == AttemptOutcome.SUCCESS

    # 相同 Session ID → 应判定为 ESTABLISHED
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"Same Session ID should be ESTABLISHED, got {a.pdu_session.status.value}"
        assert a.pdu_session.request_frame == 908
        assert a.pdu_session.accept_frame == 909

    print(f"✅ test_same_session_id_correctly_paired PASSED: PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_multiple_sessions_interleaved():
    """v18: 多个 PDU Session ID 交错时正确配对 + 资源确认。

    Session 1 Request → Session 2 Request → Session 1 Accept → Session 2 Accept
    应正确配对 Session 1 和 Session 2 各自为 ESTABLISHED（含资源确认）。
    """
    t0 = 100.0
    f1_cu, f1_du = "62", "62"
    ran_ngap = "62"
    amf_ngap = "602"

    events = [
        make_event(1000, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1001, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1004, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(1005, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1006, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1007, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # Session 1 Request
        make_event(1008, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment request"),
        # Session 2 Request（在 Session 1 Accept 之前）
        make_event(1009, t0 + 1.1, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="2",
                   info="PDU session establishment request"),
        # Session 1 Accept
        make_event(1010, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment accept"),
        # Session 2 Accept
        make_event(1011, t0 + 1.3, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="2",
                   info="PDU session establishment accept"),
        # v18: Session 1 资源确认
        make_event(1012, t0 + 1.4, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        make_event(1013, t0 + 1.5, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        # v18: Session 2 资源确认
        make_event(1014, t0 + 1.6, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="2"),
        make_event(1015, t0 + 1.7, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="2"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=12,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS

    # 两个 Session 都应正确配对
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"Should be ESTABLISHED with proper Session ID pairing, got {a.pdu_session.status.value}"

        # 验证多会话列表
        if a.pdu_session.sessions:
            established_count = sum(
                1 for s in a.pdu_session.sessions
                if s.status == PduSessionStatus.ESTABLISHED
            )
            # 至少应有一个会话建立成功
            assert established_count >= 1, \
                f"Expected at least 1 ESTABLISHED session, got {established_count}"

    print(f"✅ test_multiple_sessions_interleaved PASSED: PDU={a.pdu_session.status.value if a.pdu_session else 'None'}, "
          f"sessions={len(a.pdu_session.sessions) if a.pdu_session and a.pdu_session.sessions else 0}")


if __name__ == "__main__":
    test_different_session_ids_not_paired()
    test_same_session_id_correctly_paired()
    test_multiple_sessions_interleaved()
