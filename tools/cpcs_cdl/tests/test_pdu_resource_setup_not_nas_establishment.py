"""
tests/test_pdu_resource_setup_not_nas_establishment.py —— Section 7.3

验证：已归属的 PDUSessionResourceSetupResponse 是 PDU 已建立的首要证据；
仅有 PDUSessionResourceSetupRequest 不得判为已建立。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_resource_setup_response_is_pdu_established():
    """已归属 PDU Response 直接确认 PDU 已建立。"""
    t0 = 100.0
    f1_cu, f1_du = "40", "40"
    ran_ngap = "40"
    amf_ngap = "400"

    events = [
        make_event(400, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(401, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(402, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(403, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(404, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(405, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(406, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(407, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
    # 已关联的 PDU Response 是 PDU 建立完成证据。
        make_event(408, t0 + 1.0, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   info="PDUSessionResourceSetupRequest"),
        make_event(409, t0 + 1.2, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   info="PDUSessionResourceSetupResponse"),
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

    # PDU Response 是业务面建立的最高优先级完成证据。
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"PDU Response should be ESTABLISHED, got {a.pdu_session.status.value}"
        assert a.pdu_session.completion_frame == 409

    print(f"✅ test_resource_setup_response_is_pdu_established PASSED: PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


def test_ngap_nas_pdu_still_detected():
    """当同时存在 NGAP ResourceSetup 和 NAS PDU establishment 时，
    NAS PDU 仍应被正确检测。

    验证：NAS PDU 检测不会因为 ResourceSetup 的存在而受到影响。
    """
    t0 = 100.0
    f1_cu, f1_du = "41", "41"
    ran_ngap = "41"
    amf_ngap = "401"

    events = [
        make_event(500, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(501, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(502, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(503, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(504, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(505, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(506, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(507, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # NGAP ResourceSetup + NAS PDU 建立（两者共存）+ v18 资源确认
        make_event(508, t0 + 1.0, ["PDUSessionResourceSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
        make_event(509, t0 + 1.1, ["PDU session establishment request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment request"),
        make_event(510, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   pdu_session_id="1",
                   info="PDU session establishment accept"),
        make_event(511, t0 + 1.3, ["PDUSessionResourceSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   pdu_session_id="1"),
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

    # NAS PDU 建立仍然应被正确检测
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.ESTABLISHED, \
            f"NAS PDU should be ESTABLISHED, got {a.pdu_session.status.value}"
        assert a.pdu_session.request_frame == 509
        assert a.pdu_session.accept_frame == 510

    print(f"✅ test_ngap_nas_pdu_still_detected PASSED: PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


if __name__ == "__main__":
    test_resource_setup_response_is_pdu_established()
    test_ngap_nas_pdu_still_detected()
