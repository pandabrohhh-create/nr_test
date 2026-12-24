"""PDU Response 优先级回归测试。"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.analyzer import analyze_access
from access_analysis.models import CaptureMetadata, PduSessionStatus
from tests.fixtures import make_default_config, make_event


def _access_success_events(t0: float):
    return [
        make_event(100, t0, ["RRC Setup Request"], f1_cu="1", f1_du="1"),
        make_event(101, t0 + .1, ["RRC Setup"], f1_cu="1", f1_du="1"),
        make_event(102, t0 + .2, ["RRC Setup Complete", "Registration request"],
                   f1_cu="1", f1_du="1"),
        make_event(103, t0 + .3, ["InitialUEMessage", "Registration request"],
                   protocols=("ngap", "nas-5gs"), ran_ngap="1", amf_ngap="10"),
        make_event(104, t0 + .5, ["InitialContextSetupRequest"],
                   protocols=("ngap",), ran_ngap="1", amf_ngap="10"),
        make_event(105, t0 + .6, ["RRC Reconfiguration"], f1_cu="1", f1_du="1"),
        make_event(106, t0 + .7, ["RRC Reconfiguration Complete"], f1_cu="1", f1_du="1"),
        make_event(107, t0 + .8, ["InitialContextSetupResponse"],
                   protocols=("ngap",), ran_ngap="1", amf_ngap="10"),
    ]


def test_resource_setup_response_is_primary_pdu_success_evidence():
    """已归属的 PDU Response 必须直接判为已建立，即使无 NAS PDU 字段。"""
    t0 = 100.0
    events = _access_success_events(t0) + [
        make_event(108, t0 + 1.0, ["PDUSessionResourceSetupRequest"],
                   protocols=("ngap",), ran_ngap="1", amf_ngap="10", pdu_session_id="1"),
        make_event(109, t0 + 1.1, ["PDUSessionResourceSetupResponse"],
                   protocols=("ngap",), ran_ngap="1", amf_ngap="10", pdu_session_id="1"),
    ]
    capture = CaptureMetadata("test.pcapng", len(events), t0, t0 + 2.0, 2.0)
    attempt = analyze_access(events, capture, make_default_config()).access_attempts[0]

    assert attempt.pdu_session.status == PduSessionStatus.ESTABLISHED
    assert attempt.pdu_session.completion_frame == 109


def test_nas_accept_is_not_downgraded_without_resource_response():
    """合法 NAS Request→Accept 不能因未见 PDU Response 被降为未完成。"""
    t0 = 200.0
    events = _access_success_events(t0) + [
        make_event(108, t0 + 1.0, ["PDU session establishment request"],
                   protocols=("ngap", "nas-5gs"), ran_ngap="1", amf_ngap="10", pdu_session_id="1"),
        make_event(109, t0 + 1.1, ["PDU session establishment accept"],
                   protocols=("ngap", "nas-5gs"), ran_ngap="1", amf_ngap="10", pdu_session_id="1"),
    ]
    capture = CaptureMetadata("test.pcapng", len(events), t0, t0 + 2.0, 2.0)
    attempt = analyze_access(events, capture, make_default_config()).access_attempts[0]

    assert attempt.pdu_session.status == PduSessionStatus.ESTABLISHED
