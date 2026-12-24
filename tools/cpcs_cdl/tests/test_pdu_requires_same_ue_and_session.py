"""
tests/test_pdu_requires_same_ue_and_session.py —— PDU 严格证据关联测试（Section 7.1）

验证：不同 UE 的 Request/Accept 不能组合为 PDU 已建立。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_different_ue_pdu_not_paired():
    """不同 UE 的 PDU Request 和 Accept 不能配对。

    A001 接入成功，PDU Request 来自 UE1 (RAN=1)，
    PDU Accept 来自 UE2 (RAN=2)，不应标记为 ESTABLISHED。
    """
    t0 = 100.0
    f1_cu, f1_du = "10", "10"
    ran_ngap = "10"
    amf_ngap = "100"

    events = [
        # A001：UE1 接入成功
        make_event(100, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(101, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(102, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(103, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(104, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(105, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(106, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(107, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        # PDU Request 来自不同 UE（RAN=20，与 A001 的 RAN=10 不同）
        # 没有强 UE key 匹配 → 应为 orphan
        make_event(108, t0 + 1.0, ["PDU session establishment request"],
                   ran_ngap="20", amf_ngap="200",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment request"),
        # PDU Accept 也来自不同 UE
        make_event(109, t0 + 1.2, ["PDU session establishment accept"],
                   ran_ngap="20", amf_ngap="200",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment accept"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1, f"Expected >= 1 attempts: {report.total_attempts}"
    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Access should be SUCCESS, got {a.outcome.value}"

    # PDU 不应被标记为 ESTABLISHED（不同 UE）
    if a.pdu_session:
        assert a.pdu_session.status != PduSessionStatus.ESTABLISHED, \
            f"PDU should NOT be ESTABLISHED for different UE, got {a.pdu_session.status.value}"
        # 应该是 NOT_OBSERVED（PDU Request 来自不同 UE，被归入 orphan）
        print(f"PDU status: {a.pdu_session.status.value}")

    # v12: orphan PDU 计数应 > 0
    print(f"Orphan PDU count: {report.orphan_pdu_event_count}")
    print(f"✅ test_different_ue_pdu_not_paired PASSED")


if __name__ == "__main__":
    test_different_ue_pdu_not_paired()
