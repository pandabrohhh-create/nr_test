"""
tests/test_orphan_pdu_not_attached_by_time.py —— Section 7.4

验证：成功 attempt 观察窗口内出现邻近 UE PDU 时归入 orphan，不污染 attempt。
纯时间邻近不得生成 PDU 证据。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_orphan_pdu_by_time_only():
    """邻近 UE 的 PDU 事件仅凭时间邻近归属 → 应归入 orphan。

    A001 使用强 UE key (f1_cu=50, ran=50)，
    另一个 UE (f1_cu=99, ran=99) 的 PDU 出现在 A001 观察窗口内，
    但没有强 UE key 匹配 → orphan，不污染 A001。
    """
    t0 = 100.0
    f1_cu, f1_du = "50", "50"
    ran_ngap = "50"
    amf_ngap = "500"

    events = [
        # A001：UE1 接入成功
        make_event(600, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(601, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(602, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(603, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(604, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(605, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(606, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(607, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # 另一个 UE 的 PDU 出现在观察窗口内（f1_cu=99, ran=99）
        # 时间上在 A001 之后 2 秒（在 pdu_observation_window=10s 内），
        # 但 UE key 完全不同 → 应归入 orphan
        make_event(608, t0 + 2.0, ["PDU session establishment request"],
                   f1_cu="99", f1_du="99", ran_ngap="99", amf_ngap="990",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment request"),
        make_event(609, t0 + 2.2, ["PDU session establishment accept"],
                   f1_cu="99", f1_du="99", ran_ngap="99", amf_ngap="990",
                   protocols=("ngap", "nas-5gs"),
                   info="PDU session establishment accept"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 12.0,
        capture_duration_s=12.0,
    )
    report = analyze_access(events, capture, config)

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.SUCCESS

    # 邻近 UE 的 PDU 不应被归属到 A001
    if a.pdu_session:
        assert a.pdu_session.status != PduSessionStatus.ESTABLISHED, \
            f"Orphan PDU should not be ESTABLISHED for A001, got {a.pdu_session.status.value}"
        # 应该为 NOT_OBSERVED
        assert a.pdu_session.status == PduSessionStatus.NOT_OBSERVED, \
            f"Should be NOT_OBSERVED when only orphan PDU exists, got {a.pdu_session.status.value}"

    # v12: orphan PDU 计数 > 0
    assert report.orphan_pdu_event_count >= 1, \
        f"Expected >= 1 orphan PDU events, got {report.orphan_pdu_event_count}"

    print(f"✅ test_orphan_pdu_by_time_only PASSED: "
          f"PDU={a.pdu_session.status.value if a.pdu_session else 'None'}, "
          f"orphan_count={report.orphan_pdu_event_count}")


def test_orphan_pdu_with_sctp_only():
    """仅 SCTP association/stream 匹配（无强 UE key）的 PDU → orphan。

    SCTP 只能作为辅助证据，不能独立产生 PDU 建立证据。
    """
    t0 = 100.0
    f1_cu, f1_du = "55", "55"
    ran_ngap = "55"
    amf_ngap = "550"

    events = [
        make_event(700, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(701, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(702, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(703, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(704, t0 + 0.5, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        make_event(705, t0 + 0.6, ["RRC Reconfiguration"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(706, t0 + 0.7, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(707, t0 + 0.8, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap, protocols=("ngap",)),
        # PDU 事件：共享 SCTP association（assoc=1, stream=1）但没有强 UE key
        # F1/NGAP UE ID 全为 None → 仅 SCTP 匹配 → orphan
        make_event(708, t0 + 1.5, ["PDU session establishment request"],
                   sctp_assoc_index=1, sctp_data_stream_id=1,
                   protocols=("ngap", "nas-5gs"),
                   f1_cu=None, f1_du=None, ran_ngap=None, amf_ngap=None,
                   info="PDU session establishment request"),
        make_event(709, t0 + 1.7, ["PDU session establishment accept"],
                   sctp_assoc_index=1, sctp_data_stream_id=1,
                   protocols=("ngap", "nas-5gs"),
                   f1_cu=None, f1_du=None, ran_ngap=None, amf_ngap=None,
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

    # 仅 SCTP 匹配 → 不应判定为 ESTABLISHED
    if a.pdu_session:
        assert a.pdu_session.status != PduSessionStatus.ESTABLISHED, \
            f"SCTP-only match should not be ESTABLISHED, got {a.pdu_session.status.value}"

    print(f"✅ test_orphan_pdu_with_sctp_only PASSED: PDU={a.pdu_session.status.value if a.pdu_session else 'None'}")


if __name__ == "__main__":
    test_orphan_pdu_by_time_only()
    test_orphan_pdu_with_sctp_only()
