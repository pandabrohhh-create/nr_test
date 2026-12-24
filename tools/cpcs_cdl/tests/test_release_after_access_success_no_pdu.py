"""
tests/test_release_after_access_success_no_pdu.py —— 成功后 Release 不影响成功判定

验证 A484 场景：InitialContextSetupResponse 后无 PDU 再 Release → 接入成功。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, AttemptOutcome, PduSessionStatus,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_release_after_success_pdu_not_established():
    """接入成功后 Release → 仍为成功，PDU 未建立。"""
    t0 = 400.0
    f1_cu, f1_du = "90", "90"
    ran_ngap, amf_ngap = "90", "900"

    events = [
        # RRC 建链
        make_event(800, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(801, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(802, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(803, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 鉴权
        make_event(804, t0 + 0.4, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(805, t0 + 0.5, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 安全模式
        make_event(806, t0 + 0.6, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(807, t0 + 0.7, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 上下文建立
        make_event(808, t0 + 0.8, ["InitialContextSetupRequest", "Registration accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(809, t0 + 0.9, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(810, t0 + 1.0, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(811, t0 + 1.1, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        # 注册确认
        make_event(812, t0 + 1.2, ["Registration complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 2 秒后 Release（无 PDU）
        make_event(950, t0 + 3.5, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=14,
        first_frame_time=t0, last_frame_time=t0 + 4.0,
        capture_duration_s=4.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]

    # 必须是成功
    assert a.result == "success", f"Expected success, got {a.result}"
    assert a.outcome == AttemptOutcome.SUCCESS, \
        f"Expected SUCCESS, got {a.outcome}"

    # PDU 状态必须未建立
    if a.pdu_session:
        assert a.pdu_session.status == PduSessionStatus.NOT_OBSERVED, \
            f"Expected PDU NOT_OBSERVED, got {a.pdu_session.status}"
    else:
        # pdu_session is None means not observed (built later)
        pass

    # 成功终点必须在 InitialContextSetupResponse 帧
    assert a.success_terminal_frame is not None, \
        "Should have success_terminal_frame"
    assert a.success_terminal_frame <= 811, \
        f"Success terminal should be at or before frame 811, got {a.success_terminal_frame}"

    print(f"✅ test_release_after_access_success_no_pdu PASSED")
    print(f"   Result: {a.result}, Category: {a.failure_category}")
    print(f"   Stage: {a.current_or_failed_stage}")
    print(f"   Success terminal: {a.success_terminal_frame}")


if __name__ == "__main__":
    test_release_after_success_pdu_not_established()
