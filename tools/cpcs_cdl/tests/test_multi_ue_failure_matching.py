"""
tests/test_multi_ue_failure_matching.py —— 多 UE 失败精确匹配测试

验证非 RRC 类失败（Registration reject 等）不按纯时间窗口关闭另一 UE。
两个 UE 交错的场景中，A001 的 Registration reject 不能关闭 A002。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_multi_ue_registration_reject_only_closes_same_ue():
    """两个 UE 交错，A002 在 Registration 阶段时 A001 收到 Reject。
    Reject 必须精确匹配到 A001（同 UE），不能关闭 A002。
    """
    t0 = 100.0
    ue1_cu, ue1_du = "100", "100"
    ue1_ran, ue1_amf = "100", "1000"
    ue2_cu, ue2_du = "200", "200"
    ue2_ran, ue2_amf = "200", "2000"

    events = [
        # UE1 RRC 建链
        make_event(1000, t0 + 0.0, ["RRC Setup Request"], f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(1001, t0 + 0.1, ["RRC Setup"], f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(1002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(1003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ue1_ran, amf_ngap=ue1_amf,
                   protocols=("ngap", "nas-5gs")),

        # UE2 RRC 建链（交错）
        make_event(1004, t0 + 0.35, ["RRC Setup Request"], f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(1005, t0 + 0.4, ["RRC Setup"], f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(1006, t0 + 0.5, ["RRC Setup Complete", "Registration request"],
                   f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(1007, t0 + 0.6, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ue2_ran, amf_ngap=ue2_amf,
                   protocols=("ngap", "nas-5gs")),

        # UE1 收到 Registration reject（精确匹配到 UE1）
        make_event(1008, t0 + 0.7, ["Registration reject"],
                   ran_ngap=ue1_ran, amf_ngap=ue1_amf,
                   protocols=("ngap", "nas-5gs"),
                   nas_5gmm_cause=7),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=9,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    # 至少有两个尝试
    assert report.total_attempts >= 2, \
        f"Expected at least 2 attempts, got {report.total_attempts}"

    # UE1 应该被 Registration reject 关闭
    ue1_attempt = report.access_attempts[0]
    assert ue1_attempt.outcome == AttemptOutcome.EXPLICIT_FAILURE, \
        f"UE1 should be EXPLICIT_FAILURE, got {ue1_attempt.outcome.value}"
    assert "注册拒绝" in ue1_attempt.primary_reason.title, \
        f"UE1 title should be '注册拒绝': {ue1_attempt.primary_reason.title}"

    # UE2 不应该被 UE1 的 Reject 关闭
    ue2_attempt = report.access_attempts[1]
    assert ue2_attempt.outcome != AttemptOutcome.EXPLICIT_FAILURE, \
        f"UE2 should NOT be closed by UE1's reject, got {ue2_attempt.outcome.value}"
    assert "注册拒绝" not in (ue2_attempt.primary_reason.title if ue2_attempt.primary_reason else ""), \
        f"UE2 should not show '注册拒绝'"

    print(f"✅ test_multi_ue_registration_reject_only_closes_same_ue PASSED")
    print(f"   UE1 (A001): {ue1_attempt.outcome.value} / {ue1_attempt.primary_reason.title}")
    print(f"   UE2 (A002): {ue2_attempt.outcome.value} / {ue2_attempt.primary_reason.title if ue2_attempt.primary_reason else 'N/A'}")


if __name__ == "__main__":
    test_multi_ue_registration_reject_only_closes_same_ue()
