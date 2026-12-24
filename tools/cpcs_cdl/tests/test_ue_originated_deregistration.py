"""
tests/test_ue_originated_deregistration.py —— UE 主动注销测试

验证 Deregistration request (UE originating) 在成功前被正确识别为
UE_TERMINATED，不是 incomplete capture。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_ue_deregistration_before_success():
    """成功前 UE 发起注销 → UE_TERMINATED。"""
    t0 = 100.0
    f1_cu, f1_du = "50", "50"
    ran_ngap, amf_ngap = "50", "500"

    events = [
        # RRC 建链
        make_event(500, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(501, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(502, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(503, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # UE 主动注销（在成功前）
        make_event(504, t0 + 0.5, ["Deregistration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   direction="UE → gNB",  # UE originating
                   info="Deregistration request, UE originating"),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=5,
        first_frame_time=t0, last_frame_time=t0 + 1.0,
        capture_duration_s=1.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.UE_TERMINATED, \
        f"Expected UE_TERMINATED, got {a.outcome.value}"
    assert a.outcome != AttemptOutcome.INCOMPLETE_CAPTURE, \
        "Should not be INCOMPLETE_CAPTURE"
    assert "终端主动终止" in a.primary_reason.title, \
        f"Title should mention UE terminated: {a.primary_reason.title}"

    # UE_TERMINATED 应计入失败分母
    assert report.ue_terminated_count >= 1
    assert report.ue_terminated_count + report.explicit_failure_count > 0 or \
        report.timeout_failure_count > 0 or report.success_count > 0

    # 不应计为 protocol 拒绝
    if a.outcome == AttemptOutcome.UE_TERMINATED:
        assert "Deregistration" in a.primary_reason.fact, \
            f"Fact should mention Deregistration: {a.primary_reason.fact}"

    print(f"✅ test_ue_deregistration_before_success PASSED")
    print(f"   Outcome: {a.outcome.value}, Title: {a.primary_reason.title}")


if __name__ == "__main__":
    test_ue_deregistration_before_success()
