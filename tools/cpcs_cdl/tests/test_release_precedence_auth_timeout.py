"""
tests/test_release_precedence_auth_timeout.py —— Auth Request 后 Release 必须判鉴权超时

验证 A483 场景：Authentication Request 后 Release → 失败/超时/鉴权。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_auth_request_release_timeout():
    """Authentication Request 后收到 Release → 鉴权超时，不是上下文释放。"""
    t0 = 200.0
    f1_cu, f1_du = "70", "70"
    ran_ngap, amf_ngap = "70", "700"

    events = [
        make_event(400, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(401, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(402, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(403, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(410, t0 + 0.5, ["Identity request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(411, t0 + 0.6, ["Identity response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(420, t0 + 0.7, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 无 Authentication Response，直接 Release
        make_event(483, t0 + 1.5, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=8,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]

    assert a.result == "failure", f"Expected failure, got {a.result}"
    assert a.failure_category == "timeout", \
        f"Expected timeout, got {a.failure_category}"
    # 阶段必须是鉴权
    assert a.current_or_failed_stage == "authentication", \
        f"Expected authentication, got {a.current_or_failed_stage}"
    # 主要原因不能是上下文释放
    if a.primary_reason:
        assert "上下文提前释放" not in a.primary_reason.title, \
            f"Title should NOT say context release: {a.primary_reason.title}"
        assert "Authentication" in a.primary_reason.title or \
               "鉴权" in a.primary_reason.title or \
               "auth" in a.primary_reason.title.lower(), \
            f"Title should mention authentication: {a.primary_reason.title}"

    print(f"✅ test_release_precedence_auth_timeout PASSED")
    print(f"   Result: {a.result}, Category: {a.failure_category}")
    print(f"   Stage: {a.current_or_failed_stage}")
    print(f"   Title: {a.primary_reason.title if a.primary_reason else 'N/A'}")


if __name__ == "__main__":
    test_auth_request_release_timeout()
