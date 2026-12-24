"""
tests/test_release_precedence_identity_timeout.py —— Identity Request 后 Release 必须判身份识别超时

验证 A731 场景：Identity Request 后 Release → 失败/超时/身份识别。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_identity_request_release_timeout():
    """Identity Request 后收到 Release（无 Identity Response）→ 身份识别超时。"""
    t0 = 300.0
    f1_cu, f1_du = "80", "80"
    ran_ngap, amf_ngap = "80", "800"

    events = [
        make_event(700, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(701, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(702, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(703, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(720, t0 + 0.5, ["Identity request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 无 Identity Response，直接 Release
        make_event(731, t0 + 1.0, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=6,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]

    assert a.result == "failure", f"Expected failure, got {a.result}"
    assert a.failure_category == "timeout", \
        f"Expected timeout, got {a.failure_category}"
    # 阶段必须是身份识别
    assert a.current_or_failed_stage == "identity_identification", \
        f"Expected identity_identification, got {a.current_or_failed_stage}"
    # 主要原因不能是上下文释放
    if a.primary_reason:
        assert "上下文提前释放" not in a.primary_reason.title, \
            f"Title should NOT say context release: {a.primary_reason.title}"
        assert "Identity" in a.primary_reason.title or \
               "身份" in a.primary_reason.title, \
            f"Title should mention identity: {a.primary_reason.title}"

    print(f"✅ test_release_precedence_identity_timeout PASSED")
    print(f"   Result: {a.result}, Category: {a.failure_category}")
    print(f"   Stage: {a.current_or_failed_stage}")
    print(f"   Title: {a.primary_reason.title if a.primary_reason else 'N/A'}")


if __name__ == "__main__":
    test_identity_request_release_timeout()
