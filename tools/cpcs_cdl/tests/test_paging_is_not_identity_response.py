"""
tests/test_paging_is_not_identity_response.py —— v7

验证：Identity Request 后仅 Paging 不得显示成功或未分类；
达到阶段超时后必须为身份识别超时。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_paging_is_not_identity_response():
    """Identity Request 后仅出现 Paging，必须判为超时，不能是未分类。"""
    t0 = 400.0
    f1_cu, f1_du = "50", "50"
    ran_ngap, amf_ngap = "50", "500"

    events = [
        # RRC 建链 + 注册请求
        make_event(50, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(51, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(52, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(53, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # Identity Request（开始身份识别阶段）
        make_event(54, t0 + 0.4, ["Identity request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # Paging（不是 Identity Response！）
        make_event(55, t0 + 6.0, ["Paging"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]

    config = make_default_config()
    config.timeouts["identity_response_timeout_seconds"] = 3.0

    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=6,
        first_frame_time=t0, last_frame_time=t0 + 10.0,
        capture_duration_s=10.0,
    )
    report = analyze_access(events, capture, config)

    assert len(report.access_attempts) >= 1, \
        f"Expected at least 1 attempt, got {len(report.access_attempts)}"

    attempt = report.access_attempts[0]

    # 不能是成功
    assert attempt.result != "success", \
        f"Paging is not success evidence! Got {attempt.result}"
    # 不能是未分类（超时已达到）
    assert attempt.result != "unclassified", \
        f"Should not be unclassified when timeout expired. Got {attempt.result}"
    # 必须是失败
    assert attempt.result == "failure", \
        f"Expected failure, got {attempt.result}"
    # 必须是超时类别
    assert attempt.failure_category == "timeout", \
        f"Expected timeout category, got {attempt.failure_category}"
    # 阶段应为身份识别
    assert "identity" in attempt.current_or_failed_stage.lower(), \
        f"Failed stage should be identity-related, got {attempt.current_or_failed_stage}"

    print(f"✅ test_paging_is_not_identity_response PASSED")
    print(f"   Attempt: result={attempt.result} category={attempt.failure_category}")
    print(f"   Failed stage: {attempt.current_or_failed_stage}")
    print(f"   Paging after Identity Request → timeout (not success/unclassified)")


if __name__ == "__main__":
    test_paging_is_not_identity_response()
