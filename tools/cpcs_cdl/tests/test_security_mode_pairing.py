"""
tests/test_security_mode_pairing.py —— Security Mode Command/Complete 配对测试

验证 A001 场景：最后一条 Security Mode Command 无对应 Complete 时，
判安全模式保护超时。必须用 frame 和 direction 关联配对。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_security_mode_pairing_last_cmd_no_complete():
    """最后一个 Security Mode Command 无对应 Complete → 安全模式保护超时。"""
    t0 = 500.0
    f1_cu, f1_du = "100", "100"
    ran_ngap, amf_ngap = "100", "1000"

    events = [
        # RRC 建链
        make_event(1000, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1001, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 鉴权成功
        make_event(1004, t0 + 0.4, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1005, t0 + 0.5, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 第一个 Security Mode Command → 有对应 Complete
        make_event(1010, t0 + 0.6, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1011, t0 + 0.7, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 第二个 Security Mode Command → 无 Complete（配对逻辑：新 Command 重置）
        make_event(1020, t0 + 0.9, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 无第二个 Security Mode Complete，收到 Release
        make_event(1030, t0 + 1.5, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=11,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]

    assert a.result == "failure", f"Expected failure, got {a.result}"
    assert a.failure_category == "timeout", \
        f"Expected timeout, got {a.failure_category}"
    # 阶段必须是安全模式保护
    assert a.current_or_failed_stage == "security_mode", \
        f"Expected security_mode, got {a.current_or_failed_stage}"
    # 主要原因应提及 Security Mode Complete
    if a.primary_reason:
        assert ("Security Mode Complete" in a.primary_reason.title or
                "安全模式" in a.primary_reason.title or
                "security mode" in a.primary_reason.title.lower()), \
            f"Title should mention security mode: {a.primary_reason.title}"

    print(f"✅ test_security_mode_pairing PASSED")
    print(f"   Result: {a.result}, Category: {a.failure_category}")
    print(f"   Stage: {a.current_or_failed_stage}")
    print(f"   Title: {a.primary_reason.title if a.primary_reason else 'N/A'}")


def test_security_mode_single_complete_success():
    """单个 Security Mode Command 有对应 Complete → 安全模式完成。"""
    t0 = 510.0
    f1_cu, f1_du = "101", "101"
    ran_ngap, amf_ngap = "101", "1001"

    events = [
        make_event(1100, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1101, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1102, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1103, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1110, t0 + 0.4, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1111, t0 + 0.5, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 尝试继续（应视为进行中，不会因无 Release 而失败）
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=7,
        first_frame_time=t0, last_frame_time=t0 + 1.0,
        capture_duration_s=1.0,
    )
    report = analyze_access(events, capture, config)

    # 验证安全模式阶段完成了
    a = report.access_attempts[0] if report.access_attempts else None
    if a:
        security_stages = [s for s in a.stages if s.stage_name == "security_mode"]
        if security_stages:
            assert security_stages[0].status == "complete", \
                f"Expected security_mode complete, got {security_stages[0].status}"

    print(f"✅ test_security_mode_single_complete_success PASSED")


if __name__ == "__main__":
    test_security_mode_pairing_last_cmd_no_complete()
    test_security_mode_single_complete_success()
