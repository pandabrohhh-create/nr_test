"""
tests/test_rrc_msg4_msg5_timeout.py —— MSG4/MSG5 超时规则测试

测试三种情况：
1. MSG3 后无 MSG4 → 超时失败：未收到 RRC Setup (MSG4)
2. MSG4 后无 MSG5 → 超时失败：未收到 RRC Setup Complete (MSG5)
3. MSG4 后同 UE 新 MSG3 → 旧尝试终止为"检测到 RRC 重试"，新尝试独立
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, AnalysisConfig, FlowType, AttemptOutcome,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_msg3_no_msg4_timeout():
    """MSG3 后无 MSG4 → 超时失败。"""
    t0 = 100.0
    f1_cu, f1_du = "10", "10"
    events = [
        make_event(100, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        # 无后续 MSG4，抓包在 10s 后结束
    ]
    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=1,
        first_frame_time=t0, last_frame_time=t0 + 10.0,
        capture_duration_s=10.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts == 1
    a = report.access_attempts[0]
    assert a.flow_type == FlowType.RRC_ESTABLISHMENT
    assert a.outcome == AttemptOutcome.TIMEOUT_FAILURE
    assert "MSG4" in a.primary_reason.title or "RRC Setup" in a.primary_reason.title
    print("✅ test_msg3_no_msg4_timeout PASSED")


def test_msg4_no_msg5_timeout():
    """MSG4 后无 MSG5 → 超时失败。"""
    t0 = 100.0
    f1_cu, f1_du = "20", "20"
    events = [
        make_event(200, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(201, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        # 无 MSG5，抓包在 10s 后结束
    ]
    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=2,
        first_frame_time=t0, last_frame_time=t0 + 10.0,
        capture_duration_s=10.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts == 1
    a = report.access_attempts[0]
    assert a.flow_type in (FlowType.RRC_ESTABLISHMENT, FlowType.UNCLASSIFIED_ACCESS)
    assert a.outcome == AttemptOutcome.TIMEOUT_FAILURE
    assert "MSG5" in a.primary_reason.title or "RRC Setup Complete" in a.primary_reason.title
    print("✅ test_msg4_no_msg5_timeout PASSED")


def test_msg4_retry_detected():
    """MSG4 后同 UE 新 MSG3 → 旧尝试 RRC 重试终止，新尝试独立。

    序列: MSG3 → MSG4 → 新的同 UE MSG3
    预期：旧尝试 A001 为超时失败（检测到 RRC 重试）
         新尝试 A002 独立存在
    """
    t0 = 100.0
    f1_cu, f1_du = "30", "30"
    events = [
        # 第一次尝试
        make_event(300, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(301, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        # 同 UE 新的 MSG3（重试）
        make_event(302, t0 + 1.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(303, t0 + 1.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(304, t0 + 1.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]
    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=5,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 2, f"Expected at least 2 attempts, got {report.total_attempts}"

    # 第一次尝试应该是超时失败
    a1 = report.access_attempts[0]
    assert a1.outcome == AttemptOutcome.TIMEOUT_FAILURE, \
        f"A001 should be timeout, got {a1.outcome.value}"
    assert "重试" in a1.primary_reason.title or "MSG5" in a1.primary_reason.title, \
        f"A001 reason should mention retry or MSG5: {a1.primary_reason.title}"

    # 第二次尝试是正常流程
    a2 = report.access_attempts[1]
    assert a2.flow_type == FlowType.INITIAL_REGISTRATION, \
        f"A002 should be INITIAL_REGISTRATION, got {a2.flow_type.value}"

    print("✅ test_msg4_retry_detected PASSED")


if __name__ == "__main__":
    test_msg3_no_msg4_timeout()
    test_msg4_no_msg5_timeout()
    test_msg4_retry_detected()
