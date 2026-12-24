"""
tests/test_rrc_reestablishment_incomplete.py —— RRC 重建未完成测试

验证：
  - 仅 Request 为未完成（不计入重建立失败）
  - 已见 Reestablishment 未见 Complete → 未完成
  - 均不计入"重建立失败 Q"
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    RecoveryOutcome,
    SignalEvent,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_event, make_capture_metadata, make_default_config,
)


def test_only_request_is_incomplete():
    """仅 Request 无后续应为未完成（不是失败）。"""
    f1_du = "50"
    events = [
        make_event(100, 10.0, ["RRC Reestablishment Request"], f1_du=f1_du),
    ]
    capture = make_capture_metadata(
        total_frames=120, first_time=10.0, last_time=15.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.INCOMPLETE, \
        f"Expected INCOMPLETE, got {recovery.outcome}"

    # 不计入重建立失败
    failure_count = getattr(report, 'recovery_failure_count', 0)
    assert failure_count == 0, \
        f"Expected recovery_failure_count == 0, got {failure_count}"

    incomplete_count = getattr(report, 'recovery_incomplete_count', 0)
    assert incomplete_count >= 1, \
        f"Expected recovery_incomplete_count >= 1, got {incomplete_count}"


def test_request_plus_reestablishment_no_complete():
    """Request + Reestablishment（无 Complete）应为未完成。"""
    f1_du = "51"
    f1_cu = "51"
    events = [
        make_event(200, 20.0, ["RRC Reestablishment Request"],
                   f1_du=f1_du, f1_cu=f1_cu),
        make_event(201, 20.005, ["RRC Reestablishment"],
                   f1_du=f1_du, f1_cu=f1_cu),
    ]
    capture = make_capture_metadata(
        total_frames=220, first_time=20.0, last_time=25.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.INCOMPLETE, \
        f"Expected INCOMPLETE, got {recovery.outcome}"

    # 不计入重建立失败
    failure_count = getattr(report, 'recovery_failure_count', 0)
    assert failure_count == 0


def test_description_mentions_incomplete():
    """INCOMPLETE 的描述应体现"未获得明确结论"而非"无后续"。"""
    f1_du = "52"
    events = [
        make_event(300, 30.0, ["RRC Reestablishment Request"], f1_du=f1_du),
    ]
    capture = make_capture_metadata(
        total_frames=320, first_time=30.0, last_time=35.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    recovery = report.radio_recovery_events[0]
    desc = recovery.description or ""
    # 不应说"无后续"而忽略已关联的帧
    # 对于仅 Request 的情况，"未获得明确结论"是合适的
    assert "未获得明确结论" in desc or "未完成" in desc or \
           "无明确结论" in desc, \
        f"Description should mention incomplete/uncertain, got: {desc}"


if __name__ == "__main__":
    test_only_request_is_incomplete()
    test_request_plus_reestablishment_no_complete()
    test_description_mentions_incomplete()
    print("All test_rrc_reestablishment_incomplete tests passed!")
