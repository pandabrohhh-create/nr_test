"""
tests/test_rrc_reestablishment_success.py —— RRC 重建成功测试

验证：
  - 完整的 RRC 重建立成功序列产生 RecoveryOutcome.SUCCESS
  - 证据包含 Request、Reestablishment、Complete
  - 成功重建立不进入失败数
  - 不影响接入统计
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    RecoveryOutcome, AttemptOutcome,
    SignalEvent,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_event, make_capture_metadata, make_default_config,
    make_initial_registration_success_events,
)


def make_full_reestablishment_success_events() -> list[SignalEvent]:
    """生成完整 RRC 重建成功序列（用户提供序列）：
    RRC Reestablishment Request → RRC Reestablishment
    → UEContextModificationRequired → UEContextModificationConfirm
    → RRC Reestablishment Complete → RRC Reconfiguration
    → RRC Reconfiguration Complete
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    return [
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140760, t0 + 0.010, ["UEContextModificationRequired"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140761, t0 + 0.015, ["UEContextModificationConfirm"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140762, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140763, t0 + 0.025, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140764, t0 + 0.030, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]


def test_reestablishment_success():
    """完整重建立序列应产生 SUCCESS 结果。"""
    events = make_full_reestablishment_success_events()
    capture = make_capture_metadata(
        total_frames=140770,
        first_time=200.0,
        last_time=205.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应有至少一个无线恢复事件
    assert len(report.radio_recovery_events) >= 1, \
        f"Expected at least 1 recovery event, got {len(report.radio_recovery_events)}"

    recovery = report.radio_recovery_events[0]
    assert recovery.event_id.startswith("R"), \
        f"Recovery ID should start with R, got {recovery.event_id}"

    # 应该是成功
    assert recovery.outcome == RecoveryOutcome.SUCCESS, \
        f"Expected SUCCESS, got {recovery.outcome}"

    # 证据应包含关键帧
    evidence = set(recovery.evidence_frames)
    assert 140758 in evidence, "Frame 140758 (Request) should be in evidence"
    assert 140759 in evidence, "Frame 140759 (Reestablishment) should be in evidence"
    assert 140762 in evidence, "Frame 140762 (Complete) should be in evidence"


def test_reestablishment_success_not_counted_as_failure():
    """成功重建立不应计入接入失败统计。"""
    events = make_full_reestablishment_success_events()
    capture = make_capture_metadata(
        total_frames=140770,
        first_time=200.0,
        last_time=205.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # recovery_success_count 应 >= 1
    success_count = getattr(report, 'recovery_success_count', 0)
    assert success_count >= 1, \
        f"Expected recovery_success_count >= 1, got {success_count}"

    # recovery_failure_count 应为 0
    failure_count = getattr(report, 'recovery_failure_count', 0)
    assert failure_count == 0, \
        f"Expected recovery_failure_count == 0, got {failure_count}"

    # 不应影响接入总数
    # 重建事件独立于接入尝试
    assert report.radio_recovery_count == len(report.radio_recovery_events)


def test_reestablishment_success_with_normal_access():
    """成功重建立与正常接入尝试共存时，互不影响。"""
    # 正常接入事件 + 重建立事件
    access_events = make_initial_registration_success_events()
    recovery_events = make_full_reestablishment_success_events()

    # 合并并按帧号排序
    all_events = access_events + recovery_events
    all_events.sort(key=lambda e: e.frame)

    capture = make_capture_metadata(
        total_frames=150000,
        first_time=100.0,
        last_time=205.0,
    )
    config = make_default_config()

    report = analyze_access(all_events, capture, config)

    # 接入尝试应正常
    assert len(report.access_attempts) >= 1
    # 重建立事件应独立
    assert len(report.radio_recovery_events) >= 1

    # 验证重建立成功
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS

    # 接入总数不受重建立影响
    success_count = getattr(report, 'recovery_success_count', 0)
    assert success_count >= 1


if __name__ == "__main__":
    test_reestablishment_success()
    test_reestablishment_success_not_counted_as_failure()
    test_reestablishment_success_with_normal_access()
    print("All test_rrc_reestablishment_success tests passed!")
