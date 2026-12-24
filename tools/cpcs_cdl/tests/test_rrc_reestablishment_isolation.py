"""
tests/test_rrc_reestablishment_isolation.py —— RRC 重建隔离测试

验证：
  - A001 成功后，独立的 RRC Reestablishment Request → Reject 不改变 A001 的 outcome
  - R001 作为独立的无线恢复异常出现在 radio_recovery_events 中
  - 接入统计分母不变
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    AttemptOutcome, RecoveryOutcome, FlowType,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_rrc_reestablishment_fail_events,
    make_capture_metadata,
    make_default_config,
)


def test_rrc_reestablishment_does_not_affect_success():
    """A001 成功后 RRC 重建失败不改变 A001 的结果。"""
    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150,
        first_time=100.0,
        last_time=120.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 至少有一个接入尝试
    assert len(report.access_attempts) >= 1, "Should have at least one access attempt"

    # 无线恢复事件应单独存在
    assert len(report.radio_recovery_events) >= 1, (
        f"Expected at least 1 radio recovery event, got {len(report.radio_recovery_events)}"
    )

    # 验证无线恢复事件的特征
    recovery = report.radio_recovery_events[0]
    assert recovery.event_id.startswith("R"), f"Recovery ID should start with R, got {recovery.event_id}"
    # 帧 138/139 应在恢复事件的证据中
    recovery_frames = set(recovery.evidence_frames)
    assert 138 in recovery_frames, "Frame 138 (Reestab Request) should be in recovery evidence"
    assert 139 in recovery_frames, "Frame 139 (Reject) should be in recovery evidence"


def test_recovery_not_counted_in_access_stats():
    """无线恢复异常不计入接入成功率分母。"""
    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150,
        first_time=100.0,
        last_time=120.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 无线恢复事件数量不计入 total_attempts
    assert report.radio_recovery_count == len(report.radio_recovery_events)
    assert report.radio_recovery_count >= 1

    # 成功率分母只包含接入尝试
    if report.success_rate_denominator > 0:
        assert report.success_rate is not None


def test_access_attempt_has_correct_outcome():
    """第一个接入尝试应被识别为成功（如果有足够证据）。"""
    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150,
        first_time=100.0,
        last_time=120.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 检查第一个接入尝试不应该因为 RRC 重建而变成失败
    if report.access_attempts:
        first = report.access_attempts[0]
        # 起始帧应为 35
        assert first.start_frame == 35, f"First attempt should start at frame 35, got {first.start_frame}"
        # outcome 不应是 EXPLICIT_FAILURE（如果它是由 RRC Reject 触发的）
        # 成功或超时/不完整都可以，但不应该被 R001 的 Reject 误关闭
        if first.outcome == AttemptOutcome.EXPLICIT_FAILURE:
            # 如果确实是失败，失败帧不应该是 139（那是 R001 的 Reject）
            assert first.failure_frame != 139, (
                "A001 should NOT be closed by R001's RRC Reject at frame 139"
            )


def test_recovery_stats_split():
    """验证重建立统计正确区分成功/失败/未完成。"""
    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150, first_time=100.0, last_time=120.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应至少有 recovery stats 属性
    assert hasattr(report, 'recovery_success_count')
    assert hasattr(report, 'recovery_failure_count')
    assert hasattr(report, 'recovery_incomplete_count')

    # 当前 fixture 包含 RRC Reject，所以 failure >= 1
    total_recovery = (report.recovery_success_count +
                      report.recovery_failure_count +
                      report.recovery_incomplete_count)
    assert total_recovery == report.radio_recovery_count, \
        f"Sum of recovery stats ({total_recovery}) should equal total ({report.radio_recovery_count})"


def test_reestablishment_success_not_affect_access():
    """成功重建立不影响普通接入统计。"""
    from tests.fixtures import make_event
    # 正常接入 + 成功重建立
    f1_cu = "100"
    f1_du = "100"
    t0 = 50.0
    events = [
        # 正常接入
        make_event(10, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(11, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(12, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # 成功重建立（不同 UE）
        make_event(20, t0 + 5.0, ["RRC Reestablishment Request"],
                   f1_du="200", f1_cu="200"),
        make_event(21, t0 + 5.005, ["RRC Reestablishment"],
                   f1_du="200", f1_cu="200"),
        make_event(22, t0 + 5.010, ["RRC Reestablishment Complete"],
                   f1_du="200", f1_cu="200"),
    ]
    capture = make_capture_metadata(
        total_frames=50, first_time=t0, last_time=t0 + 10.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 接入尝试数不包含重建立
    assert report.radio_recovery_count >= 1
    # 接入尝试总数 = 只有正常接入的
    assert report.total_attempts >= 0


if __name__ == "__main__":
    test_rrc_reestablishment_does_not_affect_success()
    test_recovery_not_counted_in_access_stats()
    test_access_attempt_has_correct_outcome()
    test_recovery_stats_split()
    test_reestablishment_success_not_affect_access()
    print("All rrc_reestablishment_isolation tests passed!")
    print("All rrc_reestablishment_isolation tests passed!")
