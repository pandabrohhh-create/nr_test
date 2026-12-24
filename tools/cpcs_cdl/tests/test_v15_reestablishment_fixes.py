"""
tests/test_v15_reestablishment_fixes.py —— V15 重建立修复测试

验证：
  - 同时有 Reestablishment 和 Complete 的事件以 Complete 为准
  - 中间 F1AP 事件（UEContextModification*）不改变结果
  - 同 UE 新 Request 隔离（旧 tracker 边界封闭）
  - 成功尾部边界（Reconfiguration 跟随 Complete）
  - 重传 vs 新事务区分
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
)


def test_complete_priority_over_reestablishment():
    """同一事件同时包含普通 Reestablishment 和 Complete 时，
    应以 Complete 为准（SUCCESS），不能停留在 REESTABLISHMENT_RECEIVED。

    模拟：帧 140759 DLRRCMessageTransfer, RRC Reestablishment 被正确识别为
    普通 Reestablishment，帧 140762 ULRRCMessageTransfer, RRC Reestablishment Complete
    被正确识别为 Complete。关键是确保 Complete 能推进状态到 SUCCESS。
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # 关键：Complete 事件
        make_event(140762, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    capture = make_capture_metadata(
        total_frames=140770,
        first_time=200.0,
        last_time=205.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1, \
        f"Expected at least 1 recovery event, got {len(report.radio_recovery_events)}"

    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS, \
        f"Expected SUCCESS, got {recovery.outcome}"

    # success_terminal_frame 应为 Complete 帧
    assert recovery.success_terminal_frame == 140762, \
        f"Expected success_terminal_frame=140762, got {recovery.success_terminal_frame}"


def test_f1ap_intermediate_events_not_affect_result():
    """F1AP UEContextModification 事件不应改变成功结论。

    Request → Reestablishment → UEContextModificationRequired
    → UEContextModificationConfirm → Complete
    结果应为 SUCCESS，F1AP 事件只出现在证据中。
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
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
    ]

    capture = make_capture_metadata(
        total_frames=140770,
        first_time=200.0,
        last_time=205.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS, \
        f"Expected SUCCESS even with F1AP events, got {recovery.outcome}"

    # F1AP 事件的帧应在证据中
    evidence = set(recovery.evidence_frames)
    assert 140760 in evidence, "UEContextModificationRequired should be in evidence"
    assert 140761 in evidence, "UEContextModificationConfirm should be in evidence"


def test_same_ue_new_request_isolation():
    """同 UE 新 Request 应隔离旧 tracker。

    第一条 Request（无 Complete）→ 旧 tracker 边界封闭
    第二条 Request（有 Complete）→ 新 tracker 独立成功
    旧 tracker 不得包含新链路的 evidence。
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
        # 第一条重建立链：无 Complete
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # 第二条重建立链：有 Complete（同 UE）
        make_event(140960, t0 + 10.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140961, t0 + 10.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140962, t0 + 10.010, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    capture = make_capture_metadata(
        total_frames=141000,
        first_time=200.0,
        last_time=220.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应有至少两个 recovery events
    assert len(report.radio_recovery_events) >= 2, \
        f"Expected at least 2 recovery events, got {len(report.radio_recovery_events)}"

    # 第一个 tracker 应为未完成
    first = report.radio_recovery_events[0]
    assert first.start_frame == 140758, \
        f"First tracker should start at 140758, got {first.start_frame}"
    assert first.outcome == RecoveryOutcome.INCOMPLETE, \
        f"First tracker should be INCOMPLETE, got {first.outcome}"

    # 第二个 tracker 应为成功
    second = report.radio_recovery_events[1]
    assert second.start_frame == 140960, \
        f"Second tracker should start at 140960, got {second.start_frame}"
    assert second.outcome == RecoveryOutcome.SUCCESS, \
        f"Second tracker should be SUCCESS, got {second.outcome}"

    # 旧 tracker 不应包含新链路事件
    first_evidence = set(first.evidence_frames)
    assert 140960 not in first_evidence, \
        "Old tracker should NOT contain new Request frame"
    assert 140962 not in first_evidence, \
        "Old tracker should NOT contain new Complete frame"

    # 新 tracker 结束帧不应超过新链路范围
    second_evidence = set(second.evidence_frames)
    assert 140758 not in second_evidence, \
        "New tracker should NOT contain old Request frame"


def test_success_tail_boundary():
    """Complete 后的 Reconfiguration/Reconfiguration Complete 应被收集为尾部证据。

    success_terminal_frame 应为 Complete 帧，end_frame 可延伸到尾部 Complete。
    再出现新 Request 后，后续事件不能回写旧 tracker。
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
        # 成功重建立 + 尾部 Reconfiguration
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140762, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140763, t0 + 0.025, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140764, t0 + 0.030, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # 新的重建立 Request（同 UE）—— 旧 tracker 边界封闭
        make_event(140960, t0 + 10.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140961, t0 + 10.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140962, t0 + 10.010, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    capture = make_capture_metadata(
        total_frames=141000,
        first_time=200.0,
        last_time=220.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 2

    # 第一个 tracker：成功
    first = report.radio_recovery_events[0]
    assert first.outcome == RecoveryOutcome.SUCCESS
    assert first.success_terminal_frame == 140762, \
        f"success_terminal_frame should be 140762, got {first.success_terminal_frame}"
    # end_frame 应延伸到尾部 Reconfiguration Complete
    assert first.end_frame >= 140764, \
        f"end_frame should extend to at least 140764, got {first.end_frame}"
    # 尾部 Reconfiguration 帧应在证据中
    evidence = set(first.evidence_frames)
    assert 140763 in evidence, "Reconfiguration should be in evidence"
    assert 140764 in evidence, "Reconfiguration Complete should be in evidence"
    # 新 Request 不应在旧 tracker 中
    assert 140960 not in evidence, "New Request should NOT be in old tracker"


def test_retransmission_same_tracker():
    """重传的 Request（同 UE + 同 signature + 窗口内 + 未收到响应）
    应归入同一 tracker 而非创建新 tracker。
    """
    f1_du = "100"
    f1_cu = "100"
    t0 = 300.0

    events = [
        # 第一次 Request
        make_event(100, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_du=f1_du, f1_cu=f1_cu),
        # 重传（0.5s 后，同 UE，窗口内）
        make_event(101, t0 + 0.5, ["RRC Reestablishment Request"],
                   f1_du=f1_du, f1_cu=f1_cu),
        # Reestablishment
        make_event(102, t0 + 1.0, ["RRC Reestablishment"],
                   f1_du=f1_du, f1_cu=f1_cu),
        # Complete
        make_event(103, t0 + 1.5, ["RRC Reestablishment Complete"],
                   f1_du=f1_du, f1_cu=f1_cu),
    ]

    capture = make_capture_metadata(
        total_frames=200, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应只有 1 个 recovery event（重传被合并）
    assert len(report.radio_recovery_events) == 1, \
        f"Expected 1 recovery event (retransmission merged), got {len(report.radio_recovery_events)}"

    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS
    # 重传帧应在 evidence 中
    assert 101 in set(recovery.evidence_frames), \
        "Retransmission frame should be in evidence"


def test_existing_success_test_still_passes():
    """验证现有的 test_rrc_reestablishment_success 逻辑仍然有效。

    Request → Reestablishment → Complete 序列仍应产生 SUCCESS。
    """
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140762, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    capture = make_capture_metadata(
        total_frames=140770, first_time=200.0, last_time=205.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS
    assert recovery.event_id.startswith("R")


def test_existing_incomplete_test_still_passes():
    """验证现有的 test_rrc_reestablishment_incomplete 逻辑仍然有效。

    仅有 Request 无后续 → 仍为未完成。
    """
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
    assert recovery.outcome == RecoveryOutcome.INCOMPLETE


def test_success_description_mentions_frames():
    """SUCCESS 描述应包含成功终点帧信息。"""
    f1_cu = "10"
    f1_du = "10"
    t0 = 200.0

    events = [
        make_event(140758, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140759, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(140762, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    capture = make_capture_metadata(
        total_frames=140770, first_time=200.0, last_time=205.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    recovery = report.radio_recovery_events[0]
    desc = recovery.description or ""
    assert "140762" in desc, \
        f"Description should mention Complete frame 140762, got: {desc}"
    assert "成功" in desc, \
        f"Description should mention success, got: {desc}"


if __name__ == "__main__":
    test_complete_priority_over_reestablishment()
    test_f1ap_intermediate_events_not_affect_result()
    test_same_ue_new_request_isolation()
    test_success_tail_boundary()
    test_retransmission_same_tracker()
    test_existing_success_test_still_passes()
    test_existing_incomplete_test_still_passes()
    test_success_description_mentions_frames()
    print("All test_v15_reestablishment_fixes tests passed!")
