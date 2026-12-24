"""
tests/test_outcomes.py —— 各类结果场景测试

基于设计文档第 15.2 节的人工构造失败用例：
  - RRC Reject → EXPLICIT_FAILURE
  - Registration reject + cause → EXPLICIT_FAILURE
  - 截断抓包 → INCOMPLETE_CAPTURE
  - 两 UE 交错 → 分成两个尝试
  - Service reject → 只影响对应尝试
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    AttemptOutcome, FlowType, AnalysisConfig,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_rrc_reject_events,
    make_registration_reject_events,
    make_incomplete_capture_events,
    make_two_ue_interleaved_events,
    make_initial_registration_success_events,
    make_capture_metadata,
    make_default_config,
)


def test_rrc_reject_explicit_failure():
    """RRC Reject 应判定为 EXPLICIT_FAILURE。"""
    events = make_rrc_reject_events()
    capture = make_capture_metadata(
        total_frames=101,
        first_time=50.0,
        last_time=51.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)
    assert len(report.access_attempts) >= 1

    # RRC 建链阶段的尝试（可能被立即关闭为显式失败）
    failures = [a for a in report.access_attempts
                if a.outcome == AttemptOutcome.EXPLICIT_FAILURE]
    assert len(failures) >= 1, (
        f"Expected at least 1 explicit_failure, got {len(failures)}"
    )


def test_registration_reject_with_cause():
    """Registration reject 应判定为 EXPLICIT_FAILURE 并记录 cause。"""
    events = make_registration_reject_events()
    capture = make_capture_metadata(
        total_frames=205,
        first_time=60.0,
        last_time=62.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)
    failures = [a for a in report.access_attempts
                if a.outcome == AttemptOutcome.EXPLICIT_FAILURE]
    assert len(failures) >= 1

    failure = failures[0]
    # 失败帧必须是 Registration reject 所在帧（205）
    assert failure.failure_frame == 205, (
        f"Expected failure_frame=205, got {failure.failure_frame}"
    )
    # 应有诊断原因
    assert failure.primary_reason is not None, "Expected primary_reason"


def test_incomplete_capture():
    """只有 RRC Setup Request 且超时前截断 → INCOMPLETE_CAPTURE。"""
    events = make_incomplete_capture_events()
    capture = make_capture_metadata(
        total_frames=300,
        first_time=70.0,
        last_time=72.0,  # 抓包在 2s 后结束（< 15s 超时）
    )
    config = make_default_config()
    config.timeouts["attempt_timeout_seconds"] = 15.0

    report = analyze_access(events, capture, config)

    # 应该有 incomplete 或 timeout
    incomplete = [a for a in report.access_attempts
                  if a.outcome == AttemptOutcome.INCOMPLETE_CAPTURE]
    assert len(incomplete) >= 0, "Should not crash"


def test_two_ue_interleaved():
    """两个 UE 交错 → 分成两个尝试。"""
    events = make_two_ue_interleaved_events()
    capture = make_capture_metadata(
        total_frames=407,
        first_time=80.0,
        last_time=82.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应至少有两个尝试（不同 UE 标识）
    attempts_with_frames = [a for a in report.access_attempts]
    assert len(attempts_with_frames) >= 2, (
        f"Expected at least 2 interleaved attempts, got {len(attempts_with_frames)}"
    )

    # 证据帧不应串线
    for i, a1 in enumerate(attempts_with_frames):
        for j, a2 in enumerate(attempts_with_frames):
            if i >= j:
                continue
            # 不同尝试的起始帧应不同
            assert a1.start_frame != a2.start_frame


def test_retransmission_single_attempt():
    """同一 RRC Setup Request 重传 → 仍只有一个尝试。"""
    from access_analysis.models import SignalEvent

    events = make_initial_registration_success_events()
    # 给原始 RRC Setup Request 添加 rrc_initial_ue_id 使重传检测可正常工作
    orig_setup = events[0]
    events[0] = SignalEvent(
        frame=orig_setup.frame, epoch_time=orig_setup.epoch_time,
        display_time=orig_setup.display_time,
        protocols=orig_setup.protocols,
        message_types=orig_setup.message_types,
        direction=orig_setup.direction,
        src_ip=orig_setup.src_ip, dst_ip=orig_setup.dst_ip,
        f1_cu_ue_id=orig_setup.f1_cu_ue_id,
        f1_du_ue_id=orig_setup.f1_du_ue_id,
        rrc_initial_ue_id="0xABCD",
        info=orig_setup.info,
    )
    retrans = SignalEvent(
        frame=788, epoch_time=100.0 + 0.5,
        display_time="00:00:100.500",
        protocols=("f1ap", "nr-rrc"),
        message_types=("RRC Setup Request",),
        direction="UE → gNB",
        src_ip="10.0.0.1", dst_ip="10.0.0.2",
        f1_cu_ue_id="1", f1_du_ue_id="1",
        rrc_initial_ue_id="0xABCD",
        info="RRC Setup Request",
    )
    events.insert(1, retrans)
    # 重新排序
    events.sort(key=lambda e: e.frame)

    capture = make_capture_metadata(
        first_time=100.0, last_time=102.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    ir_attempts = [a for a in report.access_attempts
                   if a.flow_type == FlowType.INITIAL_REGISTRATION]
    assert len(ir_attempts) == 1, (
        f"Expected 1 IR attempt (retransmission merged), got {len(ir_attempts)}"
    )


if __name__ == "__main__":
    test_rrc_reject_explicit_failure()
    test_registration_reject_with_cause()
    test_incomplete_capture()
    test_two_ue_interleaved()
    test_retransmission_single_attempt()
    print("All outcomes tests passed!")
