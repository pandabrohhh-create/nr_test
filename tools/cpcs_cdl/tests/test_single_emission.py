"""
tests/test_single_emission.py —— 单次输出唯一性测试

验证：
  - 任意关闭路径后报告中的 ID 唯一
  - 无重复 AccessAttempt 对象引用
  - 无重复 RadioRecoveryEvent 对象引用
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import AttemptOutcome
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_initial_registration_success_events,
    make_service_request_success_events,
    make_two_ue_interleaved_events,
    make_capture_metadata,
    make_default_config,
)


def test_unique_access_ids_single_flow():
    """单个流程：接入 ID 唯一。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata(first_time=100.0, last_time=102.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    access_ids = [a.attempt_id for a in report.access_attempts]
    assert len(access_ids) == len(set(access_ids)), (
        f"Duplicate access IDs found: {access_ids}"
    )


def test_unique_access_ids_multi_flow():
    """多流程：所有接入 ID 唯一。"""
    # 合并两个流程的 events
    ir_events = make_initial_registration_success_events()
    sr_events = make_service_request_success_events()
    all_events = ir_events + sr_events
    all_events.sort(key=lambda e: e.frame)

    capture = make_capture_metadata(
        total_frames=900,
        first_time=80.0,
        last_time=102.0,
    )
    config = make_default_config()

    report = analyze_access(all_events, capture, config)

    access_ids = [a.attempt_id for a in report.access_attempts]
    assert len(access_ids) == len(set(access_ids)), (
        f"Duplicate access IDs found across flows: {access_ids}"
    )


def test_unique_object_references():
    """所有 AccessAttempt 对象引用唯一（无同一对象多次出现）。"""
    events = make_two_ue_interleaved_events()
    capture = make_capture_metadata(first_time=80.0, last_time=82.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    obj_ids = [id(a) for a in report.access_attempts]
    assert len(obj_ids) == len(set(obj_ids)), "Duplicate AccessAttempt object references!"


def test_no_id_overlap_between_access_and_recovery():
    """接入 ID 与无线恢复 ID 不重叠。"""
    from tests.fixtures import make_rrc_reestablishment_fail_events

    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150,
        first_time=100.0,
        last_time=120.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    access_ids = {a.attempt_id for a in report.access_attempts}
    recovery_ids = {r.event_id for r in report.radio_recovery_events}

    overlap = access_ids & recovery_ids
    assert len(overlap) == 0, f"ID overlap between access and recovery: {overlap}"


if __name__ == "__main__":
    test_unique_access_ids_single_flow()
    test_unique_access_ids_multi_flow()
    test_unique_object_references()
    test_no_id_overlap_between_access_and_recovery()
    print("All single_emission tests passed!")
