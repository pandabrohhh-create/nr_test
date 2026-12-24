"""
tests/test_frame_ownership.py —— 帧归属测试

验证：
  - frame_ownership 只包含被关联器明确标记的帧
  - 不使用帧号区间覆盖 Release、Paging 或别的 UE
  - role 标记正确
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_initial_registration_success_events,
    make_rrc_reestablishment_fail_events,
    make_capture_metadata,
    make_default_config,
)


def test_frame_ownership_contains_only_correlated_frames():
    """frame_ownership 只包含被关联器明确处理的帧。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata(first_time=100.0, last_time=102.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # frame_ownership 应非空
    assert len(report.frame_ownership) > 0, "frame_ownership should not be empty"

    # 所有拥有的帧必须在 events 中出现过
    all_frames = {e.frame for e in events}
    for fn in report.frame_ownership:
        assert fn in all_frames, f"Frame {fn} in ownership but not in events"


def test_frame_ownership_has_correct_roles():
    """帧归属包含正确的 role 标记。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata(first_time=100.0, last_time=102.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    roles = {fo.role for fo in report.frame_ownership.values()}
    # 至少应有 start 和 evidence role
    assert "start" in roles, f"Expected 'start' role, got {roles}"
    assert "evidence" in roles or "success_terminal" in roles, (
        f"Expected evidence or success roles, got {roles}"
    )


def test_frame_ownership_separates_access_and_recovery():
    """帧归属正确区分接入和无线恢复事件。"""
    events = make_rrc_reestablishment_fail_events()
    capture = make_capture_metadata(
        total_frames=150,
        first_time=100.0,
        last_time=120.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 帧 138-139 应属于 radio_recovery
    for fn in [138, 139]:
        if fn in report.frame_ownership:
            fo = report.frame_ownership[fn]
            assert fo.owner_kind == "radio_recovery", (
                f"Frame {fn} should be radio_recovery, got {fo.owner_kind}"
            )

    # 帧 35-48 应属于 access
    for fn in [35, 37, 38, 45, 48]:
        if fn in report.frame_ownership:
            fo = report.frame_ownership[fn]
            assert fo.owner_kind == "access", (
                f"Frame {fn} should be access, got {fo.owner_kind}"
            )


def test_no_frame_range_pollution():
    """帧归属不按帧号范围覆盖无关帧。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata(first_time=100.0, last_time=102.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 如果某个帧不在 events 中，不应出现在 ownership 中
    event_frames = {e.frame for e in events}
    for fn in report.frame_ownership:
        assert fn in event_frames, f"Frame {fn} in ownership but not in events"

    # 帧号范围外的帧不应被包含
    min_frame = min(event_frames)
    max_frame = max(event_frames)
    for fn in report.frame_ownership:
        assert min_frame <= fn <= max_frame


if __name__ == "__main__":
    test_frame_ownership_contains_only_correlated_frames()
    test_frame_ownership_has_correct_roles()
    test_frame_ownership_separates_access_and_recovery()
    test_no_frame_range_pollution()
    print("All frame_ownership tests passed!")
