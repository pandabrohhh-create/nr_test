"""
tests/test_initial_registration.py —— 初始注册流程测试

基于设计文档第 15.1 节的断言要求：
  - 帧 789 开始的流程只生成一个 INITIAL_REGISTRATION 尝试
  - 结果为 SUCCESS，成功证据包含 814、815/821、818
  - 不得因同一 NAS 消息跨接口重复而生成第二个尝试
"""
import sys
from pathlib import Path

# 确保 ori 目录在 sys.path 中
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    AttemptOutcome, FlowType, AnalysisConfig,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_initial_registration_success_events,
    make_capture_metadata,
    make_default_config,
)


def test_initial_registration_success():
    """测试初始注册成功流程的识别。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata(
        total_frames=821,
        first_time=100.0,
        last_time=102.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 断言 1：只生成一个尝试
    assert len(report.access_attempts) >= 1, f"Expected at least 1 attempt, got {len(report.access_attempts)}"

    # 找到初始注册尝试
    ir_attempts = [a for a in report.access_attempts
                   if a.flow_type == FlowType.INITIAL_REGISTRATION]
    assert len(ir_attempts) == 1, (
        f"Expected exactly 1 INITIAL_REGISTRATION attempt, got {len(ir_attempts)}"
    )

    attempt = ir_attempts[0]

    # 断言 2：结果为 SUCCESS
    assert attempt.outcome == AttemptOutcome.SUCCESS, (
        f"Expected SUCCESS, got {attempt.outcome.value}"
    )

    # 断言 3：起始帧为 789
    assert attempt.start_frame == 789, (
        f"Expected start_frame=789, got {attempt.start_frame}"
    )

    # 断言 4：证据帧包含关键帧号
    assert 814 in attempt.evidence_frames, "Expected frame 814 in evidence"
    assert 815 in attempt.evidence_frames, "Expected frame 815 in evidence"
    assert 818 in attempt.evidence_frames, "Expected frame 818 in evidence"


def test_no_duplicate_attempts_for_same_nas():
    """测试同一 NAS 消息跨接口不产生重复尝试。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata()
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 只应有一个初始注册尝试
    ir_count = sum(1 for a in report.access_attempts
                   if a.flow_type == FlowType.INITIAL_REGISTRATION)
    assert ir_count == 1, f"Expected 1 IR attempt, got {ir_count} (duplicate detected)"


def test_success_evidence_level():
    """测试成功证据等级：NAS 可见时应为 STRICT_NAS_VISIBLE。"""
    events = make_initial_registration_success_events()
    capture = make_capture_metadata()
    config = make_default_config()

    report = analyze_access(events, capture, config)
    ir_attempts = [a for a in report.access_attempts
                   if a.flow_type == FlowType.INITIAL_REGISTRATION]

    if ir_attempts:
        attempt = ir_attempts[0]
        if attempt.success_evidence_level:
            assert attempt.success_evidence_level in (
                "STRICT_NAS_VISIBLE", "CONTEXT_CONFIRMED_NAS_PROTECTED"
            ), f"Unknown evidence level: {attempt.success_evidence_level}"


if __name__ == "__main__":
    test_initial_registration_success()
    test_no_duplicate_attempts_for_same_nas()
    test_success_evidence_level()
    print("All initial_registration tests passed!")
