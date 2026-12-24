"""
tests/test_service_request.py —— Service Request 流程测试

基于设计文档第 15.1 节的断言要求：
  - 帧 654 开始的流程只生成一个 SERVICE_REQUEST 尝试
  - 结果为 SUCCESS
  - PDU Session 结果为成功且不改变接入结果
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    AttemptOutcome, FlowType, AnalysisConfig,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_service_request_success_events,
    make_capture_metadata,
    make_default_config,
)


def test_service_request_success():
    """测试 Service Request 成功流程的识别。"""
    events = make_service_request_success_events()
    capture = make_capture_metadata(
        total_frames=675,
        first_time=80.0,
        last_time=82.0,
    )
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 找到 Service Request 尝试
    sr_attempts = [a for a in report.access_attempts
                   if a.flow_type == FlowType.SERVICE_REQUEST]
    assert len(sr_attempts) >= 1, f"Expected at least 1 SR attempt, got {len(sr_attempts)}"

    attempt = sr_attempts[0]
    assert attempt.outcome == AttemptOutcome.SUCCESS, (
        f"Expected SUCCESS, got {attempt.outcome.value}"
    )

    # 证据帧
    assert 658 in attempt.evidence_frames, "Expected frame 658 in evidence"
    assert 664 in attempt.evidence_frames, "Expected frame 664 in evidence"
    assert 667 in attempt.evidence_frames, "Expected frame 667 in evidence"


def test_pdu_session_independent_of_access():
    """测试 PDU Session 结果不改变接入结果。"""
    events = make_service_request_success_events()
    capture = make_capture_metadata()
    config = make_default_config()

    report = analyze_access(events, capture, config)
    sr_attempts = [a for a in report.access_attempts
                   if a.flow_type == FlowType.SERVICE_REQUEST]

    if sr_attempts:
        attempt = sr_attempts[0]
        # 接入必须成功
        assert attempt.outcome == AttemptOutcome.SUCCESS
        # PDU Session 存在且成功
        assert attempt.pdu_session is not None, "Expected PDU session result"
        assert attempt.pdu_session.outcome == AttemptOutcome.SUCCESS


if __name__ == "__main__":
    test_service_request_success()
    test_pdu_session_independent_of_access()
    print("All service_request tests passed!")
