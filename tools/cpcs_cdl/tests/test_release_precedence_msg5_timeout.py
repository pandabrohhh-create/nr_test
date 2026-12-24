"""
tests/test_release_precedence_msg5_timeout.py —— MSG4 后 Release 必须判超时/RRC 建链

验证 A192 场景：MSG4 后立即 Release → 失败/超时/RRC 建链，而非上下文提前释放。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_msg4_release_timeout_rrc_setup():
    """MSG4 后收到 Release（无 MSG5）→ 超时/RRC 建链，不是上下文释放。"""
    t0 = 100.0
    f1_cu, f1_du = "60", "60"

    events = [
        make_event(317, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(318, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        # 无 MSG5，直接 Release
        make_event(338, t0 + 0.5, ["UEContextReleaseRequest"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=3,
        first_frame_time=t0, last_frame_time=t0 + 1.0,
        capture_duration_s=1.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1
    a = report.access_attempts[0]

    # 必须判为失败
    assert a.result == "failure", f"Expected failure, got {a.result}"
    # 失败类别必须是超时
    assert a.failure_category == "timeout", \
        f"Expected timeout, got {a.failure_category}"
    # 阶段必须是 RRC 建链
    assert a.current_or_failed_stage == "rrc_setup", \
        f"Expected rrc_setup, got {a.current_or_failed_stage}"
    # 主要原因不能是"上下文提前释放"
    if a.primary_reason:
        assert "上下文提前释放" not in a.primary_reason.title, \
            f"Title should NOT say context release: {a.primary_reason.title}"
        assert "RRC Setup" in a.primary_reason.title or "MSG4" in a.primary_reason.title or \
               "MSG5" in a.primary_reason.title or "RRC" in a.primary_reason.title, \
            f"Title should mention RRC/MSG: {a.primary_reason.title}"
    # failure_subtype 应该提及 MSG5
    assert "MSG5" in a.failure_subtype or "RRC" in a.failure_subtype, \
        f"failure_subtype: {a.failure_subtype}"

    print(f"✅ test_release_precedence_msg5_timeout PASSED")
    print(f"   Result: {a.result}, Category: {a.failure_category}")
    print(f"   Stage: {a.current_or_failed_stage}")
    print(f"   Title: {a.primary_reason.title if a.primary_reason else 'N/A'}")


if __name__ == "__main__":
    test_msg4_release_timeout_rrc_setup()
