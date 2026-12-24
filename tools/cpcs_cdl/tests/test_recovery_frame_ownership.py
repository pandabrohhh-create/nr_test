"""
tests/test_recovery_frame_ownership.py —— 重建立帧归属测试

验证：
  - UEContextModification、RRC Reconfiguration 和 Complete 归属正确 tracker
  - 不泄漏至并行接入尝试
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import RecoveryOutcome
from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_event, make_capture_metadata, make_default_config,
)


def test_recovery_events_belong_to_correct_tracker():
    """UEContextModification 和 RRC Reconfiguration 归属到正确的 recovery tracker。"""
    f1_du = "60"
    f1_cu = "60"
    t0 = 100.0
    events = [
        make_event(1000, t0 + 0.0, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1001, t0 + 0.005, ["RRC Reestablishment"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1002, t0 + 0.010, ["UEContextModificationRequired"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1003, t0 + 0.015, ["UEContextModificationConfirm"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1004, t0 + 0.020, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1005, t0 + 0.025, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1006, t0 + 0.030, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]
    capture = make_capture_metadata(
        total_frames=1010, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.radio_recovery_events) >= 1
    recovery = report.radio_recovery_events[0]
    assert recovery.outcome == RecoveryOutcome.SUCCESS

    # 所有帧都应归属到这个 recovery tracker
    evidence = set(recovery.evidence_frames)
    for fn in [1000, 1001, 1002, 1003, 1004, 1005, 1006]:
        assert fn in evidence, f"Frame {fn} should be in recovery evidence"


def test_recovery_no_leak_to_parallel_access():
    """重建立帧不应泄漏到并行接入尝试。"""
    f1_du_access = "70"
    f1_cu_access = "70"
    f1_du_rec = "71"
    f1_cu_rec = "71"
    t0 = 200.0

    events = [
        # 正常接入
        make_event(2000, t0 + 0.0, ["RRC Setup Request"],
                   f1_cu=f1_cu_access, f1_du=f1_du_access),
        make_event(2001, t0 + 0.1, ["RRC Setup"],
                   f1_cu=f1_cu_access, f1_du=f1_du_access),
        # 重建立（不同 UE）
        make_event(2002, t0 + 0.2, ["RRC Reestablishment Request"],
                   f1_cu=f1_cu_rec, f1_du=f1_du_rec),
        make_event(2003, t0 + 0.205, ["RRC Reestablishment"],
                   f1_cu=f1_cu_rec, f1_du=f1_du_rec),
        make_event(2004, t0 + 0.210, ["RRC Reestablishment Complete"],
                   f1_cu=f1_cu_rec, f1_du=f1_du_rec),
    ]
    capture = make_capture_metadata(
        total_frames=2010, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 接入尝试和重建立应分开
    assert len(report.radio_recovery_events) >= 1

    recovery = report.radio_recovery_events[0]
    # 重建立帧不应出现在接入尝试的证据中（如果接入尝试存在）
    if report.access_attempts:
        access = report.access_attempts[0]
        access_evidence = set(access.evidence_frames)
        # 帧 2002-2004 不应在接入证据中
        for fn in [2002, 2003, 2004]:
            assert fn not in access_evidence, \
                f"Recovery frame {fn} should not be in access evidence"


if __name__ == "__main__":
    test_recovery_events_belong_to_correct_tracker()
    test_recovery_no_leak_to_parallel_access()
    print("All test_recovery_frame_ownership tests passed!")
