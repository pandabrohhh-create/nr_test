"""
tests/test_statistics_failure_categories.py —— 统计口径一致性测试

验证：总尝试 N = 成功 S + 失败 F + 未分类 X
成功率分母 = S + F
失败分项之和 = F
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, AttemptOutcome, ProtocolCause,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_statistics_formula():
    """N = S + F + X 且 F = 各失败类别之和。"""
    t0 = 800.0

    # 构造多种结果的 mixed events：
    # UE1: 成功
    ue1_cu, ue1_du = "200", "200"
    ue1_ran, ue1_amf = "200", "2000"
    # UE2: RRC Reject
    ue2_cu, ue2_du = "201", "201"
    # UE3: 超时（无 MSG5 + Release）
    ue3_cu, ue3_du = "202", "202"

    events = [
        # UE1 成功
        make_event(2000, t0 + 0.0, ["RRC Setup Request"], f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(2001, t0 + 0.1, ["RRC Setup"], f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(2002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(2003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ue1_ran, amf_ngap=ue1_amf,
                   protocols=("ngap", "nas-5gs")),
        make_event(2004, t0 + 0.4, ["InitialContextSetupRequest"],
                   ran_ngap=ue1_ran, amf_ngap=ue1_amf,
                   protocols=("ngap",)),
        make_event(2005, t0 + 0.5, ["RRC Reconfiguration"],
                   f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(2006, t0 + 0.6, ["RRC Reconfiguration Complete"],
                   f1_cu=ue1_cu, f1_du=ue1_du),
        make_event(2007, t0 + 0.7, ["InitialContextSetupResponse"],
                   ran_ngap=ue1_ran, amf_ngap=ue1_amf,
                   protocols=("ngap",)),

        # UE2 RRC Reject
        make_event(2100, t0 + 1.0, ["RRC Setup Request"], f1_cu=ue2_cu, f1_du=ue2_du),
        make_event(2101, t0 + 1.1, ["RRC Reject"], f1_cu=ue2_cu, f1_du=ue2_du),

        # UE3 MSG4 后 Release（超时）
        make_event(2200, t0 + 2.0, ["RRC Setup Request"], f1_cu=ue3_cu, f1_du=ue3_du),
        make_event(2201, t0 + 2.1, ["RRC Setup"], f1_cu=ue3_cu, f1_du=ue3_du),
        make_event(2250, t0 + 3.0, ["UEContextReleaseRequest"],
                   f1_cu=ue3_cu, f1_du=ue3_du),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=13,
        first_frame_time=t0, last_frame_time=t0 + 5.0,
        capture_duration_s=5.0,
    )
    report = analyze_access(events, capture, config)

    # 统计公式：N = S + F + X
    S = report.success_count
    F = report.failure_total
    X = report.unclassified_count
    N = report.total_attempts

    assert N == S + F + X, \
        f"N={N} != S={S} + F={F} + X={X}"

    # 失败分项之和 = F
    failure_sum = (
        report.failure_reject_count +
        report.failure_timeout_count +
        report.failure_terminated_count +
        report.failure_context_release_count +
        report.failure_protocol_count +
        report.failure_capture_incomplete_count +
        report.failure_other_count
    )
    assert failure_sum == F, \
        f"Failure category sum {failure_sum} != F={F}"

    # 成功率分母 = S + F
    denom = S + F
    if denom > 0:
        assert report.success_rate_denominator == denom, \
            f"Rate denominator {report.success_rate_denominator} != {denom}"
        assert report.success_rate == S / denom, \
            f"Rate {report.success_rate} != {S}/{denom}"

    # 至少应有 1 成功 + 1 reject + 1 timeout
    assert S >= 1, f"Expected at least 1 success, got {S}"
    assert report.failure_reject_count >= 1, \
        f"Expected at least 1 reject failure, got {report.failure_reject_count}"
    assert report.failure_timeout_count >= 1, \
        f"Expected at least 1 timeout failure, got {report.failure_timeout_count}"

    print(f"✅ test_statistics_formula PASSED")
    print(f"   N={N} = S={S} + F={F} + X={X}")
    print(f"   Failure breakdown: reject={report.failure_reject_count}")
    print(f"                      timeout={report.failure_timeout_count}")
    print(f"                      terminated={report.failure_terminated_count}")
    print(f"                      context_release={report.failure_context_release_count}")
    print(f"   Success rate: {report.success_rate}")


if __name__ == "__main__":
    test_statistics_formula()
