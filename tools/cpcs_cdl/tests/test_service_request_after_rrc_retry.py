"""
tests/test_service_request_after_rrc_retry.py —— 前一次 MSG4/MSG5 超时与后续
Service Request 必须分为两条独立记录。

序列:
  RRCSetupRequest -> RRCSetup -> RRCSetupRequest -> RRCSetup
  -> RRCSetupComplete, Service request -> InitialUEMessage, Service request

预期:
  A001: RRC 建链, 超时失败（MSG4 后无 MSG5，检测到 RRC 重试）
  A002: Service Request, 继续判断接入结果
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, AnalysisConfig, FlowType, AttemptOutcome,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_service_request_after_rrc_retry():
    """验证前一次 RRC 建链失败和后续 Service Request 分为两条记录。"""
    t0 = 100.0
    f1_cu, f1_du = "40", "40"
    ran_ngap, amf_ngap = "40", "400"

    events = [
        # 第一次尝试（失败）
        make_event(400, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(401, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        # 同 UE 重试（新尝试）
        make_event(402, t0 + 1.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(403, t0 + 1.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(404, t0 + 1.2, ["RRC Setup Complete", "Service request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(405, t0 + 1.3, ["InitialUEMessage", "Service request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 成功路径
        make_event(406, t0 + 1.4, ["InitialContextSetupRequest", "Service accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(407, t0 + 1.5, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(408, t0 + 1.6, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(409, t0 + 1.7, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=10,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    # 必须有至少两条记录
    assert report.total_attempts >= 2, \
        f"Expected at least 2 attempts, got {report.total_attempts}"

    # 第一条：RRC 建链失败
    a1 = report.access_attempts[0]
    assert a1.flow_type == FlowType.RRC_ESTABLISHMENT, \
        f"A001 should be RRC_ESTABLISHMENT, got {a1.flow_type.value}"
    assert a1.outcome == AttemptOutcome.TIMEOUT_FAILURE, \
        f"A001 should be timeout failure, got {a1.outcome.value}"
    assert "MSG4" in a1.primary_reason.title or "MSG5" in a1.primary_reason.title or "重试" in a1.primary_reason.title, \
        f"A001 reason should mention retry or MSG4/MSG5: {a1.primary_reason.title}"

    # 第二条：Service Request
    a2 = report.access_attempts[1]
    assert a2.flow_type == FlowType.SERVICE_REQUEST, \
        f"A002 should be SERVICE_REQUEST, got {a2.flow_type.value}"
    # 不应该被第一条记录的错误类型污染
    assert a2.flow_type != FlowType.RRC_ESTABLISHMENT, \
        "A002 should not be RRC_ESTABLISHMENT"

    print(f"✅ test_service_request_after_rrc_retry PASSED")
    print(f"   A001: {a1.flow_type.value} / {a1.outcome.value} / {a1.primary_reason.title}")
    print(f"   A002: {a2.flow_type.value} / {a2.outcome.value}")


if __name__ == "__main__":
    test_service_request_after_rrc_retry()
