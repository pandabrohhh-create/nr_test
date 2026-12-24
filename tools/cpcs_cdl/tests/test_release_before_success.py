"""
tests/test_release_before_success.py —— 成功前 Release 测试

验证 UEContextReleaseCommand 在接入成功前被正确识别为
"上下文提前释放"，优先展示 NGAP/F1AP cause。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, ProtocolCause,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def test_release_before_success():
    """接入进行中收到 Release → 上下文提前释放。"""
    t0 = 100.0
    f1_cu, f1_du = "60", "60"
    ran_ngap, amf_ngap = "60", "600"

    events = [
        make_event(600, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(601, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(602, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(603, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 在成功前收到 Release
        make_event(604, t0 + 0.5, ["UEContextReleaseCommand"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",),
                   protocol_causes=(ProtocolCause(
                       protocol="ngap", cause_group="radioNetwork",
                       cause_value=11, cause_display="NGAP radioNetwork #11"),)),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=5,
        first_frame_time=t0, last_frame_time=t0 + 1.0,
        capture_duration_s=1.0,
    )
    report = analyze_access(events, capture, config)

    assert report.total_attempts >= 1

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.EXPLICIT_FAILURE, \
        f"Expected EXPLICIT_FAILURE, got {a.outcome.value}"
    assert "上下文提前释放" in a.primary_reason.title, \
        f"Title should mention release: {a.primary_reason.title}"
    # 应该包含 NGAP cause（无线链路失败）
    cause_text = a.primary_reason.probable_causes[0] if a.primary_reason.probable_causes else ""
    assert "无线链路失败" in cause_text or "NGAP" in cause_text or "radioNetwork" in cause_text, \
        f"Should show NGAP cause, got: {cause_text}"

    print(f"✅ test_release_before_success PASSED")
    print(f"   Title: {a.primary_reason.title}")
    print(f"   Causes: {a.primary_reason.probable_causes}")


if __name__ == "__main__":
    test_release_before_success()
