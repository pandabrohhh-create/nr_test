"""
tests/test_failure_cause_mapping.py —— 失败 cause 映射测试

验证 Registration/Service/Auth/NGAP/F1AP 失败都优先显示协议 cause。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import (
    CaptureMetadata, FlowType, AttemptOutcome, ProtocolCause,
)
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event, make_capture_metadata


def _run_with_failure_event(failure_event, preceding_events, label: str):
    """通用辅助：用前置事件 + 失败事件运行分析。"""
    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=len(preceding_events) + 1,
        first_frame_time=preceding_events[0].epoch_time,
        last_frame_time=failure_event.epoch_time + 1.0,
        capture_duration_s=2.0,
    )
    events = preceding_events + [failure_event]
    report = analyze_access(events, capture, config)
    return report


def test_registration_reject_cause_mapping():
    """Registration reject 应显示 5GMM cause。"""
    t0 = 100.0
    f1_cu, f1_du = "70", "70"
    ran_ngap, amf_ngap = "70", "700"

    preceding = [
        make_event(700, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(701, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(702, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(703, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
    ]
    fail = make_event(704, t0 + 0.5, ["Registration reject"],
                      ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                      protocols=("ngap", "nas-5gs"),
                      nas_5gmm_cause=7)  # "UE 标识不能被网络识别"

    report = _run_with_failure_event(fail, preceding, "reg_reject")
    assert report.total_attempts >= 1

    a = report.access_attempts[0]
    assert a.outcome == AttemptOutcome.EXPLICIT_FAILURE
    assert "注册拒绝" in a.primary_reason.title, \
        f"Title should be '注册拒绝': {a.primary_reason.title}"
    # 应包含 5GMM cause 映射文本
    cause_text = " ".join(a.primary_reason.probable_causes)
    assert ("UE" in cause_text or "标识" in cause_text or "Cause #7" in cause_text), \
        f"Should show 5GMM cause #7, got: {cause_text}"

    print(f"✅ test_registration_reject_cause_mapping PASSED: {a.primary_reason.probable_causes}")


def test_service_reject_cause_mapping():
    """Service reject 应显示 cause。"""
    t0 = 100.0
    f1_cu, f1_du = "71", "71"
    ran_ngap, amf_ngap = "71", "701"

    preceding = [
        make_event(710, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(711, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(712, t0 + 0.2, ["RRC Setup Complete", "Service request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(713, t0 + 0.3, ["InitialUEMessage", "Service request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
    ]
    fail = make_event(714, t0 + 0.5, ["Service reject"],
                      ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                      protocols=("ngap", "nas-5gs"),
                      nas_5gmm_cause=11)  # PLMN 不被允许

    report = _run_with_failure_event(fail, preceding, "service_reject")
    a = report.access_attempts[0]
    assert "Service 拒绝" in a.primary_reason.title, \
        f"Title should be 'Service 拒绝': {a.primary_reason.title}"
    cause_text = " ".join(a.primary_reason.probable_causes)
    assert ("PLMN" in cause_text or "Cause #11" in cause_text), \
        f"Should show 5GMM cause #11, got: {cause_text}"

    print(f"✅ test_service_reject_cause_mapping PASSED: {a.primary_reason.probable_causes}")


def test_initial_context_setup_failure_cause_mapping():
    """InitialContextSetupFailure 应显示 NGAP cause。"""
    t0 = 100.0
    f1_cu, f1_du = "72", "72"
    ran_ngap, amf_ngap = "72", "702"

    preceding = [
        make_event(720, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(721, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(722, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(723, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(724, t0 + 0.4, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]
    fail = make_event(725, t0 + 0.5, ["InitialContextSetupFailure"],
                      ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                      protocols=("ngap",),
                      protocol_causes=(ProtocolCause(
                          protocol="ngap", cause_group="radioNetwork",
                          cause_value=24, cause_display="NGAP radioNetwork #24"),))

    report = _run_with_failure_event(fail, preceding, "ctx_setup_fail")
    a = report.access_attempts[0]
    assert "初始上下文建立失败" in a.primary_reason.title, \
        f"Title should be '初始上下文建立失败': {a.primary_reason.title}"
    cause_text = " ".join(a.primary_reason.probable_causes)
    assert ("无线资源不足" in cause_text or "Cause #24" in cause_text or "NGAP" in cause_text), \
        f"Should show NGAP cause, got: {cause_text}"

    print(f"✅ test_initial_context_setup_failure_cause_mapping PASSED: {a.primary_reason.probable_causes}")


if __name__ == "__main__":
    test_registration_reject_cause_mapping()
    test_service_reject_cause_mapping()
    test_initial_context_setup_failure_cause_mapping()
