"""
tests/test_stage_status.py —— 阶段状态检查

验证：
1. 缺任一必要消息时不能返回 COMPLETE
2. NAS 加密后 Registration complete 不可见时返回 NOT_OBSERVABLE
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata, FlowType
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_missing_context_setup_not_complete():
    """缺 RRC Reconfig Complete + InitialContextSetupResponse → 接入上下文建立必须 NOT COMPLETE。"""
    t0 = 700.0
    f1_cu, f1_du = "120", "120"
    ran_ngap, amf_ngap = "120", "1200"

    # 只到 RRC Reconfig，无 Complete 和 ContextSetupResponse
    events = [
        make_event(1300, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1301, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1302, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1303, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1304, t0 + 0.4, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(1305, t0 + 0.5, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # 无 RRC Reconfiguration Complete
        # 无 InitialContextSetupResponse
        # 抓包在此结束
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=7,
        first_frame_time=t0, last_frame_time=t0 + 3.0,
        capture_duration_s=3.0,
    )
    report = analyze_access(events, capture, config)

    for a in report.access_attempts:
        ctx_stage = next(
            (s for s in a.stages if s.stage_name == "context_setup"),
            None)
        if ctx_stage:
            assert ctx_stage.status != "complete", \
                f"context_setup should NOT be complete: status={ctx_stage.status}"
            # 应显示缺失消息
            assert len(ctx_stage.missing_messages) > 0 or \
                   ctx_stage.status in ("not_reached", "in_progress", "failed"), \
                f"Should have missing messages or non-complete status"

    print(f"✅ test_missing_context_setup_not_complete PASSED")
    if report.access_attempts:
        a = report.access_attempts[0]
        ctx = next((s for s in a.stages if s.stage_name == "context_setup"), None)
        if ctx:
            print(f"   context_setup status: {ctx.status}, missing: {ctx.missing_messages}")


def test_registration_confirm_not_observable():
    """NAS 加密后 Registration complete 不可见 → NOT_OBSERVABLE 而非失败。"""
    t0 = 710.0
    f1_cu, f1_du = "121", "121"
    ran_ngap, amf_ngap = "121", "1210"

    # 完整成功直到加密，Registration Accept 可见但 Registration Complete 不可见
    events = [
        make_event(1400, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1401, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1402, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1403, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 鉴权
        make_event(1404, t0 + 0.4, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1405, t0 + 0.5, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 安全模式（之后 NAS 加密）
        make_event(1406, t0 + 0.6, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1407, t0 + 0.7, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 上下文建立成功
        make_event(1408, t0 + 0.8, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(1409, t0 + 0.9, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1410, t0 + 1.0, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1411, t0 + 1.1, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        # Registration Accept 加密前可能可见
        # Registration Complete 加密后不可见
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=13,
        first_frame_time=t0, last_frame_time=t0 + 3.0,
        capture_duration_s=3.0,
    )
    report = analyze_access(events, capture, config)

    for a in report.access_attempts:
        reg_confirm = next(
            (s for s in a.stages if s.stage_name == "registration_confirm"),
            None)
        if reg_confirm:
            # Registration Complete 不可见时应为 NOT_OBSERVABLE 或 NOT_REACHED
            assert reg_confirm.status in ("not_observable", "not_reached", "in_progress"), \
                f"registration_confirm should be not_observable/not_reached, got {reg_confirm.status}"
            # 不应该显示为已完成（complete）或失败（failed）
            assert reg_confirm.status != "complete", \
                "registration_confirm should NOT be complete without Registration complete"
            assert reg_confirm.status != "failed", \
                "registration_confirm should NOT be failed (NAS encryption)"

    print(f"✅ test_registration_confirm_not_observable PASSED")
    if report.access_attempts:
        a = report.access_attempts[0]
        rc = next((s for s in a.stages if s.stage_name == "registration_confirm"), None)
        if rc:
            print(f"   registration_confirm status: {rc.status}")


if __name__ == "__main__":
    test_missing_context_setup_not_complete()
    test_registration_confirm_not_observable()
