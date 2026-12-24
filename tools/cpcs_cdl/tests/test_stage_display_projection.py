"""
tests/test_stage_display_projection.py —— 阶段显示投影测试

验证：
  - 后续阶段推进时，前置 not_reached 显示"未出现"
  - 已完成/未出现/未到达 均不配置背景色
  - 失败行高亮
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.analyzer import analyze_access
from tests.fixtures import (
    make_event, make_capture_metadata, make_default_config,
)


def test_not_reached_with_later_active_projects_as_not_appeared():
    """前置 not_reached 且后续阶段激活 → display_status = 'not_appeared'。"""
    f1_cu = "80"
    f1_du = "80"
    ran_ngap = "80"
    amf_ngap = "80"
    t0 = 300.0

    events = [
        # RRC 建链（正常）
        make_event(3000, t0 + 0.0, ["RRC Setup Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(3001, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(3002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # InitialUEMessage
        make_event(3003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 跳过 Identity，直接到 Authentication
        make_event(3005, t0 + 0.5, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(3006, t0 + 0.6, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # Security mode
        make_event(3007, t0 + 0.7, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(3008, t0 + 0.8, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
    ]
    capture = make_capture_metadata(
        total_frames=3010, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    # 应有接入尝试
    assert len(report.access_attempts) >= 1
    attempt = report.access_attempts[0]

    # 找到 identity_identification 阶段
    identity_stage = None
    auth_stage = None
    for s in attempt.stages:
        if s.stage_name == "identity_identification":
            identity_stage = s
        if s.stage_name == "authentication":
            auth_stage = s

    assert identity_stage is not None, "Should have identity_identification stage"
    assert auth_stage is not None, "Should have authentication stage"

    # identity_identification 应为 not_reached（因为跳过了）
    assert identity_stage.status == "not_reached", \
        f"Expected not_reached, got {identity_stage.status}"

    # 因为鉴权阶段已完成，identity 应投影为 "not_appeared"
    display = getattr(identity_stage, 'display_status', '')
    assert display == "not_appeared", \
        f"Expected display_status='not_appeared', got '{display}'"

    # authentication 应为完成
    assert auth_stage.status == "complete", \
        f"Expected auth complete, got {auth_stage.status}"


def test_complete_and_not_reached_have_no_background():
    """已完成和未到达阶段在 UI 中不应有背景色标记。

    这是 UI 层逻辑，此处验证模型层数据正确。
    使用完整注册流程确保 rrc_setup 完成。
    """
    f1_cu = "81"
    f1_du = "81"
    ran_ngap = "81"
    amf_ngap = "81"
    t0 = 400.0

    events = [
        make_event(4000, t0 + 0.0, ["RRC Setup Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(4001, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(4002, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(4003, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 需要足够的后续事件让流程完成
        make_event(4004, t0 + 0.5, ["Authentication request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(4005, t0 + 0.6, ["Authentication response"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(4006, t0 + 0.7, ["Security mode command"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(4007, t0 + 0.8, ["Security mode complete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(4008, t0 + 1.0, ["Registration accept"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(4009, t0 + 1.2, ["InitialContextSetupRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
        make_event(4010, t0 + 1.3, ["RRC Reconfiguration"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(4011, t0 + 1.4, ["RRC Reconfiguration Complete"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(4012, t0 + 1.5, ["InitialContextSetupResponse"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]
    capture = make_capture_metadata(
        total_frames=4020, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.access_attempts) >= 1
    attempt = report.access_attempts[0]

    # rrc_setup 应为完成
    rrc_stage = None
    for s in attempt.stages:
        if s.stage_name == "rrc_setup":
            rrc_stage = s
            break
    assert rrc_stage is not None
    assert rrc_stage.status == "complete", \
        f"Expected rrc_setup complete, got {rrc_stage.status}"
    # 完成阶段不应有 display_status
    assert getattr(rrc_stage, 'display_status', '') == ""


def test_failed_stage_remains_failed():
    """失败阶段应保持 failed 状态，不被投影覆盖。"""
    # 此测试验证失败状态不会被 display_status 覆盖
    f1_cu = "82"
    f1_du = "82"
    t0 = 500.0

    events = [
        make_event(5000, t0 + 0.0, ["RRC Setup Request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(5001, t0 + 0.1, ["RRC Reject"],
                   f1_cu=f1_cu, f1_du=f1_du),
    ]
    capture = make_capture_metadata(
        total_frames=5010, first_time=t0, last_time=t0 + 5.0)
    config = make_default_config()

    report = analyze_access(events, capture, config)

    assert len(report.access_attempts) >= 1
    attempt = report.access_attempts[0]

    # rrc_setup 应为 failed
    rrc_stage = None
    for s in attempt.stages:
        if s.stage_name == "rrc_setup":
            rrc_stage = s
            break
    assert rrc_stage is not None
    assert rrc_stage.status == "failed", \
        f"Expected failed, got {rrc_stage.status}"


if __name__ == "__main__":
    test_not_reached_with_later_active_projects_as_not_appeared()
    test_complete_and_not_reached_have_no_background()
    test_failed_stage_remains_failed()
    print("All test_stage_display_projection tests passed!")
