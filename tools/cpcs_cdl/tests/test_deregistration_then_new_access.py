"""
tests/test_deregistration_then_new_access.py —— 注销与下一次初始注册交错

验证注销 attempt 与新注册 attempt 必须拆开。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata, AttemptOutcome
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_deregistration_then_new_access_split():
    """注销后同 UE 新 RRC Setup Request → 必须拆成两条 attempt。"""
    t0 = 600.0
    f1_cu, f1_du = "110", "110"
    ran_ngap, amf_ngap = "110", "1100"

    events = [
        # 第一条：初始注册
        make_event(1200, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1201, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1202, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1203, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # UE 发起 Deregistration
        make_event(1210, t0 + 0.5, ["Deregistration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   direction="UE → gNB",
                   info="UE originating Deregistration request"),
        # Release
        make_event(1211, t0 + 0.6, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
        # 同 UE 新 RRC Setup Request（新的接入尝试）
        make_event(1220, t0 + 0.8, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1221, t0 + 0.9, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(1222, t0 + 1.0, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(1223, t0 + 1.1, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        make_event(1230, t0 + 1.3, ["Identity request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=12,
        first_frame_time=t0, last_frame_time=t0 + 2.0,
        capture_duration_s=2.0,
    )
    report = analyze_access(events, capture, config)

    # 必须至少两条 attempt
    assert len(report.access_attempts) >= 2, \
        f"Expected at least 2 attempts, got {len(report.access_attempts)}"

    # 第一条必须是 UE_TERMINATED
    a1 = report.access_attempts[0]
    assert a1.result == "failure", \
        f"First attempt should be failure (UE terminated), got {a1.result}"
    assert a1.failure_category == "ue_terminated", \
        f"First attempt should be ue_terminated, got {a1.failure_category}"

    # 第二条从新 RRC Setup Request 开始
    a2 = report.access_attempts[1]
    assert a2.start_frame >= 1220, \
        f"Second attempt should start from frame 1220, got {a2.start_frame}"

    # 第一条的注销不污染第二条
    assert a1.attempt_id != a2.attempt_id, "Attempts should have different IDs"

    print(f"✅ test_deregistration_then_new_access_split PASSED")
    print(f"   Attempts: {len(report.access_attempts)}")
    print(f"   A1: {a1.attempt_id} result={a1.result} category={a1.failure_category}")
    if len(report.access_attempts) >= 2:
        a2 = report.access_attempts[1]
        print(f"   A2: {a2.attempt_id} start_frame={a2.start_frame}")


if __name__ == "__main__":
    test_deregistration_then_new_access_split()
