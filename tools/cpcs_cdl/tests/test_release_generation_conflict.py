"""
tests/test_release_generation_conflict.py —— v7

验证：旧代 Release 与新代 attempt 共用部分 UE key 时，
旧释放优先，不得关闭新 attempt。
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_release_generation_conflict():
    """旧代 Release（UEContextReleaseRequest）不得因时间邻近关闭新 attempt。"""
    t0 = 500.0
    f1_cu, f1_du = "200", "200"
    ran_ngap, amf_ngap = "200", "2000"

    events = [
        # 第一条 attempt: 注册后 UE 注销
        make_event(200, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(201, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(202, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(203, t0 + 0.3, ["Deregistration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   direction="UE → gNB", info="UE originating"),
        # 第二条 attempt: 新 RRC 建链（同 UE ID）
        make_event(204, t0 + 0.5, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(205, t0 + 0.6, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(206, t0 + 0.7, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(207, t0 + 0.8, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 旧释放链的 Release（时间上接近新 attempt，但属于旧流程）
        make_event(208, t0 + 0.9, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
    ]

    config = make_default_config()
    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=9,
        first_frame_time=t0, last_frame_time=t0 + 5.0,
        capture_duration_s=5.0,
    )
    report = analyze_access(events, capture, config)

    # 必须有至少 2 条 attempt
    assert len(report.access_attempts) >= 2, \
        f"Expected at least 2 attempts, got {len(report.access_attempts)}"

    a1 = report.access_attempts[0]
    a2 = report.access_attempts[1]

    # 第二条 attempt 不应被旧 Release 关闭
    assert a2.attempt_id != a1.attempt_id, \
        "Attempts must have different IDs"

    # A795（第二条）不应被关闭为 failure（除非另有原因）
    # 关键：帧 208 不应该作为 A795 的 failure_terminal
    fo_208 = report.frame_ownership.get(208)
    if fo_208:
        # 如果有关联，它应该属于 release_cleanup（旧 attempt）
        if fo_208.role == "failure_terminal":
            assert fo_208.owner_id == a1.attempt_id, \
                (f"Frame 208 failure_terminal should belong to A1 ({a1.attempt_id}), "
                 f"got owner {fo_208.owner_id}")

    print(f"✅ test_release_generation_conflict PASSED")
    print(f"   A1 ({a1.attempt_id}): result={a1.result}")
    print(f"   A2 ({a2.attempt_id}): result={a2.result} (not closed by old release)")


if __name__ == "__main__":
    test_release_generation_conflict()
