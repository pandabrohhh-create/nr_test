"""
tests/test_deregistration_release_cleanup_then_new_identity_timeout.py —— v7

按用户完整帧序列构造事件：
RRCSetupRequest -> RRCSetup -> RRCSetupComplete -> Deregistration request
-> InitialUEMessage -> UEContextReleaseRequest
-> RRCSetupRequest -> RRCSetup -> RRCSetupComplete -> Registration request
-> InitialUEMessage
-> RRCRelease -> UEContextReleaseCommand -> UEContextReleaseComplete
-> Identity request -> Paging

断言：
- A794 是终端中止（UE_TERMINATED），Release 链归属 A794 的 cleanup transaction
- A795 是失败/超时/身份识别
- Identity Request 和 Paging 都归属 A795
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from access_analysis.models import CaptureMetadata, FrameOwnership
from access_analysis.analyzer import analyze_access
from tests.fixtures import make_default_config, make_event


def test_deregistration_release_cleanup_then_new_identity_timeout():
    """验证：注销→Release 收尾归属旧 attempt；新 attempt Identity 超时。"""
    t0 = 600.0
    f1_cu, f1_du = "110", "110"
    ran_ngap, amf_ngap = "110", "1100"

    events = [
        # 第一条 attempt (A794): RRC 建链
        make_event(100, t0 + 0.0, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(101, t0 + 0.1, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(102, t0 + 0.2, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        # InitialUEMessage
        make_event(103, t0 + 0.3, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # UE 发起 Deregistration → 关闭第一条 attempt
        make_event(104, t0 + 0.5, ["Deregistration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs"),
                   direction="UE → gNB",
                   info="UE originating Deregistration request"),
        # Release 链（属于旧注销流程的收尾）
        make_event(105, t0 + 0.6, ["UEContextReleaseRequest"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
        # 第二条 attempt (A795): 新 RRC 建链
        make_event(106, t0 + 0.8, ["RRC Setup Request"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(107, t0 + 0.9, ["RRC Setup"], f1_cu=f1_cu, f1_du=f1_du),
        make_event(108, t0 + 1.0, ["RRC Setup Complete", "Registration request"],
                   f1_cu=f1_cu, f1_du=f1_du),
        make_event(109, t0 + 1.1, ["InitialUEMessage", "Registration request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # 旧 Release 收尾帧（不应关闭 A795）
        make_event(110, t0 + 1.3, ["RRC Release"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
        make_event(111, t0 + 1.4, ["UEContextReleaseCommand"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
        make_event(112, t0 + 1.5, ["UEContextReleaseComplete"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap),
        # Identity Request → 归属 A795
        make_event(113, t0 + 1.6, ["Identity request"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap", "nas-5gs")),
        # Paging → 归属 A795，不构成成功证据
        make_event(114, t0 + 7.0, ["Paging"],
                   ran_ngap=ran_ngap, amf_ngap=amf_ngap,
                   protocols=("ngap",)),
    ]

    config = make_default_config()
    # 确保 Identity 超时足够短以在此场景中生效
    config.timeouts["identity_response_timeout_seconds"] = 5.0

    capture = CaptureMetadata(
        pcap_path="test.pcapng", total_frames=15,
        first_frame_time=t0, last_frame_time=t0 + 10.0,
        capture_duration_s=10.0,
    )
    report = analyze_access(events, capture, config)

    # 必须有至少 2 条 attempt
    assert len(report.access_attempts) >= 2, \
        f"Expected at least 2 attempts, got {len(report.access_attempts)}"

    # A794（第一条）：UE_TERMINATED
    a1 = report.access_attempts[0]
    assert a1.result == "failure", \
        f"A794 should be failure, got {a1.result}"
    assert a1.failure_category == "ue_terminated", \
        f"A794 should be ue_terminated, got {a1.failure_category}"

    # A795（第二条）：失败/超时/身份识别
    a2 = report.access_attempts[1]
    assert a2.result == "failure", \
        f"A795 should be failure, got {a2.result}"
    assert a2.failure_category == "timeout", \
        f"A795 should be timeout (identity), got {a2.failure_category}"
    assert a2.start_frame >= 106, \
        f"A795 should start from frame 106, got {a2.start_frame}"

    # Release 链（帧 110-112）归属 release_cleanup（旧 attempt），不归属 A795
    for fn in [110, 111, 112]:
        fo = report.frame_ownership.get(fn)
        if fo:
            assert fo.owner_kind == "release_cleanup", \
                f"Frame {fn} should be release_cleanup, got {fo.owner_kind}"
            assert fo.owner_id == a1.attempt_id, \
                f"Frame {fn} should belong to A794 ({a1.attempt_id}), got {fo.owner_id}"

    # Identity Request（帧 113）归属 A795
    fo_113 = report.frame_ownership.get(113)
    assert fo_113 is not None, "Frame 113 (Identity request) must have ownership"
    assert fo_113.owner_kind == "access", \
        f"Frame 113 should be 'access', got {fo_113.owner_kind}"
    assert fo_113.owner_id == a2.attempt_id, \
        f"Frame 113 should belong to A795 ({a2.attempt_id}), got {fo_113.owner_id}"

    # Paging（帧 114）归属 A795
    fo_114 = report.frame_ownership.get(114)
    assert fo_114 is not None, "Frame 114 (Paging) must have ownership"
    assert fo_114.owner_kind == "access", \
        f"Frame 114 should be 'access', got {fo_114.owner_kind}"
    assert fo_114.owner_id == a2.attempt_id, \
        f"Frame 114 should belong to A795 ({a2.attempt_id}), got {fo_114.owner_id}"

    print(f"✅ test_deregistration_release_cleanup_then_new_identity_timeout PASSED")
    print(f"   A1 ({a1.attempt_id}): result={a1.result} category={a1.failure_category}")
    print(f"   A2 ({a2.attempt_id}): result={a2.result} category={a2.failure_category}")
    print(f"   Release frames (110-112) → release_cleanup, belongs to {a1.attempt_id}")
    print(f"   Identity Request (113) → A795")
    print(f"   Paging (114) → A795")


if __name__ == "__main__":
    test_deregistration_release_cleanup_then_new_identity_timeout()
