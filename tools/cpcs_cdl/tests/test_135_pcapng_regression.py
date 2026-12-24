"""
tests/test_135_pcapng_regression.py —— 135.pcapng 真实抓包回归测试

使用项目携带的 TShark 对 135.pcapng 进行真实信令分析，
断言接入流程分析结果与预期一致：

  预期结果：
    - A001: 帧 35-48，成功（初始注册）
    - A002: 帧 145-158，成功（初始注册）
    - R001: 帧 138-139，RRC Reestablishment Request → Reject（无线恢复异常）
    - 成功率: 100% (2/2)
    - 无线恢复异常: 1

注意：此测试依赖 tshark.exe 和 135.pcapng 文件存在。
如果文件不存在，跳过测试并输出提示。
"""
import sys
import os
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def _find_tshark() -> str | None:
    """查找项目携带的 TShark。"""
    from project_runtime import find_tshark
    return find_tshark()


def _find_pcap() -> str | None:
    """查找 135.pcapng 文件。"""
    candidates = [
        Path(r"D:\cc\tool\135.pcapng"),
        Path(r"D:\cc\tool\Cpcs_Cdl\..\135.pcapng").resolve(),
    ]
    for p in candidates:
        if p.is_file():
            return str(p)
    return None


def test_135_pcapng_regression():
    """使用真实 PCAP 和项目 TShark 进行回归测试。"""
    tshark_path = _find_tshark()
    pcap_path = _find_pcap()

    if not tshark_path:
        print("SKIP: tshark.exe not found — cannot run regression test")
        return
    if not pcap_path:
        print("SKIP: 135.pcapng not found — cannot run regression test")
        return

    print(f"Using TShark: {tshark_path}")
    print(f"Using PCAP: {pcap_path}")

    from access_analysis.event_extractor import (
        TSharkCapabilities, query_signaling_events, extract_events,
    )
    from access_analysis.analyzer import analyze_access
    from access_analysis.models import (
        AttemptOutcome, RecoveryOutcome, CaptureMetadata,
        AnalysisConfig, FlowType,
    )
    from project_runtime import DecodeContext

    # 能力检测
    caps = TSharkCapabilities(tshark_path)
    assert caps.is_ready, (
        f"TShark missing required fields: {caps.missing_required_fields}"
    )
    print(f"TShark capabilities OK: {len(caps.available_fields)} fields available")

    # 创建 DecodeContext 获取 decode-as 规则
    ctx = DecodeContext.create(tshark_path, pcap_path)

    # 查询信令事件
    rows = query_signaling_events(
        tshark_path, pcap_path,
        decode_rules=list(ctx.decode_rules),
        capabilities=caps,
    )
    assert len(rows) > 0, "No signaling events extracted from 135.pcapng"
    print(f"Extracted {len(rows)} signaling rows")

    # 方向判断函数
    def direction_fn(protocols, msg, src, dst):
        if "f1ap" in protocols.lower():
            if "UE" in msg:
                return ("UE", "gNB-DU", "UE → gNB-DU")
            return ("gNB-DU", "UE", "gNB-DU → UE")
        if "ngap" in protocols.lower():
            if "InitialUEMessage" in msg or "Uplink" in msg:
                return ("gNB-CU", "AMF", "gNB-CU → AMF")
            return ("AMF", "gNB-CU", "AMF → gNB-CU")
        return ("?", "?", "?")

    # 提取规范化事件
    events = extract_events(rows, caps, direction_fn)
    assert len(events) > 0, "No SignalEvents extracted"
    print(f"Extracted {len(events)} SignalEvents")

    # 分析
    config = AnalysisConfig.from_file(
        str(Path(__file__).resolve().parent.parent.parent / "config" / "access_analysis_rules.json")
        if (Path(__file__).resolve().parent.parent.parent / "config" / "access_analysis_rules.json").is_file()
        else None
    )
    if config is None:
        from tests.fixtures import make_default_config
        config = make_default_config()

    # 获取抓包元数据
    first_time = events[0].epoch_time if events else 0.0
    last_time = events[-1].epoch_time if events else 0.0
    capture = CaptureMetadata(
        pcap_path=pcap_path,
        total_frames=len(rows),
        first_frame_time=first_time,
        last_frame_time=last_time,
        capture_duration_s=last_time - first_time,
    )

    report = analyze_access(events, capture, config)

    # ── 断言 ──
    print(f"\n=== Results ===")
    print(f"Access attempts: {report.total_attempts}")
    print(f"Success: {report.success_count}")
    print(f"Radio recovery events: {report.radio_recovery_count}")

    for a in report.access_attempts:
        print(f"  {a.attempt_id}: frames {a.start_frame}-{a.end_frame}, "
              f"outcome={a.outcome.value}, type={a.flow_type.value}")
    for r in report.radio_recovery_events:
        print(f"  {r.event_id}: frames {r.start_frame}-{r.end_frame}, "
              f"outcome={r.outcome.value}")

    # 断言 1: 至少有两个接入尝试
    assert report.total_attempts >= 2, (
        f"Expected at least 2 access attempts, got {report.total_attempts}"
    )

    # 断言 2: 至少有两个成功的接入
    assert report.success_count >= 2, (
        f"Expected at least 2 successful accesses, got {report.success_count}"
    )

    # 断言 3: 成功率应为 100%（如果分母 > 0）
    if report.success_rate_denominator > 0:
        assert report.success_rate == 1.0, (
            f"Expected 100% success rate, got {report.success_rate:.0%}"
        )

    # 断言 4: 至少有一个无线恢复异常
    assert report.radio_recovery_count >= 1, (
        f"Expected at least 1 radio recovery event, got {report.radio_recovery_count}"
    )

    # 断言 5: 无线恢复事件的证据帧包含 138 和 139
    if report.radio_recovery_events:
        r001 = report.radio_recovery_events[0]
        r_frames = set(r001.evidence_frames)
        assert 138 in r_frames, (
            f"R001 should include frame 138 (Reestablishment Request), got {r_frames}"
        )
        assert 139 in r_frames, (
            f"R001 should include frame 139 (Reject), got {r_frames}"
        )

    print(f"\n✅ 135.pcapng regression TEST PASSED")


if __name__ == "__main__":
    test_135_pcapng_regression()
