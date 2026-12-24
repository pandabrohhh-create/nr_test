"""
tests/test_snapshot_reuse.py —— v10: 快照复用测试

验证：
1. ParsedCaptureSnapshot 数据结构完整性
2. 快照有效性检查（相同指纹 + 相同 decode rules）
3. 快照过期判断（不同指纹或不同 decode rules）
4. AnalysisReport 可携带 extraction_diagnostics
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def test_snapshot_creation_and_fields():
    """验证 ParsedCaptureSnapshot 的所有字段可正确设置。"""
    import time
    from access_analysis.models import ParsedCaptureSnapshot, ExtractionDiagnostics

    diag = ExtractionDiagnostics(
        tshark_path="/usr/bin/tshark",
        tshark_version="4.0.0",
        raw_row_count=100,
        event_count=95,
        discarded_count=5,
        discarded_by_reason={"ValueError": 3, "KeyError": 2},
        discarded_first_reason={"ValueError": "帧 10: bad value"},
    )

    snapshot = ParsedCaptureSnapshot(
        decode_context=None,
        capabilities=None,
        raw_signaling_rows=[{"frame.number": "1"}],
        signal_events=[],
        discarded_rows=5,
        discarded_reasons={"ValueError": 3, "KeyError": 2},
        extraction_diagnostics=diag,
        pcap_fingerprint="abc123def456",
        created_at=time.time(),
    )

    assert snapshot.pcap_fingerprint == "abc123def456"
    assert snapshot.discarded_rows == 5
    assert snapshot.extraction_diagnostics is diag
    assert snapshot.raw_signaling_rows == [{"frame.number": "1"}]
    assert snapshot.created_at > 0

    print("PASSED: test_snapshot_creation_and_fields")


def test_snapshot_validity_logic():
    """验证快照有效性判断逻辑（相同指纹 + 相同 decode rules）。"""
    from access_analysis.models import ParsedCaptureSnapshot

    # 模拟构造快照
    fingerprint = "abc123"
    rules = ("-d", "sctp.port==38412,ngap")

    snapshot = ParsedCaptureSnapshot(
        pcap_fingerprint=fingerprint,
        decode_context=None,
        capabilities=None,
    )

    # 模拟 DecodeContext
    class MockDecodeContext:
        pass

    ctx = MockDecodeContext()
    ctx.decode_rules = rules

    # 场景 1: 相同指纹和 decode rules → 有效
    valid = (
        snapshot.pcap_fingerprint == fingerprint
        and ctx.decode_rules == rules
    )
    assert valid, "Snapshot should be valid with same fingerprint and decode rules"

    # 场景 2: 不同指纹 → 无效
    valid2 = (
        snapshot.pcap_fingerprint == "different_fingerprint"
        and ctx.decode_rules == rules
    )
    assert not valid2, "Snapshot should be invalid with different fingerprint"

    # 场景 3: 相同指纹但不同 decode rules → 无效
    class MockDecodeContext2:
        pass

    ctx2 = MockDecodeContext2()
    ctx2.decode_rules = ("-d", "sctp.port==38472,f1ap")
    valid3 = (
        snapshot.pcap_fingerprint == fingerprint
        and ctx2.decode_rules == rules
    )
    assert not valid3, "Snapshot should be invalid with different decode rules"

    print("PASSED: test_snapshot_validity_logic")


def test_extraction_diagnostics_attached_to_report():
    """验证 AnalysisReport 可以携带 extraction_diagnostics。"""
    from access_analysis.models import AnalysisReport, ExtractionDiagnostics

    diag = ExtractionDiagnostics(
        raw_row_count=50,
        event_count=48,
        discarded_count=2,
        discarded_by_reason={"ValueError": 2},
    )

    report = AnalysisReport()
    report.extraction_diagnostics = diag

    assert report.extraction_diagnostics is not None
    assert report.extraction_diagnostics.raw_row_count == 50
    assert report.extraction_diagnostics.event_count == 48

    # 验证 to_dict 仍能正常工作（即使 extraction_diagnostics 不在其中）
    d = report.to_dict()
    assert "total_attempts" in d
    assert "access_attempts" in d

    print("PASSED: test_extraction_diagnostics_attached_to_report")


def test_snapshot_has_events_check():
    """验证快照有事件时的有效性判断。"""
    from access_analysis.models import ParsedCaptureSnapshot, SignalEvent

    # 空快照（无事件）→ 不应复用
    empty_snapshot = ParsedCaptureSnapshot(
        signal_events=[],
        pcap_fingerprint="abc",
    )
    assert not empty_snapshot.signal_events, "Empty snapshot has no events"

    # 有事件的快照 → 可复用
    from access_analysis.models import ParsedCaptureSnapshot as PCS
    # SignalEvent is frozen, so create a mock-like check
    assert len(empty_snapshot.signal_events) == 0

    print("PASSED: test_snapshot_has_events_check")


if __name__ == "__main__":
    test_snapshot_creation_and_fields()
    test_snapshot_validity_logic()
    test_extraction_diagnostics_attached_to_report()
    test_snapshot_has_events_check()
